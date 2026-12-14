use std::fmt::Write as _;
use std::fs;
use std::process::Command;

use pc_core::PcError;
use pc_core::util::NamedTempFile;
use serde::{Deserialize, Serialize};

use crate::detect::{CoordinateMapper, DisplayInfo, DisplaySession, NormalizedRect, PhysicalRect};

/// Default maximum encoded image payload size (512 KiB) to bound MCP transport memory.
pub const DEFAULT_MAX_IMAGE_BYTES: usize = 512 * 1024;

/// Default maximum capture width.
pub const DEFAULT_MAX_WIDTH: u32 = 1280;

/// Default maximum capture height.
pub const DEFAULT_MAX_HEIGHT: u32 = 800;

/// Supported screenshot encoding formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    #[default]
    Png,
    Webp,
}

impl ImageFormat {
    /// Returns the MIME type for this image format.
    #[must_use]
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }

    /// Returns the file extension for this image format.
    #[must_use]
    pub fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Webp => "webp",
        }
    }
}

/// Parameters controlling desktop screen capture and bounded image sizing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRequest {
    pub window_id: Option<String>,
    pub max_width: u32,
    pub max_height: u32,
    pub max_bytes: usize,
    pub format: ImageFormat,
    /// When false (e.g., Gemini Web clients that strip ImageContent), base64 bytes are omitted.
    pub include_image: bool,
    /// When true, runs offline `tesseract` OCR fallback on the captured image.
    pub run_ocr: bool,
}

impl Default for CaptureRequest {
    fn default() -> Self {
        Self {
            window_id: None,
            max_width: DEFAULT_MAX_WIDTH,
            max_height: DEFAULT_MAX_HEIGHT,
            max_bytes: DEFAULT_MAX_IMAGE_BYTES,
            format: ImageFormat::Png,
            include_image: true,
            run_ocr: true,
        }
    }
}

/// Raw image bytes returned by a [`CaptureBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCapture {
    pub bytes: Vec<u8>,
    pub width_px: u32,
    pub height_px: u32,
    pub format: ImageFormat,
    pub backend_used: String,
}

impl RawCapture {
    /// Creates an empty capture result for headless or unavailable environments.
    #[must_use]
    pub fn empty(backend_used: impl Into<String>) -> Self {
        Self {
            bytes: Vec::new(),
            width_px: 0,
            height_px: 0,
            format: ImageFormat::Png,
            backend_used: backend_used.into(),
        }
    }
}

/// A single OCR text region with normalized coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcrBlock {
    pub text: String,
    pub confidence: f32,
    pub bounds_norm: Option<NormalizedRect>,
}

/// Structured output from offline OCR recognition.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OcrResult {
    pub text: String,
    pub blocks: Vec<OcrBlock>,
    pub engine: String,
}

impl OcrResult {
    /// Formats OCR blocks into compact structured text for Gemini Web text grounding.
    #[must_use]
    pub fn to_compact_text(&self) -> String {
        let mut out = String::new();
        if self.blocks.is_empty() && self.text.trim().is_empty() {
            return out;
        }
        let _ = writeln!(out, "OCR Text Grounding (engine={}):", self.engine);
        if !self.blocks.is_empty() {
            for block in &self.blocks {
                if let Some(b) = block.bounds_norm {
                    let _ = writeln!(
                        out,
                        "  \"{}\" @({},{},{}x{}) conf={:.0}%",
                        block.text, b.x, b.y, b.width, b.height, block.confidence
                    );
                } else {
                    let _ = writeln!(out, "  \"{}\" conf={:.0}%", block.text, block.confidence);
                }
            }
        } else {
            let _ = writeln!(out, "  {}", self.text.trim());
        }
        out
    }
}

/// Final bounded capture + OCR payload included in `desktop_observe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureOutput {
    pub width_px: u32,
    pub height_px: u32,
    pub mime_type: String,
    pub image_base64: Option<String>,
    pub image_bytes_len: usize,
    pub truncated_image: bool,
    pub ocr_text: Option<String>,
    pub ocr_blocks: Vec<OcrBlock>,
    pub backend_used: String,
}

impl CaptureOutput {
    /// Converts raw captured bytes and optional OCR into a size-bounded [`CaptureOutput`].
    #[must_use]
    pub fn from_raw(raw: &RawCapture, req: &CaptureRequest, ocr: Option<OcrResult>) -> Self {
        let max_bytes = req.max_bytes.max(1024);
        let bytes_len = raw.bytes.len();
        let truncated_image = bytes_len > max_bytes;

        let image_base64 = if req.include_image && !raw.bytes.is_empty() && !truncated_image {
            Some(pc_core::util::base64_std_encode(&raw.bytes))
        } else {
            None
        };

        let (ocr_text, ocr_blocks) = match ocr {
            Some(res) if !res.text.trim().is_empty() || !res.blocks.is_empty() => {
                (Some(res.text), res.blocks)
            }
            _ => (None, Vec::new()),
        };

        Self {
            width_px: raw.width_px,
            height_px: raw.height_px,
            mime_type: raw.format.mime_type().to_string(),
            image_base64,
            image_bytes_len: bytes_len,
            truncated_image,
            ocr_text,
            ocr_blocks,
            backend_used: raw.backend_used.clone(),
        }
    }

    /// Creates a blanked capture output when a sensitive window is protected.
    #[must_use]
    pub fn blanked() -> Self {
        Self {
            width_px: 0,
            height_px: 0,
            mime_type: ImageFormat::Png.mime_type().to_string(),
            image_base64: None,
            image_bytes_len: 0,
            truncated_image: false,
            ocr_text: None,
            ocr_blocks: Vec::new(),
            backend_used: "blanked-sensitive".to_string(),
        }
    }
}

/// Trait abstracting desktop screen capture across Wayland/KDE Plasma and X11.
pub trait CaptureBackend: Send + Sync {
    fn capture(
        &self,
        display: &DisplayInfo,
        req: &CaptureRequest,
    ) -> Result<RawCapture, PcError>;
}

/// Trait abstracting offline OCR text grounding fallback.
pub trait OcrBackend: Send + Sync {
    fn recognize(
        &self,
        image_bytes: &[u8],
        display: &DisplayInfo,
    ) -> Result<OcrResult, PcError>;
}

/// Runtime Linux screen capture adapter supporting KDE Plasma `spectacle`,
/// `xdg-desktop-portal` / `grim` on Wayland, and `import` / `scrot` on X11.
/// Requires zero compile-time C GUI headers and gracefully degrades on headless hosts.
#[derive(Debug, Default)]
pub struct LinuxCaptureBackend;

impl LinuxCaptureBackend {
    /// Creates a new Linux screen capture adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl CaptureBackend for LinuxCaptureBackend {
    fn capture(
        &self,
        display: &DisplayInfo,
        req: &CaptureRequest,
    ) -> Result<RawCapture, PcError> {
        if !display.session.is_graphical() {
            return Ok(RawCapture::empty("headless-none"));
        }

        let temp_png = NamedTempFile::with_suffix(".png")
            .map_err(|e| PcError::Internal(format!("failed to create temp capture file: {e}")))?;
        let png_path = temp_png.path().to_path_buf();

        let backend_used = match display.session {
            DisplaySession::WaylandKdePlasma => {
                if run_spectacle(&png_path, req.window_id.is_some()) {
                    Some("spectacle")
                } else if run_grim(&png_path) {
                    Some("grim")
                } else if run_portal_screenshot(&png_path) {
                    Some("xdg-desktop-portal")
                } else {
                    None
                }
            }
            DisplaySession::WaylandGeneric => {
                if run_grim(&png_path) {
                    Some("grim")
                } else if run_spectacle(&png_path, req.window_id.is_some()) {
                    Some("spectacle")
                } else if run_portal_screenshot(&png_path) {
                    Some("xdg-desktop-portal")
                } else {
                    None
                }
            }
            DisplaySession::X11 => {
                if run_x11_import(&png_path, req.window_id.as_deref()) {
                    Some("x11-import")
                } else if run_x11_scrot(&png_path) {
                    Some("x11-scrot")
                } else {
                    None
                }
            }
            DisplaySession::Headless => None,
        };

        let Some(backend_name) = backend_used else {
            return Ok(RawCapture::empty("capture-tool-unavailable"));
        };

        // Downscale via ImageMagick `convert` if available and display exceeds bounds.
        let mut final_path = png_path.clone();
        let mut final_format = ImageFormat::Png;

        if display.width_px > req.max_width || display.height_px > req.max_height {
            if let Ok(resized_tmp) = NamedTempFile::with_suffix(".png") {
                let resized_path = resized_tmp.path().to_path_buf();
                let geom = format!("{}x{}>", req.max_width.max(64), req.max_height.max(64));
                if let Ok(status) = Command::new("convert")
                    .arg(&png_path)
                    .arg("-resize")
                    .arg(&geom)
                    .arg(&resized_path)
                    .status()
                {
                    if status.success() {
                        let bytes = fs::read(&resized_path).unwrap_or_default();
                        if !bytes.is_empty() {
                            let _ = fs::write(&png_path, &bytes);
                        }
                    }
                }
            }
        }

        // Optional WebP transcoding via `cwebp` when requested.
        let _webp_guard: Option<NamedTempFile> = if req.format == ImageFormat::Webp {
            if let Ok(webp_tmp) = NamedTempFile::with_suffix(".webp") {
                let webp_path = webp_tmp.path().to_path_buf();
                let converted = Command::new("cwebp")
                    .args(["-quiet", "-q", "75"])
                    .arg(&png_path)
                    .arg("-o")
                    .arg(&webp_path)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if converted {
                    final_path = webp_path;
                    final_format = ImageFormat::Webp;
                    Some(webp_tmp)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let bytes = fs::read(&final_path)
            .map_err(|e| PcError::Internal(format!("failed to read captured image: {e}")))?;

        Ok(RawCapture {
            bytes,
            width_px: display.width_px.min(req.max_width.max(1)),
            height_px: display.height_px.min(req.max_height.max(1)),
            format: final_format,
            backend_used: backend_name.to_string(),
        })
    }
}

fn run_spectacle(out_path: &std::path::Path, active_window: bool) -> bool {
    let mut cmd = Command::new("spectacle");
    cmd.args(["-b", "-n"]);
    if active_window {
        cmd.arg("-a");
    } else {
        cmd.arg("-f");
    }
    cmd.arg("-o").arg(out_path);
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

fn run_grim(out_path: &std::path::Path) -> bool {
    Command::new("grim")
        .arg(out_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_portal_screenshot(_out_path: &std::path::Path) -> bool {
    // Verify xdg-desktop-portal Screenshot interface presence; interactive portal dialogs
    // require user consent, so we only probe availability without blocking headless runs.
    let Ok(output) = Command::new("gdbus")
        .args([
            "introspect",
            "--session",
            "--dest",
            "org.freedesktop.portal.Desktop",
            "--object-path",
            "/org/freedesktop/portal/desktop",
        ])
        .output()
    else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    output.status.success() && stdout.contains("org.freedesktop.portal.Screenshot") && false
}

fn run_x11_import(out_path: &std::path::Path, window_id: Option<&str>) -> bool {
    let target = window_id.unwrap_or("root");
    Command::new("import")
        .args(["-window", target])
        .arg(out_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_x11_scrot(out_path: &std::path::Path) -> bool {
    Command::new("scrot")
        .arg("-o")
        .arg(out_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Offline `tesseract` OCR text grounding adapter so Gemini Web (which strips MCP `ImageContent`)
/// always receives structured text grounding with normalized coordinates.
#[derive(Debug, Default)]
pub struct TesseractOcrBackend;

impl TesseractOcrBackend {
    /// Creates a new offline Tesseract OCR adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl OcrBackend for TesseractOcrBackend {
    fn recognize(
        &self,
        image_bytes: &[u8],
        display: &DisplayInfo,
    ) -> Result<OcrResult, PcError> {
        if image_bytes.is_empty() {
            return Ok(OcrResult {
                text: String::new(),
                blocks: Vec::new(),
                engine: "tesseract-skipped-empty".to_string(),
            });
        }

        let mapper = display.coordinate_mapper();
        let temp_img = NamedTempFile::with_suffix(".png")
            .map_err(|e| PcError::Internal(format!("failed to create temp ocr file: {e}")))?;
        fs::write(temp_img.path(), image_bytes)
            .map_err(|e| PcError::Internal(format!("failed to write temp ocr image: {e}")))?;

        let output = Command::new("tesseract")
            .arg(temp_img.path())
            .arg("stdout")
            .args(["--oem", "1", "--psm", "3", "tsv"])
            .output();

        match output {
            Ok(out) if out.status.success() => {
                let tsv = String::from_utf8_lossy(&out.stdout);
                let (text, blocks) = parse_tesseract_tsv(&tsv, &mapper);
                Ok(OcrResult {
                    text,
                    blocks,
                    engine: "tesseract".to_string(),
                })
            }
            _ => Ok(OcrResult {
                text: String::new(),
                blocks: Vec::new(),
                engine: "tesseract-unavailable".to_string(),
            }),
        }
    }
}

/// Parses `tesseract ... tsv` output into joined text and normalized [`OcrBlock`]s.
#[must_use]
pub fn parse_tesseract_tsv(tsv: &str, mapper: &CoordinateMapper) -> (String, Vec<OcrBlock>) {
    let mut blocks = Vec::new();
    let mut words = Vec::new();

    for (idx, line) in tsv.lines().enumerate() {
        if idx == 0 {
            continue; // Header row
        }
        let cols: Vec<&str> = line.split('\t').collect();
        // Standard Tesseract TSV has 12 columns:
        // level, page_num, block_num, par_num, line_num, word_num, left, top, width, height, conf, text
        if cols.len() < 12 {
            continue;
        }
        let text = cols[11].trim();
        if text.is_empty() {
            continue;
        }
        let conf = cols[10].trim().parse::<f32>().unwrap_or(-1.0);
        if conf < 0.0 {
            continue;
        }
        let bounds_norm = match (
            cols[6].trim().parse::<i32>(),
            cols[7].trim().parse::<i32>(),
            cols[8].trim().parse::<u32>(),
            cols[9].trim().parse::<u32>(),
        ) {
            (Ok(x), Ok(y), Ok(width), Ok(height)) if width > 0 && height > 0 => {
                Some(mapper.rect_to_normalized(PhysicalRect {
                    x,
                    y,
                    width,
                    height,
                }))
            }
            _ => None,
        };

        words.push(text.to_string());
        blocks.push(OcrBlock {
            text: text.to_string(),
            confidence: conf,
            bounds_norm,
        });
    }

    (words.join(" "), blocks)
}
