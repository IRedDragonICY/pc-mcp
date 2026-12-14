#![forbid(unsafe_code)]

pub mod a11y;
pub mod capture;
pub mod detect;
pub mod guard;
pub mod input;

use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pc_core::{CallerIdentity, PcError, PcState};
use std::sync::Mutex;
use serde::{Deserialize, Serialize};

use crate::a11y::{A11yBackend, DEFAULT_MAX_ELEMENTS, LinuxA11yBackend, UiTree};
use crate::capture::{
    CaptureBackend, CaptureOutput, CaptureRequest, DEFAULT_MAX_HEIGHT, DEFAULT_MAX_IMAGE_BYTES,
    DEFAULT_MAX_WIDTH, ImageFormat, LinuxCaptureBackend, OcrBackend, TesseractOcrBackend,
};
use crate::detect::{
    DEFAULT_OBS_TTL, DisplayInfo, NormalizedPoint, ObservationStore, PhysicalPoint, detect_display,
};
use crate::guard::{ComputerGuard, WindowMeta};
use crate::input::{
    ClickKind, InputBackend, LinuxInputBackend, MouseButton, ScrollDirection, WindowAction,
    validate_input_text,
};

/// Maximum delay allowed in `desktop_wait_and_verify` (10 seconds).
pub const MAX_WAIT_MS: u64 = 10_000;

/// Response returned by [`ComputerEngine::desktop_list_windows`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowListResult {
    pub display: DisplayInfo,
    pub windows: Vec<WindowMeta>,
}

/// Request parameters for [`ComputerEngine::desktop_observe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveRequest {
    #[serde(default)]
    pub window_id: Option<String>,
    #[serde(default = "default_true")]
    pub include_image: bool,
    #[serde(default = "default_true")]
    pub include_ocr: bool,
    #[serde(default = "default_max_elements")]
    pub max_elements: usize,
    #[serde(default = "default_max_width")]
    pub max_width: u32,
    #[serde(default = "default_max_height")]
    pub max_height: u32,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default)]
    pub format: ImageFormat,
}

fn default_true() -> bool {
    true
}

fn default_max_elements() -> usize {
    DEFAULT_MAX_ELEMENTS
}

fn default_max_width() -> u32 {
    DEFAULT_MAX_WIDTH
}

fn default_max_height() -> u32 {
    DEFAULT_MAX_HEIGHT
}

fn default_max_bytes() -> usize {
    DEFAULT_MAX_IMAGE_BYTES
}

impl Default for ObserveRequest {
    fn default() -> Self {
        Self {
            window_id: None,
            include_image: true,
            include_ocr: true,
            max_elements: DEFAULT_MAX_ELEMENTS,
            max_width: DEFAULT_MAX_WIDTH,
            max_height: DEFAULT_MAX_HEIGHT,
            max_bytes: DEFAULT_MAX_IMAGE_BYTES,
            format: ImageFormat::Png,
        }
    }
}

/// Structured observation returned by [`ComputerEngine::desktop_observe`].
///
/// Grounding invariant: `grounding_text` ALWAYS contains structured text (display metadata,
/// active window, pruned AT-SPI2 interactive tree, and/or offline `tesseract` OCR text)
/// so Gemini Web (which strips MCP `ImageContent`) never goes blind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObserveResult {
    /// Monotonic freshness token required by all actuation tools (`0` when blanked).
    pub obs_id: u64,
    pub display: DisplayInfo,
    pub active_window: Option<WindowMeta>,
    /// True if a hard-blocked sensitive window was detected and blanked.
    pub blanked: bool,
    pub blank_reason: Option<String>,
    pub ui_tree: UiTree,
    pub capture: CaptureOutput,
    /// Structured text grounding guaranteed to be populated on every observation.
    pub grounding_text: String,
}

/// Request parameters for [`ComputerEngine::desktop_click`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClickRequest {
    /// Fresh observation ID returned by the latest `desktop_observe`.
    pub obs_id: u64,
    /// Optional ephemeral `element_id` from the latest AT-SPI2 UI tree.
    #[serde(default)]
    pub element_id: Option<u32>,
    /// Normalized X coordinate (`0..=1000`), required when `element_id` is omitted.
    #[serde(default)]
    pub x: Option<u32>,
    /// Normalized Y coordinate (`0..=1000`), required when `element_id` is omitted.
    #[serde(default)]
    pub y: Option<u32>,
    #[serde(default)]
    pub button: MouseButton,
    #[serde(default)]
    pub kind: ClickKind,
}

/// Request parameters for [`ComputerEngine::desktop_type`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeRequest {
    /// Fresh observation ID returned by the latest `desktop_observe`.
    pub obs_id: u64,
    pub text: String,
    #[serde(default)]
    pub press_enter: bool,
}

/// Request parameters for [`ComputerEngine::desktop_scroll`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrollRequest {
    /// Fresh observation ID returned by the latest `desktop_observe`.
    pub obs_id: u64,
    /// Normalized X coordinate (`0..=1000`).
    pub x: u32,
    /// Normalized Y coordinate (`0..=1000`).
    pub y: u32,
    pub direction: ScrollDirection,
    #[serde(default = "default_scroll_amount")]
    pub amount: u32,
}

fn default_scroll_amount() -> u32 {
    3
}

/// Request parameters for [`ComputerEngine::desktop_window_manage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowManageRequest {
    /// Fresh observation ID returned by the latest `desktop_observe`.
    pub obs_id: u64,
    pub window_id: String,
    pub action: WindowAction,
}

/// Result returned by mutating desktop input actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    pub ok: bool,
    pub obs_id: u64,
    pub backend: String,
    pub detail: String,
    pub target_px: Option<PhysicalPoint>,
}

/// Request parameters for [`ComputerEngine::desktop_wait_and_verify`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitAndVerifyRequest {
    #[serde(default = "default_delay_ms")]
    pub delay_ms: u64,
    #[serde(default)]
    pub timeout_ms: u64,
    #[serde(default)]
    pub expected_text: Option<String>,
    #[serde(default)]
    pub window_id: Option<String>,
    #[serde(default = "default_true")]
    pub include_image: bool,
}

fn default_delay_ms() -> u64 {
    500
}

impl Default for WaitAndVerifyRequest {
    fn default() -> Self {
        Self {
            delay_ms: default_delay_ms(),
            timeout_ms: 0,
            expected_text: None,
            window_id: None,
            include_image: true,
        }
    }
}

/// Result returned by [`ComputerEngine::desktop_wait_and_verify`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WaitAndVerifyResult {
    pub matched: bool,
    pub elapsed_ms: u64,
    pub observation: ObserveResult,
}

/// Zero-trust Linux Computer Use engine bridging Wayland/KDE Plasma & X11 to MCP.
pub struct ComputerEngine {
    guard: ComputerGuard,
    observations: ObservationStore,
    last_tree: Mutex<Option<UiTree>>,
    a11y: Arc<dyn A11yBackend>,
    capture: Arc<dyn CaptureBackend>,
    ocr: Arc<dyn OcrBackend>,
    input: Arc<dyn InputBackend>,
    display_override: Option<DisplayInfo>,
}

impl fmt::Debug for ComputerEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComputerEngine")
            .field("guard", &self.guard)
            .field("observations", &self.observations)
            .field("display_override", &self.display_override)
            .finish_non_exhaustive()
    }
}

impl ComputerEngine {
    /// Creates a new `ComputerEngine` with default Linux runtime adapters.
    #[must_use]
    pub fn new(state: Arc<PcState>) -> Self {
        Self {
            guard: ComputerGuard::new(state),
            observations: ObservationStore::new(DEFAULT_OBS_TTL),
            last_tree: Mutex::new(None),
            a11y: Arc::new(LinuxA11yBackend::new()),
            capture: Arc::new(LinuxCaptureBackend::new()),
            ocr: Arc::new(TesseractOcrBackend::new()),
            input: Arc::new(LinuxInputBackend::new()),
            display_override: None,
        }
    }

    /// Creates a `ComputerEngine` with custom backends and optional display override (for testing).
    #[must_use]
    pub fn with_backends(
        state: Arc<PcState>,
        obs_ttl: Duration,
        a11y: Arc<dyn A11yBackend>,
        capture: Arc<dyn CaptureBackend>,
        ocr: Arc<dyn OcrBackend>,
        input: Arc<dyn InputBackend>,
        display_override: Option<DisplayInfo>,
    ) -> Self {
        Self {
            guard: ComputerGuard::new(state),
            observations: ObservationStore::new(obs_ttl),
            last_tree: Mutex::new(None),
            a11y,
            capture,
            ocr,
            input,
            display_override,
        }
    }

    /// Exposes the underlying [`ComputerGuard`] for inspection or testing.
    #[must_use]
    pub fn guard(&self) -> &ComputerGuard {
        &self.guard
    }

    /// Exposes the underlying [`ObservationStore`] for inspection or testing.
    #[must_use]
    pub fn observations(&self) -> &ObservationStore {
        &self.observations
    }

    fn current_display(&self) -> DisplayInfo {
        if let Some(ref info) = self.display_override {
            info.clone()
        } else {
            detect_display()
        }
    }

    /// Lists open desktop windows with sensitive windows flagged and titles redacted.
    pub fn desktop_list_windows(
        &self,
        caller: &CallerIdentity,
    ) -> Result<WindowListResult, PcError> {
        self.guard.check_observe(caller)?;
        let display = self.current_display();
        let raw_windows = self.a11y.list_windows(display.session)?;
        let windows = raw_windows
            .into_iter()
            .map(|w| self.guard.sanitize_window_meta(w))
            .collect();

        Ok(WindowListResult { display, windows })
    }

    /// Observes the desktop, enforcing sensitive-window blanking, allowlist checks,
    /// AT-SPI2 UI tree extraction, bounded screen capture, and offline OCR grounding.
    pub fn desktop_observe(
        &self,
        caller: &CallerIdentity,
        req: ObserveRequest,
    ) -> Result<ObserveResult, PcError> {
        self.guard.check_observe(caller)?;
        let display = self.current_display();
        let mapper = display.coordinate_mapper();

        let windows = self.a11y.list_windows(display.session)?;

        // Determine target window: explicit window_id, else focused window.
        let target_window = if let Some(ref wid) = req.window_id {
            windows.iter().find(|w| w.window_id == *wid).cloned()
        } else {
            windows.iter().find(|w| w.focused).cloned()
        };

        // Sensitive-window hard-block & blanking: check target window and any focused sensitive window.
        let sensitive_hit = target_window
            .as_ref()
            .filter(|w| self.guard.is_sensitive_window(&w.app_id, &w.title))
            .or_else(|| self.guard.focused_sensitive_window(&windows));

        if let Some(sens) = sensitive_hit {
            pc_core::pc_warn!(
                "blanking desktop_observe due to hard-blocked sensitive window: app_id={}",
                sens.app_id
            );
            self.observations.invalidate();
            *self.last_tree.lock().unwrap_or_else(|e| e.into_inner()) = None;
            let sanitized = self.guard.sanitize_window_meta(sens.clone());
            let reason = format!(
                "sensitive window '{}' is hard-blocked by PC ComputerGuard",
                sanitized.app_id
            );
            let grounding_text = format!(
                "[BLANKED] {reason}. No screenshot, AT-SPI2 tree, or OCR text was captured."
            );
            return Ok(ObserveResult {
                obs_id: 0,
                display,
                active_window: Some(sanitized),
                blanked: true,
                blank_reason: Some(reason),
                ui_tree: UiTree::degraded("REDACTED", "REDACTED", "sensitive-window-blanked"),
                capture: CaptureOutput::blanked(),
                grounding_text,
            });
        }

        // Enforce computer_app_allowlist when a target/active window is known.
        if let Some(ref win) = target_window {
            self.guard.check_window_allowed(&win.app_id, &win.title)?;
        }

        // Capture pruned AT-SPI2 interactive UI tree.
        let ui_tree = self.a11y.capture_tree(
            display.session,
            req.window_id.as_deref(),
            &mapper,
            req.max_elements.clamp(1, 500),
        )?;

        // Check tree-reported app/title against sensitive block as defense-in-depth.
        if self
            .guard
            .is_sensitive_window(&ui_tree.app_name, &ui_tree.window_title)
        {
            self.observations.invalidate();
            *self.last_tree.lock().unwrap_or_else(|e| e.into_inner()) = None;
            let reason = format!(
                "sensitive window '{}' detected in AT-SPI2 tree and blanked",
                ui_tree.app_name
            );
            return Ok(ObserveResult {
                obs_id: 0,
                display,
                active_window: target_window.map(|w| self.guard.sanitize_window_meta(w)),
                blanked: true,
                blank_reason: Some(reason.clone()),
                ui_tree: UiTree::degraded("REDACTED", "REDACTED", "sensitive-window-blanked"),
                capture: CaptureOutput::blanked(),
                grounding_text: format!("[BLANKED] {reason}."),
            });
        }

        // Gemini Web strips MCP ImageContent, so omit raw base64 bytes for Gemini Web callers
        // while still capturing to run offline OCR grounding.
        let include_image = req.include_image && !caller.is_gemini_web;
        let run_ocr = req.include_ocr || caller.is_gemini_web || ui_tree.elements.is_empty();
        let capture_req = CaptureRequest {
            window_id: req.window_id.clone(),
            max_width: req.max_width,
            max_height: req.max_height,
            max_bytes: req.max_bytes,
            format: req.format,
            include_image,
            run_ocr,
        };

        let raw_capture = self.capture.capture(&display, &capture_req)?;
        let ocr_result = if capture_req.run_ocr && !raw_capture.bytes.is_empty() {
            Some(self.ocr.recognize(&raw_capture.bytes, &display)?)
        } else {
            None
        };

        let ocr_text_section = ocr_result
            .as_ref()
            .map(capture::OcrResult::to_compact_text)
            .unwrap_or_default();

        let capture_out = CaptureOutput::from_raw(&raw_capture, &capture_req, ocr_result);

        let record = self.observations.issue(
            target_window.as_ref().map(|w| w.window_id.clone()),
            target_window.as_ref().map(|w| w.app_id.clone()),
            target_window.as_ref().map(|w| w.title.clone()),
            display.clone(),
        );
        *self.last_tree.lock().unwrap_or_else(|e| e.into_inner()) = Some(ui_tree.clone());

        let grounding_text = format_grounding_text(
            record.obs_id,
            &display,
            target_window.as_ref(),
            &ui_tree,
            &ocr_text_section,
            &capture_out,
        );

        pc_core::pc_debug!(
            "completed desktop_observe: obs_id={} elements={} ocr_blocks={} gemini_web={}",
            record.obs_id,
            ui_tree.elements.len(),
            capture_out.ocr_blocks.len(),
            caller.is_gemini_web
        );

        Ok(ObserveResult {
            obs_id: record.obs_id,
            display,
            active_window: target_window,
            blanked: false,
            blank_reason: None,
            ui_tree,
            capture: capture_out,
            grounding_text,
        })
    }

    /// Dispatches a guarded mouse click requiring a fresh `obs_id`, `Act` scope, and rate limit approval.
    pub fn desktop_click(
        &self,
        caller: &CallerIdentity,
        req: ClickRequest,
    ) -> Result<ActionResult, PcError> {
        self.guard.check_act(caller)?;
        let obs = self.observations.validate(req.obs_id)?;
        self.verify_observation_window(&obs.app_id, &obs.window_title)?;
        self.guard.check_rate_limit()?;

        let mapper = obs.display.coordinate_mapper();
        let norm_pt = if let Some(eid) = req.element_id {
            let tree_guard = self.last_tree.lock().unwrap_or_else(|e| e.into_inner());
            let tree = tree_guard.as_ref().ok_or_else(|| {
                PcError::Conflict(
                    "no cached UI tree for element_id lookup; call desktop_observe first"
                        .to_string(),
                )
            })?;
            let el = tree.find_element(eid).ok_or_else(|| {
                PcError::NotFound(format!(
                    "element_id {eid} not found in observation {}",
                    req.obs_id
                ))
            })?;
            let rect = el.bounds_norm.ok_or_else(|| {
                PcError::InvalidInput(format!(
                    "element_id {eid} has no bounding box coordinates"
                ))
            })?;
            rect.center()
        } else {
            let (Some(x), Some(y)) = (req.x, req.y) else {
                return Err(PcError::InvalidInput(
                    "desktop_click requires either element_id or both x and y (0..=1000)"
                        .to_string(),
                ));
            };
            NormalizedPoint { x, y }
        };

        let target_px = mapper.to_physical(norm_pt)?;
        let backend = self
            .input
            .click(obs.display.session, target_px, req.button, req.kind)?;

        Ok(ActionResult {
            ok: true,
            obs_id: req.obs_id,
            backend,
            detail: format!(
                "clicked {:?} ({:?}) at norm=({}, {}) -> px=({}, {})",
                req.button, req.kind, norm_pt.x, norm_pt.y, target_px.x, target_px.y
            ),
            target_px: Some(target_px),
        })
    }

    /// Dispatches guarded keyboard text entry requiring a fresh `obs_id`, `Act` scope, and rate limit approval.
    pub fn desktop_type(
        &self,
        caller: &CallerIdentity,
        req: TypeRequest,
    ) -> Result<ActionResult, PcError> {
        self.guard.check_act(caller)?;
        validate_input_text(&req.text)?;
        let obs = self.observations.validate(req.obs_id)?;
        self.verify_observation_window(&obs.app_id, &obs.window_title)?;
        self.guard.check_rate_limit()?;

        let backend = self
            .input
            .type_text(obs.display.session, &req.text, req.press_enter)?;

        Ok(ActionResult {
            ok: true,
            obs_id: req.obs_id,
            backend,
            detail: format!(
                "typed {} chars (press_enter={})",
                req.text.chars().count(),
                req.press_enter
            ),
            target_px: None,
        })
    }

    /// Dispatches a guarded scroll action requiring a fresh `obs_id`, `Act` scope, and rate limit approval.
    pub fn desktop_scroll(
        &self,
        caller: &CallerIdentity,
        req: ScrollRequest,
    ) -> Result<ActionResult, PcError> {
        self.guard.check_act(caller)?;
        let obs = self.observations.validate(req.obs_id)?;
        self.verify_observation_window(&obs.app_id, &obs.window_title)?;
        self.guard.check_rate_limit()?;

        let mapper = obs.display.coordinate_mapper();
        let target_px = mapper.to_physical(NormalizedPoint { x: req.x, y: req.y })?;
        let backend = self
            .input
            .scroll(obs.display.session, target_px, req.direction, req.amount)?;

        Ok(ActionResult {
            ok: true,
            obs_id: req.obs_id,
            backend,
            detail: format!(
                "scrolled {:?} x{} at norm=({}, {}) -> px=({}, {})",
                req.direction, req.amount, req.x, req.y, target_px.x, target_px.y
            ),
            target_px: Some(target_px),
        })
    }

    /// Dispatches a guarded window management action requiring a fresh `obs_id` and `Act` scope.
    pub fn desktop_window_manage(
        &self,
        caller: &CallerIdentity,
        req: WindowManageRequest,
    ) -> Result<ActionResult, PcError> {
        self.guard.check_act(caller)?;
        let obs = self.observations.validate(req.obs_id)?;

        // Check the requested window against sensitive hard-block & allowlist.
        let windows = self.a11y.list_windows(obs.display.session)?;
        if let Some(win) = windows.iter().find(|w| w.window_id == req.window_id) {
            self.guard.check_window_allowed(&win.app_id, &win.title)?;
        } else if self.guard.is_sensitive_window(&req.window_id, &req.window_id) {
            return Err(PcError::Forbidden(
                "target window is a hard-blocked sensitive window".to_string(),
            ));
        }

        self.guard.check_rate_limit()?;
        let backend = self
            .input
            .manage_window(obs.display.session, &req.window_id, req.action)?;

        Ok(ActionResult {
            ok: true,
            obs_id: req.obs_id,
            backend,
            detail: format!("executed {:?} on window {}", req.action, req.window_id),
            target_px: None,
        })
    }

    /// Waits for a bounded interval and captures a fresh verified observation (issuing a new `obs_id`).
    pub fn desktop_wait_and_verify(
        &self,
        caller: &CallerIdentity,
        req: WaitAndVerifyRequest,
    ) -> Result<WaitAndVerifyResult, PcError> {
        self.guard.check_observe(caller)?;
        let start = Instant::now();

        let initial_delay = req.delay_ms.min(MAX_WAIT_MS);
        if initial_delay > 0 {
            thread::sleep(Duration::from_millis(initial_delay));
        }

        let max_total_ms = req.timeout_ms.min(MAX_WAIT_MS);
        let poll_interval = Duration::from_millis(250);

        loop {
            let obs = self.desktop_observe(
                caller,
                ObserveRequest {
                    window_id: req.window_id.clone(),
                    include_image: req.include_image,
                    include_ocr: true,
                    ..ObserveRequest::default()
                },
            )?;

            let matched = match &req.expected_text {
                Some(needle) if !needle.trim().is_empty() => {
                    let needle_lower = needle.to_ascii_lowercase();
                    obs.grounding_text
                        .to_ascii_lowercase()
                        .contains(&needle_lower)
                }
                _ => !obs.blanked,
            };

            let elapsed_ms = start.elapsed().as_millis() as u64;
            if matched || elapsed_ms >= max_total_ms {
                return Ok(WaitAndVerifyResult {
                    matched,
                    elapsed_ms,
                    observation: obs,
                });
            }

            thread::sleep(poll_interval);
        }
    }

    fn verify_observation_window(
        &self,
        app_id: &Option<String>,
        window_title: &Option<String>,
    ) -> Result<(), PcError> {
        if let Some(app) = app_id.as_deref() {
            let title = window_title.as_deref().unwrap_or("");
            self.guard.check_window_allowed(app, title)?;
        }
        Ok(())
    }
}

fn format_grounding_text(
    obs_id: u64,
    display: &DisplayInfo,
    active_window: Option<&WindowMeta>,
    ui_tree: &UiTree,
    ocr_section: &str,
    capture: &CaptureOutput,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Desktop Observation obs_id={obs_id} session={:?} desktop=\"{}\" resolution={}x{} scale={:.2}",
        display.session,
        display.desktop_env,
        display.width_px,
        display.height_px,
        display.scale_factor
    );
    if let Some(win) = active_window {
        let _ = writeln!(
            out,
            "Active Window: id={} app=\"{}\" title=\"{}\"",
            win.window_id, win.app_id, win.title
        );
    }
    let _ = writeln!(
        out,
        "Capture: backend={} bytes={} image_attached={}",
        capture.backend_used,
        capture.image_bytes_len,
        capture.image_base64.is_some()
    );
    out.push_str(&ui_tree.to_compact_text());
    if !ocr_section.is_empty() {
        out.push_str(ocr_section);
    }
    out
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use pc_core::{
        AuditLogger, CallerIdentity, ComputerScope, PcConfig, PcError, PcState, SecurityProfile,
        StateStore,
    };

    use crate::a11y::{A11yBackend, RawUiNode, UiTree, prune_ui_nodes};
    use crate::capture::{
        CaptureBackend, CaptureRequest, ImageFormat, OcrBackend, OcrBlock, OcrResult, RawCapture,
        parse_tesseract_tsv,
    };
    use crate::detect::{
        CoordinateMapper, DisplayInfo, DisplaySession, NormalizedPoint, NormalizedRect,
        ObservationStore, PhysicalPoint, PhysicalRect, detect_session_from_env,
        parse_kscreen_output, parse_xrandr_output,
    };
    use crate::guard::{ActionRateLimiter, REDACTED_WINDOW_TITLE, WindowMeta};
    use crate::input::{ClickKind, InputBackend, MouseButton, ScrollDirection, WindowAction};
    use crate::{
        ClickRequest, ComputerEngine, ObserveRequest, ScrollRequest, TypeRequest,
        WaitAndVerifyRequest, WindowManageRequest,
    };

    #[derive(Debug)]
    struct MockA11y {
        windows: Vec<WindowMeta>,
        nodes: Vec<RawUiNode>,
    }

    impl A11yBackend for MockA11y {
        fn list_windows(&self, _session: DisplaySession) -> Result<Vec<WindowMeta>, PcError> {
            Ok(self.windows.clone())
        }

        fn capture_tree(
            &self,
            _session: DisplaySession,
            _window_id: Option<&str>,
            mapper: &CoordinateMapper,
            max_elements: usize,
        ) -> Result<UiTree, PcError> {
            let elements = prune_ui_nodes(&self.nodes, mapper, max_elements);
            let total = self.nodes.len();
            let focused = self.windows.iter().find(|w| w.focused).cloned();
            Ok(UiTree {
                app_name: focused
                    .as_ref()
                    .map(|w| w.app_id.clone())
                    .unwrap_or_else(|| "mock-app".to_string()),
                window_title: focused
                    .as_ref()
                    .map(|w| w.title.clone())
                    .unwrap_or_else(|| "Mock Window".to_string()),
                source: "mock-atspi2".to_string(),
                total_nodes_scanned: total,
                elements,
            })
        }
    }

    #[derive(Debug)]
    struct MockCapture {
        bytes: Vec<u8>,
    }

    impl CaptureBackend for MockCapture {
        fn capture(
            &self,
            display: &DisplayInfo,
            _req: &CaptureRequest,
        ) -> Result<RawCapture, PcError> {
            Ok(RawCapture {
                bytes: self.bytes.clone(),
                width_px: display.width_px,
                height_px: display.height_px,
                format: ImageFormat::Png,
                backend_used: "mock-capture".to_string(),
            })
        }
    }

    #[derive(Debug)]
    struct MockOcr {
        text: String,
    }

    impl OcrBackend for MockOcr {
        fn recognize(
            &self,
            _image_bytes: &[u8],
            _display: &DisplayInfo,
        ) -> Result<OcrResult, PcError> {
            Ok(OcrResult {
                text: self.text.clone(),
                blocks: vec![OcrBlock {
                    text: self.text.clone(),
                    confidence: 96.5,
                    bounds_norm: Some(NormalizedRect {
                        x: 100,
                        y: 200,
                        width: 150,
                        height: 40,
                    }),
                }],
                engine: "mock-tesseract".to_string(),
            })
        }
    }

    #[derive(Debug, Default)]
    struct MockInput;

    impl InputBackend for MockInput {
        fn click(
            &self,
            _session: DisplaySession,
            _point: PhysicalPoint,
            _button: MouseButton,
            _kind: ClickKind,
        ) -> Result<String, PcError> {
            Ok("mock-input".to_string())
        }

        fn type_text(
            &self,
            _session: DisplaySession,
            text: &str,
            _press_enter: bool,
        ) -> Result<String, PcError> {
            Ok(format!("mock-type-{}", text.len()))
        }

        fn scroll(
            &self,
            _session: DisplaySession,
            _point: PhysicalPoint,
            _direction: ScrollDirection,
            _amount: u32,
        ) -> Result<String, PcError> {
            Ok("mock-scroll".to_string())
        }

        fn manage_window(
            &self,
            _session: DisplaySession,
            _window_id: &str,
            _action: WindowAction,
        ) -> Result<String, PcError> {
            Ok("mock-wm".to_string())
        }
    }

    fn test_state(scope: ComputerScope, allowlist: Vec<String>) -> Arc<PcState> {
        let mut cfg = PcConfig::default();
        cfg.computer_scope = scope;
        cfg.computer_app_allowlist = allowlist;
        let store = Arc::new(StateStore::open_in_memory().expect("in-memory store"));
        let audit = Arc::new(AuditLogger::noop());
        Arc::new(PcState::new(cfg, store, audit))
    }

    fn test_caller(scope: ComputerScope, is_gemini_web: bool) -> CallerIdentity {
        CallerIdentity {
            grant_id: "grant-test-1".to_string(),
            client_name: "gemini-test".to_string(),
            max_profile: SecurityProfile::Standard,
            computer_scope: scope,
            resource: "https://pc.example/mcp".to_string(),
            is_gemini_web,
        }
    }

    fn test_display() -> DisplayInfo {
        DisplayInfo {
            session: DisplaySession::WaylandKdePlasma,
            desktop_env: "KDE".to_string(),
            width_px: 2560,
            height_px: 1440,
            scale_factor: 1.5,
        }
    }

    fn make_engine(
        state: Arc<PcState>,
        windows: Vec<WindowMeta>,
        nodes: Vec<RawUiNode>,
    ) -> ComputerEngine {
        ComputerEngine::with_backends(
            state,
            Duration::from_secs(30),
            Arc::new(MockA11y { windows, nodes }),
            Arc::new(MockCapture {
                bytes: vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4],
            }),
            Arc::new(MockOcr {
                text: "Save Changes".to_string(),
            }),
            Arc::new(MockInput),
            Some(test_display()),
        )
    }

    #[test]
    fn test_normalized_coordinate_mapping() {
        let mapper = CoordinateMapper::new(1920, 1080, 1.5);
        assert_eq!(
            mapper.to_physical(NormalizedPoint { x: 0, y: 0 }).unwrap(),
            PhysicalPoint { x: 0, y: 0 }
        );
        assert_eq!(
            mapper
                .to_physical(NormalizedPoint { x: 1000, y: 1000 })
                .unwrap(),
            PhysicalPoint { x: 1919, y: 1079 }
        );
        let mid = mapper
            .to_physical(NormalizedPoint { x: 500, y: 500 })
            .unwrap();
        assert!((mid.x - 960).abs() <= 1);
        assert!((mid.y - 540).abs() <= 1);

        // DPI logical coordinate mapping (scale 1.5)
        let logical = mapper
            .to_logical(NormalizedPoint { x: 500, y: 500 })
            .unwrap();
        assert!((logical.x - 640).abs() <= 1);
        assert!((logical.y - 360).abs() <= 1);

        // Out-of-bounds rejection
        let err = mapper.to_physical(NormalizedPoint { x: 1001, y: 500 });
        assert!(matches!(err, Err(PcError::InvalidInput(_))));

        // Round-trip physical -> normalized
        let norm = mapper.physical_to_normalized(mid);
        assert!((norm.x as i32 - 500).abs() <= 1);
        assert!((norm.y as i32 - 500).abs() <= 1);
    }

    #[test]
    fn test_session_and_display_parsers() {
        let (sess, de) = detect_session_from_env(
            Some("wayland"),
            Some("KDE"),
            Some("true"),
            Some("wayland-0"),
            None,
        );
        assert_eq!(sess, DisplaySession::WaylandKdePlasma);
        assert_eq!(de, "KDE");

        let (sess_x11, _) =
            detect_session_from_env(Some("x11"), Some("XFCE"), None, None, Some(":0"));
        assert_eq!(sess_x11, DisplaySession::X11);

        let (sess_headless, _) = detect_session_from_env(None, None, None, None, None);
        assert_eq!(sess_headless, DisplaySession::Headless);

        let kscreen = "Output: 1 DP-1\n\tGeometry: 0,0 2560x1440\n\tScale: 1.25\n";
        assert_eq!(parse_kscreen_output(kscreen), Some((2560, 1440, 1.25)));

        let xrandr = "Screen 0: minimum 8 x 8, current 1920 x 1080, maximum 32767 x 32767\n";
        assert_eq!(parse_xrandr_output(xrandr), Some((1920, 1080)));
    }

    #[test]
    fn test_obs_id_staleness_and_expiration_rejection() {
        let store = ObservationStore::new(Duration::from_secs(10));
        let t0 = Instant::now();

        // Missing observation rejected
        assert!(matches!(store.validate_at(1, t0), Err(PcError::Conflict(_))));
        // Zero obs_id rejected
        assert!(matches!(
            store.validate_at(0, t0),
            Err(PcError::InvalidInput(_))
        ));

        let r1 = store.issue_at(
            t0,
            Some("w1".into()),
            Some("firefox".into()),
            None,
            test_display(),
        );
        assert_eq!(r1.obs_id, 1);
        assert!(store.validate_at(1, t0 + Duration::from_secs(5)).is_ok());

        // Superseding observation makes obs_id=1 stale
        let r2 = store.issue_at(
            t0 + Duration::from_secs(6),
            Some("w1".into()),
            Some("firefox".into()),
            None,
            test_display(),
        );
        assert_eq!(r2.obs_id, 2);
        assert!(matches!(
            store.validate_at(1, t0 + Duration::from_secs(7)),
            Err(PcError::Conflict(_))
        ));

        // Expiration after TTL
        assert!(matches!(
            store.validate_at(2, t0 + Duration::from_secs(20)),
            Err(PcError::Conflict(_))
        ));
    }

    #[test]
    fn test_rate_limiting_two_actions_per_sec() {
        let limiter = ActionRateLimiter::new(2);
        let t0 = Instant::now();

        assert!(limiter.check_and_record_at(t0).is_ok());
        assert!(
            limiter
                .check_and_record_at(t0 + Duration::from_millis(200))
                .is_ok()
        );
        // 3rd action within 1 second MUST be rate-limited
        let third = limiter.check_and_record_at(t0 + Duration::from_millis(400));
        assert!(matches!(third, Err(PcError::RateLimited(_))));

        // After 1 second elapses from first action, next action succeeds
        assert!(
            limiter
                .check_and_record_at(t0 + Duration::from_millis(1001))
                .is_ok()
        );
    }

    #[test]
    fn test_sensitive_window_blanking_and_hard_block() {
        let sensitive_cases = [
            ("keepassxc", "Vault.kdbx - KeePassXC"),
            ("bitwarden", "Bitwarden Password Manager"),
            ("1password", "1Password"),
            ("kwalletmanager5", "KWallet"),
            ("polkit-kde-authentication-agent-1", "Authentication Required"),
            ("pinentry-qt", "GPG Pinentry"),
            ("ssh-askpass", "OpenSSH Passphrase"),
            ("firefox", "PC Admin Console - http://127.0.0.1:8788/"),
        ];

        for (app_id, title) in sensitive_cases {
            // Even if explicitly listed in allowlist, sensitive windows MUST be hard-blocked!
            let state = test_state(ComputerScope::Act, vec![app_id.to_string()]);
            let windows = vec![WindowMeta {
                window_id: "0x100".to_string(),
                app_id: app_id.to_string(),
                title: title.to_string(),
                focused: true,
                geometry: None,
                is_sensitive: false,
            }];
            let engine = make_engine(state, windows, vec![]);
            let caller = test_caller(ComputerScope::Act, false);

            // desktop_list_windows redacts title & marks is_sensitive = true
            let list = engine.desktop_list_windows(&caller).unwrap();
            assert_eq!(list.windows.len(), 1);
            assert!(list.windows[0].is_sensitive);
            assert_eq!(list.windows[0].title, REDACTED_WINDOW_TITLE);

            // desktop_observe blanks screenshot, tree, OCR, and sets obs_id = 0
            let obs = engine
                .desktop_observe(&caller, ObserveRequest::default())
                .unwrap();
            assert!(obs.blanked, "expected blanking for {app_id}");
            assert_eq!(obs.obs_id, 0);
            assert!(obs.capture.image_base64.is_none());
            assert!(obs.ui_tree.elements.is_empty());
            assert!(obs.grounding_text.contains("[BLANKED]"));
        }
    }

    #[test]
    fn test_allowlist_enforcement() {
        let state = test_state(ComputerScope::Act, vec!["firefox".to_string()]);
        let caller = test_caller(ComputerScope::Act, false);

        // Unlisted app (alacritty) is forbidden
        let blocked_windows = vec![WindowMeta {
            window_id: "w1".to_string(),
            app_id: "alacritty".to_string(),
            title: "Terminal".to_string(),
            focused: true,
            geometry: None,
            is_sensitive: false,
        }];
        let engine_blocked = make_engine(state.clone(), blocked_windows, vec![]);
        let res = engine_blocked.desktop_observe(&caller, ObserveRequest::default());
        assert!(matches!(res, Err(PcError::Forbidden(_))));

        // Listed app (firefox) is allowed
        let allowed_windows = vec![WindowMeta {
            window_id: "w2".to_string(),
            app_id: "firefox".to_string(),
            title: "Docs - Mozilla Firefox".to_string(),
            focused: true,
            geometry: None,
            is_sensitive: false,
        }];
        let engine_allowed = make_engine(state, allowed_windows, vec![]);
        let obs = engine_allowed
            .desktop_observe(&caller, ObserveRequest::default())
            .unwrap();
        assert!(!obs.blanked);
        assert_eq!(obs.obs_id, 1);
    }

    #[test]
    fn test_panic_kill_switch_and_scope_enforcement() {
        let state = test_state(ComputerScope::Act, vec!["firefox".to_string()]);
        let windows = vec![WindowMeta {
            window_id: "w1".to_string(),
            app_id: "firefox".to_string(),
            title: "Firefox".to_string(),
            focused: true,
            geometry: None,
            is_sensitive: false,
        }];
        let nodes = vec![RawUiNode {
            role: "push-button".to_string(),
            name: "Submit".to_string(),
            description: None,
            states: vec!["enabled".to_string(), "focusable".to_string()],
            bounds_px: Some(PhysicalRect {
                x: 200,
                y: 300,
                width: 120,
                height: 40,
            }),
            value: None,
        }];
        let engine = make_engine(state.clone(), windows, nodes);

        // Observe-only caller can observe, cannot click
        let observe_caller = test_caller(ComputerScope::Observe, false);
        let obs = engine
            .desktop_observe(&observe_caller, ObserveRequest::default())
            .unwrap();
        assert_eq!(obs.obs_id, 1);

        let click_err = engine.desktop_click(
            &observe_caller,
            ClickRequest {
                obs_id: obs.obs_id,
                element_id: Some(1),
                x: None,
                y: None,
                button: MouseButton::Left,
                kind: ClickKind::Single,
            },
        );
        assert!(matches!(click_err, Err(PcError::Forbidden(_))));

        // Act caller succeeds before kill-switch
        let act_caller = test_caller(ComputerScope::Act, false);
        let click_ok = engine
            .desktop_click(
                &act_caller,
                ClickRequest {
                    obs_id: obs.obs_id,
                    element_id: Some(1),
                    x: None,
                    y: None,
                    button: MouseButton::Left,
                    kind: ClickKind::Single,
                },
            )
            .unwrap();
        assert!(click_ok.ok);

        // Trigger panic kill-switch -> both observe and act immediately return Locked
        state.computer_paused.store(true, Ordering::Release);
        assert!(matches!(
            engine.desktop_observe(&act_caller, ObserveRequest::default()),
            Err(PcError::Locked(_))
        ));
        assert!(matches!(
            engine.desktop_type(
                &act_caller,
                TypeRequest {
                    obs_id: obs.obs_id,
                    text: "hello".to_string(),
                    press_enter: false,
                }
            ),
            Err(PcError::Locked(_))
        ));
    }

    #[test]
    fn test_gemini_web_text_grounding_and_ocr_tsv_parser() {
        let state = test_state(ComputerScope::Act, vec![]);
        let windows = vec![WindowMeta {
            window_id: "w1".to_string(),
            app_id: "code".to_string(),
            title: "PC - Visual Studio Code".to_string(),
            focused: true,
            geometry: None,
            is_sensitive: false,
        }];
        let engine = make_engine(state, windows, vec![]);
        let web_caller = test_caller(ComputerScope::Act, true);

        // Gemini Web caller gets omitted ImageContent but full OCR + structured text grounding
        let obs = engine
            .desktop_observe(&web_caller, ObserveRequest::default())
            .unwrap();
        assert!(obs.capture.image_base64.is_none());
        assert_eq!(obs.capture.ocr_text.as_deref(), Some("Save Changes"));
        assert!(obs.grounding_text.contains("Save Changes"));

        // Verify wait_and_verify matches expected_text and issues fresh obs_id
        let verified = engine
            .desktop_wait_and_verify(
                &web_caller,
                WaitAndVerifyRequest {
                    delay_ms: 0,
                    timeout_ms: 0,
                    expected_text: Some("save changes".to_string()),
                    window_id: None,
                    include_image: false,
                },
            )
            .unwrap();
        assert!(verified.matched);
        assert_eq!(verified.observation.obs_id, 2);

        // Stale obs_id=1 rejected on scroll
        let stale_scroll = engine.desktop_scroll(
            &web_caller,
            ScrollRequest {
                obs_id: 1,
                x: 500,
                y: 500,
                direction: ScrollDirection::Down,
                amount: 3,
            },
        );
        assert!(matches!(stale_scroll, Err(PcError::Conflict(_))));

        // Valid obs_id=2 works for window_manage
        let wm_ok = engine
            .desktop_window_manage(
                &web_caller,
                WindowManageRequest {
                    obs_id: 2,
                    window_id: "w1".to_string(),
                    action: WindowAction::Focus,
                },
            )
            .unwrap();
        assert!(wm_ok.ok);

        // Pure Tesseract TSV parser check
        let mapper = CoordinateMapper::new(1000, 1000, 1.0);
        let tsv = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n\
                   5\t1\t1\t1\t1\t1\t100\t200\t80\t20\t95.0\tHello\n\
                   5\t1\t1\t1\t1\t2\t190\t200\t90\t20\t92.5\tWorld\n";
        let (joined, blocks) = parse_tesseract_tsv(tsv, &mapper);
        assert_eq!(joined, "Hello World");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].text, "Hello");
    }
}
