use std::env;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pc_core::PcError;
use std::sync::Mutex;
use serde::{Deserialize, Serialize};

/// Maximum normalized coordinate value along both X and Y axes.
pub const NORMALIZED_MAX: u32 = 1000;

/// Default observation freshness time-to-live (30 seconds).
pub const DEFAULT_OBS_TTL: Duration = Duration::from_secs(30);

/// Detected Linux graphical session type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplaySession {
    /// KDE Plasma running on Wayland.
    WaylandKdePlasma,
    /// Non-KDE Wayland compositor.
    WaylandGeneric,
    /// Traditional X11 session.
    X11,
    /// No active graphical session detected (headless/SSH/container).
    Headless,
}

impl DisplaySession {
    /// Returns true if a graphical session (Wayland or X11) is active.
    #[must_use]
    pub fn is_graphical(self) -> bool {
        !matches!(self, Self::Headless)
    }

    /// Returns true if the session is Wayland-based.
    #[must_use]
    pub fn is_wayland(self) -> bool {
        matches!(self, Self::WaylandKdePlasma | Self::WaylandGeneric)
    }
}

/// Active display geometry and DPI scale information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayInfo {
    /// Detected Linux display session type.
    pub session: DisplaySession,
    /// Raw desktop environment identifier (e.g., `KDE`, `GNOME`, `headless`).
    pub desktop_env: String,
    /// Physical screen width in pixels.
    pub width_px: u32,
    /// Physical screen height in pixels.
    pub height_px: u32,
    /// DPI scale factor (e.g., `1.0`, `1.25`, `1.5`, `2.0`).
    pub scale_factor: f64,
}

impl Default for DisplayInfo {
    fn default() -> Self {
        Self {
            session: DisplaySession::Headless,
            desktop_env: "headless".to_string(),
            width_px: 1920,
            height_px: 1080,
            scale_factor: 1.0,
        }
    }
}

impl DisplayInfo {
    /// Constructs a [`CoordinateMapper`] for this display's geometry and DPI scale.
    #[must_use]
    pub fn coordinate_mapper(&self) -> CoordinateMapper {
        CoordinateMapper::new(self.width_px, self.height_px, self.scale_factor)
    }
}

/// Pure environment-based display session detection (unit-testable without mutating process env).
#[must_use]
pub fn detect_session_from_env(
    xdg_session_type: Option<&str>,
    xdg_current_desktop: Option<&str>,
    kde_full_session: Option<&str>,
    wayland_display: Option<&str>,
    x11_display: Option<&str>,
) -> (DisplaySession, String) {
    let session_type = xdg_session_type.unwrap_or("").trim().to_ascii_lowercase();
    let desktop = xdg_current_desktop.unwrap_or("").trim();
    let desktop_lower = desktop.to_ascii_lowercase();
    let is_kde = desktop_lower.contains("kde")
        || desktop_lower.contains("plasma")
        || kde_full_session
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

    let has_wayland = wayland_display.map(|v| !v.trim().is_empty()).unwrap_or(false);
    let has_x11 = x11_display.map(|v| !v.trim().is_empty()).unwrap_or(false);

    let session = if session_type == "wayland" || (session_type.is_empty() && has_wayland) {
        if is_kde {
            DisplaySession::WaylandKdePlasma
        } else {
            DisplaySession::WaylandGeneric
        }
    } else if session_type == "x11" || (session_type.is_empty() && has_x11) {
        DisplaySession::X11
    } else if has_wayland {
        if is_kde {
            DisplaySession::WaylandKdePlasma
        } else {
            DisplaySession::WaylandGeneric
        }
    } else if has_x11 {
        DisplaySession::X11
    } else {
        DisplaySession::Headless
    };

    let desktop_env = if !desktop.is_empty() {
        desktop.to_string()
    } else if is_kde {
        "KDE".to_string()
    } else if session == DisplaySession::Headless {
        "headless".to_string()
    } else {
        "unknown".to_string()
    };

    (session, desktop_env)
}

/// Parses DPI scale factor from standard Linux environment variables.
#[must_use]
pub fn detect_scale_from_env(qt_scale: Option<&str>, gdk_scale: Option<&str>) -> f64 {
    for candidate in [qt_scale, gdk_scale].into_iter().flatten() {
        if let Ok(parsed) = candidate.trim().parse::<f64>() {
            if parsed.is_finite() && (0.5..=8.0).contains(&parsed) {
                return parsed;
            }
        }
    }
    1.0
}

/// Detects the current Linux display session, resolution, and DPI scale at runtime.
/// Never panics on headless systems; falls back to safe defaults.
pub fn detect_display() -> DisplayInfo {
    let xdg_session_type = env::var("XDG_SESSION_TYPE").ok();
    let xdg_current_desktop = env::var("XDG_CURRENT_DESKTOP").ok();
    let kde_full_session = env::var("KDE_FULL_SESSION").ok();
    let wayland_display = env::var("WAYLAND_DISPLAY").ok();
    let x11_display = env::var("DISPLAY").ok();
    let qt_scale = env::var("QT_SCALE_FACTOR").ok();
    let gdk_scale = env::var("GDK_SCALE").ok();

    let (session, desktop_env) = detect_session_from_env(
        xdg_session_type.as_deref(),
        xdg_current_desktop.as_deref(),
        kde_full_session.as_deref(),
        wayland_display.as_deref(),
        x11_display.as_deref(),
    );
    let mut scale_factor = detect_scale_from_env(qt_scale.as_deref(), gdk_scale.as_deref());
    let mut width_px = 1920u32;
    let mut height_px = 1080u32;

    match session {
        DisplaySession::WaylandKdePlasma => {
            if let Some((w, h, s)) = probe_kscreen_doctor() {
                width_px = w;
                height_px = h;
                if s >= 0.5 && s <= 8.0 {
                    scale_factor = s;
                }
            }
        }
        DisplaySession::X11 => {
            if let Some((w, h)) = probe_xrandr() {
                width_px = w;
                height_px = h;
            }
        }
        DisplaySession::WaylandGeneric => {
            if let Some((w, h)) = probe_xrandr() {
                width_px = w;
                height_px = h;
            }
        }
        DisplaySession::Headless => {}
    }

    DisplayInfo {
        session,
        desktop_env,
        width_px,
        height_px,
        scale_factor,
    }
}

fn probe_kscreen_doctor() -> Option<(u32, u32, f64)> {
    let output = Command::new("kscreen-doctor")
        .arg("-o")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_kscreen_output(&text)
}

/// Parses primary geometry and scale from `kscreen-doctor -o` output.
#[must_use]
pub fn parse_kscreen_output(text: &str) -> Option<(u32, u32, f64)> {
    let mut dims: Option<(u32, u32)> = None;
    let mut scale: f64 = 1.0;

    for line in text.lines() {
        let trimmed = line.trim();
        if dims.is_none() {
            if let Some(idx) = trimmed.find("Geometry:") {
                let rest = trimmed[idx + "Geometry:".len()..].trim();
                // Format typically: "0,0 2560x1440"
                for token in rest.split_whitespace() {
                    if let Some((w_str, h_str)) = token.split_once('x') {
                        if let (Ok(w), Ok(h)) = (w_str.parse::<u32>(), h_str.parse::<u32>()) {
                            if w > 0 && h > 0 {
                                dims = Some((w, h));
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Some(idx) = trimmed.find("Scale:") {
            let rest = trimmed[idx + "Scale:".len()..].trim();
            if let Some(token) = rest.split_whitespace().next() {
                if let Ok(parsed) = token.parse::<f64>() {
                    if parsed.is_finite() && (0.5..=8.0).contains(&parsed) {
                        scale = parsed;
                    }
                }
            }
        }
    }

    dims.map(|(w, h)| (w, h, scale))
}

fn probe_xrandr() -> Option<(u32, u32)> {
    let output = Command::new("xrandr")
        .arg("--current")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_xrandr_output(&text)
}

/// Parses current screen resolution from `xrandr --current` output.
#[must_use]
pub fn parse_xrandr_output(text: &str) -> Option<(u32, u32)> {
    for line in text.lines() {
        if let Some(idx) = line.find("current ") {
            let rest = &line[idx + "current ".len()..];
            let mut parts = rest.split_whitespace();
            let w_str = parts.next()?;
            let _x = parts.next()?;
            let h_raw = parts.next()?;
            let h_str = h_raw.trim_end_matches(',');
            if let (Ok(w), Ok(h)) = (w_str.parse::<u32>(), h_str.parse::<u32>()) {
                if w > 0 && h > 0 {
                    return Some((w, h));
                }
            }
        }
    }
    None
}

/// Normalized coordinate in `0..=1000` space (resolution-independent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedPoint {
    pub x: u32,
    pub y: u32,
}

/// Physical (or logical) screen pixel coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalPoint {
    pub x: i32,
    pub y: i32,
}

/// Normalized bounding box in `0..=1000` space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl NormalizedRect {
    /// Returns the center point of this rectangle in normalized coordinates.
    #[must_use]
    pub fn center(&self) -> NormalizedPoint {
        NormalizedPoint {
            x: self.x.saturating_add(self.width / 2).min(NORMALIZED_MAX),
            y: self.y.saturating_add(self.height / 2).min(NORMALIZED_MAX),
        }
    }
}

/// Physical pixel bounding box.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Maps between normalized `0..=1000` model coordinates and physical/logical display pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoordinateMapper {
    width_px: u32,
    height_px: u32,
    scale_factor: f64,
}

impl CoordinateMapper {
    /// Creates a new mapper with physical dimensions and DPI scale factor.
    #[must_use]
    pub fn new(width_px: u32, height_px: u32, scale_factor: f64) -> Self {
        let safe_w = width_px.max(1);
        let safe_h = height_px.max(1);
        let safe_scale = if scale_factor.is_finite() && scale_factor >= 0.5 && scale_factor <= 8.0 {
            scale_factor
        } else {
            1.0
        };
        Self {
            width_px: safe_w,
            height_px: safe_h,
            scale_factor: safe_scale,
        }
    }

    /// Physical display width in pixels.
    #[must_use]
    pub fn width_px(&self) -> u32 {
        self.width_px
    }

    /// Physical display height in pixels.
    #[must_use]
    pub fn height_px(&self) -> u32 {
        self.height_px
    }

    /// Active DPI scale factor.
    #[must_use]
    pub fn scale_factor(&self) -> f64 {
        self.scale_factor
    }

    /// Converts a normalized `0..=1000` coordinate to physical display pixels.
    pub fn to_physical(&self, pt: NormalizedPoint) -> Result<PhysicalPoint, PcError> {
        if pt.x > NORMALIZED_MAX || pt.y > NORMALIZED_MAX {
            return Err(PcError::InvalidInput(format!(
                "normalized coordinates ({}, {}) out of bounds 0..={NORMALIZED_MAX}",
                pt.x, pt.y
            )));
        }

        let max_x = self.width_px.saturating_sub(1);
        let max_y = self.height_px.saturating_sub(1);
        let px = ((f64::from(pt.x) / f64::from(NORMALIZED_MAX)) * f64::from(max_x)).round();
        let py = ((f64::from(pt.y) / f64::from(NORMALIZED_MAX)) * f64::from(max_y)).round();

        Ok(PhysicalPoint {
            x: (px as i64).clamp(0, i64::from(max_x)) as i32,
            y: (py as i64).clamp(0, i64::from(max_y)) as i32,
        })
    }

    /// Converts a normalized `0..=1000` coordinate to DPI-scaled logical coordinates.
    pub fn to_logical(&self, pt: NormalizedPoint) -> Result<PhysicalPoint, PcError> {
        let phys = self.to_physical(pt)?;
        let lx = (f64::from(phys.x) / self.scale_factor).round();
        let ly = (f64::from(phys.y) / self.scale_factor).round();
        Ok(PhysicalPoint {
            x: lx.max(0.0) as i32,
            y: ly.max(0.0) as i32,
        })
    }

    /// Converts a physical pixel coordinate into normalized `0..=1000` space.
    #[must_use]
    pub fn physical_to_normalized(&self, pt: PhysicalPoint) -> NormalizedPoint {
        let max_x = self.width_px.saturating_sub(1).max(1);
        let max_y = self.height_px.saturating_sub(1).max(1);
        let cx = pt.x.clamp(0, max_x as i32) as f64;
        let cy = pt.y.clamp(0, max_y as i32) as f64;

        let nx = ((cx / f64::from(max_x)) * f64::from(NORMALIZED_MAX)).round() as u32;
        let ny = ((cy / f64::from(max_y)) * f64::from(NORMALIZED_MAX)).round() as u32;
        NormalizedPoint {
            x: nx.min(NORMALIZED_MAX),
            y: ny.min(NORMALIZED_MAX),
        }
    }

    /// Converts a physical bounding rectangle into normalized `0..=1000` space.
    #[must_use]
    pub fn rect_to_normalized(&self, rect: PhysicalRect) -> NormalizedRect {
        let tl = self.physical_to_normalized(PhysicalPoint {
            x: rect.x,
            y: rect.y,
        });
        let br = self.physical_to_normalized(PhysicalPoint {
            x: rect.x.saturating_add(rect.width as i32),
            y: rect.y.saturating_add(rect.height as i32),
        });
        NormalizedRect {
            x: tl.x,
            y: tl.y,
            width: br.x.saturating_sub(tl.x),
            height: br.y.saturating_sub(tl.y),
        }
    }
}

/// Snapshot metadata bound to a monotonically increasing `obs_id` token.
#[derive(Debug, Clone)]
pub struct ObservationRecord {
    pub obs_id: u64,
    pub created_at: Instant,
    pub window_id: Option<String>,
    pub app_id: Option<String>,
    pub window_title: Option<String>,
    pub display: DisplayInfo,
}

/// Monotonic `obs_id` freshness token store ensuring actions only target the latest fresh observation.
#[derive(Debug)]
pub struct ObservationStore {
    next_id: AtomicU64,
    ttl: Duration,
    latest: Mutex<Option<ObservationRecord>>,
}

impl ObservationStore {
    /// Creates a new store with the given freshness TTL.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            ttl,
            latest: Mutex::new(None),
        }
    }

    /// Issues a new monotonically increasing `obs_id` stamped with `Instant::now()`.
    pub fn issue(
        &self,
        window_id: Option<String>,
        app_id: Option<String>,
        window_title: Option<String>,
        display: DisplayInfo,
    ) -> ObservationRecord {
        self.issue_at(Instant::now(), window_id, app_id, window_title, display)
    }

    /// Issues a new monotonically increasing `obs_id` at a specific timestamp (for deterministic tests).
    pub fn issue_at(
        &self,
        now: Instant,
        window_id: Option<String>,
        app_id: Option<String>,
        window_title: Option<String>,
        display: DisplayInfo,
    ) -> ObservationRecord {
        let obs_id = self.next_id.fetch_add(1, Ordering::AcqRel);
        let record = ObservationRecord {
            obs_id,
            created_at: now,
            window_id,
            app_id,
            window_title,
            display,
        };
        let mut guard = self.latest.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(record.clone());
        record
    }

    /// Validates that `obs_id` matches the latest observation and has not expired.
    pub fn validate(&self, obs_id: u64) -> Result<ObservationRecord, PcError> {
        self.validate_at(obs_id, Instant::now())
    }

    /// Validates `obs_id` against a specific timestamp (for deterministic tests).
    pub fn validate_at(&self, obs_id: u64, now: Instant) -> Result<ObservationRecord, PcError> {
        if obs_id == 0 {
            return Err(PcError::InvalidInput(
                "obs_id must be a positive observation token from desktop_observe".to_string(),
            ));
        }

        let guard = self.latest.lock().unwrap_or_else(|e| e.into_inner());
        let Some(record) = guard.as_ref() else {
            return Err(PcError::Conflict(
                "no active desktop observation; call desktop_observe first".to_string(),
            ));
        };

        if record.obs_id != obs_id {
            return Err(PcError::Conflict(format!(
                "stale obs_id {obs_id}: latest observation is {}; re-run desktop_observe",
                record.obs_id
            )));
        }

        let age = now.saturating_duration_since(record.created_at);
        if age > self.ttl {
            return Err(PcError::Conflict(format!(
                "expired obs_id {obs_id} (age {}ms > ttl {}ms); re-run desktop_observe",
                age.as_millis(),
                self.ttl.as_millis()
            )));
        }

        Ok(record.clone())
    }

    /// Invalidates the latest observation token (e.g., when a sensitive window is encountered).
    pub fn invalidate(&self) {
        let mut guard = self.latest.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    /// Returns the most recently issued observation ID, if any.
    #[must_use]
    pub fn latest_id(&self) -> Option<u64> {
        self.latest.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|r| r.obs_id)
    }
}

impl Default for ObservationStore {
    fn default() -> Self {
        Self::new(DEFAULT_OBS_TTL)
    }
}
