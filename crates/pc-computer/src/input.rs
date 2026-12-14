use std::process::Command;

use pc_core::PcError;
use serde::{Deserialize, Serialize};

use crate::detect::{DisplaySession, PhysicalPoint};

/// Maximum text length accepted by `desktop_type` in a single action.
pub const MAX_TYPE_TEXT_LEN: usize = 4096;

/// Mouse button for `desktop_click`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MouseButton {
    #[default]
    Left,
    Right,
    Middle,
}

impl MouseButton {
    fn xdotool_code(self) -> &'static str {
        match self {
            Self::Left => "1",
            Self::Middle => "2",
            Self::Right => "3",
        }
    }

    fn ydotool_code(self) -> &'static str {
        match self {
            Self::Left => "0xC0",
            Self::Right => "0xC1",
            Self::Middle => "0xC2",
        }
    }
}

/// Click multiplicity for `desktop_click`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClickKind {
    #[default]
    Single,
    Double,
    Triple,
}

impl ClickKind {
    fn repeat_count(self) -> u32 {
        match self {
            Self::Single => 1,
            Self::Double => 2,
            Self::Triple => 3,
        }
    }
}

/// Scroll direction for `desktop_scroll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScrollDirection {
    Up,
    Down,
    Left,
    Right,
}

impl ScrollDirection {
    fn xdotool_button(self) -> &'static str {
        match self {
            Self::Up => "4",
            Self::Down => "5",
            Self::Left => "6",
            Self::Right => "7",
        }
    }
}

/// Window management operation for `desktop_window_manage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowAction {
    Focus,
    Minimize,
    Maximize,
    Restore,
    Close,
}

/// Validates user-supplied text before dispatching to any OS input backend.
pub fn validate_input_text(text: &str) -> Result<(), PcError> {
    if text.is_empty() {
        return Err(PcError::InvalidInput(
            "desktop_type text cannot be empty".to_string(),
        ));
    }
    if text.len() > MAX_TYPE_TEXT_LEN {
        return Err(PcError::InvalidInput(format!(
            "desktop_type text exceeds maximum length of {MAX_TYPE_TEXT_LEN} bytes"
        )));
    }
    if text.contains('\0') {
        return Err(PcError::InvalidInput(
            "desktop_type text cannot contain NUL bytes".to_string(),
        ));
    }
    Ok(())
}

/// Trait abstracting guarded desktop input dispatch across Wayland and X11.
pub trait InputBackend: Send + Sync {
    fn click(
        &self,
        session: DisplaySession,
        point: PhysicalPoint,
        button: MouseButton,
        kind: ClickKind,
    ) -> Result<String, PcError>;

    fn type_text(
        &self,
        session: DisplaySession,
        text: &str,
        press_enter: bool,
    ) -> Result<String, PcError>;

    fn scroll(
        &self,
        session: DisplaySession,
        point: PhysicalPoint,
        direction: ScrollDirection,
        amount: u32,
    ) -> Result<String, PcError>;

    fn manage_window(
        &self,
        session: DisplaySession,
        window_id: &str,
        action: WindowAction,
    ) -> Result<String, PcError>;
}

/// Runtime Linux input dispatch adapter supporting:
/// - KDE Plasma / Wayland via `ydotool` (`uinput`/`libei`) and `kdotool`
/// - X11 via `xdotool` (`XTEST`) and `wmctrl`
///
/// Uses direct `Command::arg` invocation (zero shell interpolation) and requires no C GUI headers.
#[derive(Debug, Default)]
pub struct LinuxInputBackend;

impl LinuxInputBackend {
    /// Creates a new Linux runtime input adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl InputBackend for LinuxInputBackend {
    fn click(
        &self,
        session: DisplaySession,
        point: PhysicalPoint,
        button: MouseButton,
        kind: ClickKind,
    ) -> Result<String, PcError> {
        match session {
            DisplaySession::Headless => Err(PcError::Conflict(
                "cannot dispatch mouse click in a headless session".to_string(),
            )),
            DisplaySession::WaylandKdePlasma | DisplaySession::WaylandGeneric => {
                let move_status = Command::new("ydotool")
                    .args([
                        "mousemove",
                        "--absolute",
                        "-x",
                        &point.x.to_string(),
                        "-y",
                        &point.y.to_string(),
                    ])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!(
                            "Wayland input backend (ydotool/libei) unavailable: {e}"
                        ))
                    })?;
                if !move_status.success() {
                    return Err(PcError::Internal(
                        "ydotool mousemove failed (ensure ydotoold or RemoteDesktop/libei is running)"
                            .to_string(),
                    ));
                }

                for _ in 0..kind.repeat_count() {
                    let click_status = Command::new("ydotool")
                        .args(["click", button.ydotool_code()])
                        .status()
                        .map_err(|e| PcError::Internal(format!("ydotool click failed: {e}")))?;
                    if !click_status.success() {
                        return Err(PcError::Internal(
                            "ydotool click returned non-zero exit status".to_string(),
                        ));
                    }
                }
                Ok("wayland-ydotool".to_string())
            }
            DisplaySession::X11 => {
                let status = Command::new("xdotool")
                    .args([
                        "mousemove",
                        "--sync",
                        &point.x.to_string(),
                        &point.y.to_string(),
                        "click",
                        "--repeat",
                        &kind.repeat_count().to_string(),
                        button.xdotool_code(),
                    ])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!(
                            "X11 input backend (xdotool/XTEST) unavailable: {e}"
                        ))
                    })?;
                if !status.success() {
                    return Err(PcError::Internal(
                        "xdotool click returned non-zero exit status".to_string(),
                    ));
                }
                Ok("x11-xdotool".to_string())
            }
        }
    }

    fn type_text(
        &self,
        session: DisplaySession,
        text: &str,
        press_enter: bool,
    ) -> Result<String, PcError> {
        validate_input_text(text)?;
        match session {
            DisplaySession::Headless => Err(PcError::Conflict(
                "cannot dispatch keyboard input in a headless session".to_string(),
            )),
            DisplaySession::WaylandKdePlasma | DisplaySession::WaylandGeneric => {
                let status = Command::new("ydotool")
                    .args(["type", "--", text])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!(
                            "Wayland keyboard backend (ydotool/libei) unavailable: {e}"
                        ))
                    })?;
                if !status.success() {
                    return Err(PcError::Internal(
                        "ydotool type returned non-zero exit status".to_string(),
                    ));
                }
                if press_enter {
                    let enter_status = Command::new("ydotool")
                        .args(["key", "28:1", "28:0"])
                        .status()
                        .map_err(|e| {
                            PcError::Internal(format!("ydotool enter key failed: {e}"))
                        })?;
                    if !enter_status.success() {
                        return Err(PcError::Internal(
                            "ydotool enter key returned non-zero exit status".to_string(),
                        ));
                    }
                }
                Ok("wayland-ydotool".to_string())
            }
            DisplaySession::X11 => {
                let status = Command::new("xdotool")
                    .args(["type", "--clearmodifiers", "--", text])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!(
                            "X11 keyboard backend (xdotool/XTEST) unavailable: {e}"
                        ))
                    })?;
                if !status.success() {
                    return Err(PcError::Internal(
                        "xdotool type returned non-zero exit status".to_string(),
                    ));
                }
                if press_enter {
                    let enter_status = Command::new("xdotool")
                        .args(["key", "--clearmodifiers", "Return"])
                        .status()
                        .map_err(|e| {
                            PcError::Internal(format!("xdotool Return key failed: {e}"))
                        })?;
                    if !enter_status.success() {
                        return Err(PcError::Internal(
                            "xdotool Return key returned non-zero exit status".to_string(),
                        ));
                    }
                }
                Ok("x11-xdotool".to_string())
            }
        }
    }

    fn scroll(
        &self,
        session: DisplaySession,
        point: PhysicalPoint,
        direction: ScrollDirection,
        amount: u32,
    ) -> Result<String, PcError> {
        let clamped_amount = amount.clamp(1, 50);
        match session {
            DisplaySession::Headless => Err(PcError::Conflict(
                "cannot dispatch scroll input in a headless session".to_string(),
            )),
            DisplaySession::WaylandKdePlasma | DisplaySession::WaylandGeneric => {
                let move_status = Command::new("ydotool")
                    .args([
                        "mousemove",
                        "--absolute",
                        "-x",
                        &point.x.to_string(),
                        "-y",
                        &point.y.to_string(),
                    ])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!(
                            "Wayland scroll backend (ydotool/libei) unavailable: {e}"
                        ))
                    })?;
                if !move_status.success() {
                    return Err(PcError::Internal(
                        "ydotool mousemove for scroll failed".to_string(),
                    ));
                }

                let (axis, delta) = match direction {
                    ScrollDirection::Up => ("-y", clamped_amount as i32),
                    ScrollDirection::Down => ("-y", -(clamped_amount as i32)),
                    ScrollDirection::Right => ("-x", clamped_amount as i32),
                    ScrollDirection::Left => ("-x", -(clamped_amount as i32)),
                };
                let status = Command::new("ydotool")
                    .args(["mousemove", "--wheel", axis, &delta.to_string()])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!("ydotool wheel scroll failed: {e}"))
                    })?;
                if !status.success() {
                    return Err(PcError::Internal(
                        "ydotool wheel scroll returned non-zero exit status".to_string(),
                    ));
                }
                Ok("wayland-ydotool".to_string())
            }
            DisplaySession::X11 => {
                let status = Command::new("xdotool")
                    .args([
                        "mousemove",
                        "--sync",
                        &point.x.to_string(),
                        &point.y.to_string(),
                        "click",
                        "--repeat",
                        &clamped_amount.to_string(),
                        direction.xdotool_button(),
                    ])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!(
                            "X11 scroll backend (xdotool/XTEST) unavailable: {e}"
                        ))
                    })?;
                if !status.success() {
                    return Err(PcError::Internal(
                        "xdotool scroll returned non-zero exit status".to_string(),
                    ));
                }
                Ok("x11-xdotool".to_string())
            }
        }
    }

    fn manage_window(
        &self,
        session: DisplaySession,
        window_id: &str,
        action: WindowAction,
    ) -> Result<String, PcError> {
        let window_id = window_id.trim();
        if window_id.is_empty() {
            return Err(PcError::InvalidInput(
                "window_id cannot be empty".to_string(),
            ));
        }
        match session {
            DisplaySession::Headless => Err(PcError::Conflict(
                "cannot manage windows in a headless session".to_string(),
            )),
            DisplaySession::WaylandKdePlasma => {
                let subcmd = match action {
                    WindowAction::Focus => "windowactivate",
                    WindowAction::Minimize => "windowminimize",
                    WindowAction::Maximize => "windowraise",
                    WindowAction::Restore => "windowactivate",
                    WindowAction::Close => "windowclose",
                };
                let status = Command::new("kdotool")
                    .args([subcmd, window_id])
                    .status()
                    .map_err(|e| {
                        PcError::Internal(format!(
                            "KDE Wayland window manager tool (kdotool) unavailable: {e}"
                        ))
                    })?;
                if !status.success() {
                    return Err(PcError::Internal(format!(
                        "kdotool {subcmd} returned non-zero exit status"
                    )));
                }
                Ok("kde-kdotool".to_string())
            }
            DisplaySession::WaylandGeneric | DisplaySession::X11 => {
                let mut cmd = Command::new("wmctrl");
                match action {
                    WindowAction::Focus => {
                        cmd.args(["-i", "-a", window_id]);
                    }
                    WindowAction::Minimize => {
                        cmd.args(["-i", "-r", window_id, "-b", "add,hidden"]);
                    }
                    WindowAction::Maximize => {
                        cmd.args([
                            "-i",
                            "-r",
                            window_id,
                            "-b",
                            "add,maximized_vert,maximized_horz",
                        ]);
                    }
                    WindowAction::Restore => {
                        cmd.args([
                            "-i",
                            "-r",
                            window_id,
                            "-b",
                            "remove,hidden,maximized_vert,maximized_horz",
                        ]);
                    }
                    WindowAction::Close => {
                        cmd.args(["-i", "-c", window_id]);
                    }
                }
                let status = cmd.status().map_err(|e| {
                    PcError::Internal(format!("window manager tool (wmctrl) unavailable: {e}"))
                })?;
                if !status.success() {
                    return Err(PcError::Internal(
                        "wmctrl window action returned non-zero exit status".to_string(),
                    ));
                }
                Ok("x11-wmctrl".to_string())
            }
        }
    }
}
