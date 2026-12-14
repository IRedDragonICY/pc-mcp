use std::fmt::Write as _;
use std::process::Command;

use pc_core::PcError;
use serde::{Deserialize, Serialize};

use crate::detect::{CoordinateMapper, DisplaySession, NormalizedRect, PhysicalRect};
use crate::guard::WindowMeta;

/// Default maximum number of interactive UI elements retained in a pruned AT-SPI2 tree.
pub const DEFAULT_MAX_ELEMENTS: usize = 200;

/// Interactive AT-SPI2 roles retained during tree pruning even without explicit focus.
const INTERACTIVE_ROLES: &[&str] = &[
    "push-button",
    "toggle-button",
    "check-box",
    "radio-button",
    "menu-item",
    "check-menu-item",
    "radio-menu-item",
    "combo-box",
    "text",
    "entry",
    "password-text",
    "link",
    "page-tab",
    "tab",
    "list-item",
    "tree-item",
    "slider",
    "spin-button",
    "table-cell",
    "heading",
    "document-web",
    "terminal",
];

/// Raw accessibility node before pruning and ephemeral ID assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawUiNode {
    pub role: String,
    pub name: String,
    pub description: Option<String>,
    pub states: Vec<String>,
    pub bounds_px: Option<PhysicalRect>,
    pub value: Option<String>,
}

/// Pruned interactive UI element with an ephemeral integer `element_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiElement {
    /// Ephemeral integer identifier valid only for the current `obs_id`.
    pub element_id: u32,
    pub role: String,
    pub name: String,
    pub description: Option<String>,
    pub states: Vec<String>,
    pub bounds_norm: Option<NormalizedRect>,
    pub bounds_px: Option<PhysicalRect>,
    pub value: Option<String>,
    pub interactive: bool,
}

/// Structured pruned AT-SPI2 UI tree for a desktop window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiTree {
    pub app_name: String,
    pub window_title: String,
    pub source: String,
    pub total_nodes_scanned: usize,
    pub elements: Vec<UiElement>,
}

impl UiTree {
    /// Creates an empty degraded UI tree when no graphical session or AT-SPI2 bus is available.
    #[must_use]
    pub fn degraded(app_name: impl Into<String>, window_title: impl Into<String>, reason: &str) -> Self {
        Self {
            app_name: app_name.into(),
            window_title: window_title.into(),
            source: format!("degraded:{reason}"),
            total_nodes_scanned: 0,
            elements: Vec::new(),
        }
    }

    /// Finds an element by its ephemeral `element_id`.
    #[must_use]
    pub fn find_element(&self, element_id: u32) -> Option<&UiElement> {
        self.elements.iter().find(|e| e.element_id == element_id)
    }

    /// Formats the pruned UI tree into compact structured text for LLM grounding (including Gemini Web).
    #[must_use]
    pub fn to_compact_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "UI Tree (source={}, app=\"{}\", window=\"{}\", elements={}/{}):",
            self.source,
            self.app_name,
            self.window_title,
            self.elements.len(),
            self.total_nodes_scanned
        );
        if self.elements.is_empty() {
            let _ = writeln!(out, "  (no interactive AT-SPI2 elements available)");
            return out;
        }
        for el in &self.elements {
            let _ = write!(out, "  [#{}] {} \"{}\"", el.element_id, el.role, el.name);
            if let Some(bounds) = el.bounds_norm {
                let _ = write!(
                    out,
                    " @({},{},{}x{})",
                    bounds.x, bounds.y, bounds.width, bounds.height
                );
            }
            if let Some(val) = &el.value {
                if !val.is_empty() {
                    let _ = write!(out, " val=\"{val}\"");
                }
            }
            if !el.states.is_empty() {
                let _ = write!(out, " [{}]", el.states.join(","));
            }
            let _ = writeln!(out);
        }
        out
    }
}

/// Prunes raw AT-SPI2 nodes into bounded interactive [`UiElement`]s with ephemeral integer IDs.
///
/// - Filters out invisible or non-interactive empty layout containers.
/// - Redacts values on `password-text` fields.
/// - Normalizes bounding boxes into `0..=1000` space via `mapper`.
#[must_use]
pub fn prune_ui_nodes(
    raw_nodes: &[RawUiNode],
    mapper: &CoordinateMapper,
    max_elements: usize,
) -> Vec<UiElement> {
    let cap = max_elements.max(1);
    let mut elements = Vec::with_capacity(raw_nodes.len().min(cap));
    let mut next_id: u32 = 1;

    for node in raw_nodes {
        if elements.len() >= cap {
            break;
        }

        let role_lower = node.role.trim().to_ascii_lowercase();
        let is_hidden = node
            .states
            .iter()
            .any(|s| s.eq_ignore_ascii_case("defunct") || s.eq_ignore_ascii_case("invisible"));
        if is_hidden {
            continue;
        }

        let is_interactive_role = INTERACTIVE_ROLES.contains(&role_lower.as_str());
        let is_focusable = node.states.iter().any(|s| {
            s.eq_ignore_ascii_case("focusable")
                || s.eq_ignore_ascii_case("focused")
                || s.eq_ignore_ascii_case("editable")
                || s.eq_ignore_ascii_case("clickable")
        });
        let interactive = is_interactive_role || is_focusable;
        let has_label = !node.name.trim().is_empty()
            || node
                .value
                .as_deref()
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);

        if !interactive && !has_label {
            continue;
        }
        if !interactive && matches!(role_lower.as_str(), "filler" | "panel" | "frame" | "separator") {
            continue;
        }

        let value = if role_lower == "password-text" {
            Some("[REDACTED]".to_string())
        } else {
            node.value.clone()
        };

        let bounds_norm = node.bounds_px.map(|r| mapper.rect_to_normalized(r));

        elements.push(UiElement {
            element_id: next_id,
            role: role_lower,
            name: node.name.trim().to_string(),
            description: node.description.clone(),
            states: node.states.clone(),
            bounds_norm,
            bounds_px: node.bounds_px,
            value,
            interactive,
        });
        next_id = next_id.saturating_add(1);
    }

    elements
}

/// Trait abstracting Linux window enumeration and AT-SPI2 UI tree inspection.
pub trait A11yBackend: Send + Sync {
    /// Lists currently open desktop windows.
    fn list_windows(&self, session: DisplaySession) -> Result<Vec<WindowMeta>, PcError>;

    /// Captures and prunes the AT-SPI2 interactive UI tree for the specified or focused window.
    fn capture_tree(
        &self,
        session: DisplaySession,
        window_id: Option<&str>,
        mapper: &CoordinateMapper,
        max_elements: usize,
    ) -> Result<UiTree, PcError>;
}

/// Runtime Linux D-Bus / AT-SPI2 / window manager adapter requiring zero C GUI compile-time headers.
#[derive(Debug, Default)]
pub struct LinuxA11yBackend;

impl LinuxA11yBackend {
    /// Creates a new Linux runtime accessibility adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl A11yBackend for LinuxA11yBackend {
    fn list_windows(&self, session: DisplaySession) -> Result<Vec<WindowMeta>, PcError> {
        if !session.is_graphical() {
            return Ok(Vec::new());
        }

        // Try kdotool on KDE Plasma Wayland first, then wmctrl on X11/XWayland.
        if session == DisplaySession::WaylandKdePlasma {
            if let Some(windows) = list_windows_kdotool() {
                return Ok(windows);
            }
        }

        if let Some(windows) = list_windows_wmctrl() {
            return Ok(windows);
        }

        Ok(Vec::new())
    }

    fn capture_tree(
        &self,
        session: DisplaySession,
        window_id: Option<&str>,
        mapper: &CoordinateMapper,
        max_elements: usize,
    ) -> Result<UiTree, PcError> {
        if !session.is_graphical() {
            return Ok(UiTree::degraded(
                "headless",
                window_id.unwrap_or("none"),
                "no-graphical-session",
            ));
        }

        // Probe AT-SPI2 registry via gdbus to verify D-Bus accessibility bus availability.
        if !probe_atspi_bus() {
            return Ok(UiTree::degraded(
                "unknown",
                window_id.unwrap_or("active"),
                "atspi-bus-unavailable",
            ));
        }

        // Query interactive elements via python3 pyatspi if present on the desktop host.
        if let Some((app_name, win_title, raw_nodes)) = query_pyatspi_tree(window_id, max_elements)
        {
            let total = raw_nodes.len();
            let elements = prune_ui_nodes(&raw_nodes, mapper, max_elements);
            return Ok(UiTree {
                app_name,
                window_title: win_title,
                source: "at-spi2".to_string(),
                total_nodes_scanned: total,
                elements,
            });
        }

        Ok(UiTree::degraded(
            "unknown",
            window_id.unwrap_or("active"),
            "atspi-adapter-unavailable",
        ))
    }
}

fn probe_atspi_bus() -> bool {
    let Ok(output) = Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.a11y.Bus",
            "--object-path",
            "/org/a11y/bus",
            "--method",
            "org.a11y.Bus.GetAddress",
        ])
        .output()
    else {
        return false;
    };
    output.status.success() && !output.stdout.is_empty()
}

fn list_windows_kdotool() -> Option<Vec<WindowMeta>> {
    let active_id = Command::new("kdotool")
        .arg("getactivewindow")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    let output = Command::new("kdotool")
        .args(["search", "--name", ".*"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }

    let mut windows = Vec::new();
    for wid in String::from_utf8_lossy(&output.stdout).lines() {
        let wid = wid.trim();
        if wid.is_empty() {
            continue;
        }
        let title = Command::new("kdotool")
            .args(["getwindowname", wid])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let app_id = Command::new("kdotool")
            .args(["getwindowclassname", wid])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|| "unknown".to_string());

        windows.push(WindowMeta {
            window_id: wid.to_string(),
            app_id,
            title,
            focused: !active_id.is_empty() && wid == active_id,
            geometry: None,
            is_sensitive: false,
        });
    }
    Some(windows)
}

fn list_windows_wmctrl() -> Option<Vec<WindowMeta>> {
    let output = Command::new("wmctrl")
        .args(["-l", "-x", "-G"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Some(parse_wmctrl_output(&text))
}

/// Parses `wmctrl -l -x -G` output lines into [`WindowMeta`] records.
#[must_use]
pub fn parse_wmctrl_output(text: &str) -> Vec<WindowMeta> {
    let mut windows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Format: <wid> <desktop> <x> <y> <w> <h> <wm_class> <host> <title...>
        if parts.len() < 9 {
            continue;
        }
        let wid = parts[0].to_string();
        let geometry = match (
            parts[2].parse::<i32>(),
            parts[3].parse::<i32>(),
            parts[4].parse::<u32>(),
            parts[5].parse::<u32>(),
        ) {
            (Ok(x), Ok(y), Ok(width), Ok(height)) => Some(PhysicalRect {
                x,
                y,
                width,
                height,
            }),
            _ => None,
        };
        let app_id = parts[6].to_string();
        let title = parts[8..].join(" ");
        windows.push(WindowMeta {
            window_id: wid,
            app_id,
            title,
            focused: false,
            geometry,
            is_sensitive: false,
        });
    }
    windows
}

fn query_pyatspi_tree(
    window_title_filter: Option<&str>,
    max_elements: usize,
) -> Option<(String, String, Vec<RawUiNode>)> {
    const PYATSPI_SNIPPET: &str = r#"
import json, sys
try:
    import pyatspi
except Exception:
    sys.exit(2)
limit = int(sys.argv[1]) if len(sys.argv) > 1 else 200
desktop = pyatspi.Registry.getDesktop(0)
nodes = []
app_name = "unknown"
win_title = "active"
def walk(acc, depth):
    if len(nodes) >= limit * 2 or depth > 12:
        return
    try:
        role = acc.getRoleName()
        name = acc.name or ""
        states = [s.value_nick for s in acc.getState().getStates()]
        bounds = None
        try:
            comp = acc.queryComponent()
            ext = comp.getExtents(pyatspi.DESKTOP_COORDS)
            if ext.width > 0 and ext.height > 0:
                bounds = {"x": ext.x, "y": ext.y, "width": ext.width, "height": ext.height}
        except Exception:
            pass
        nodes.append({"role": role, "name": name, "description": acc.description or None, "states": states, "bounds_px": bounds, "value": None})
        for i in range(acc.childCount):
            walk(acc[i], depth + 1)
    except Exception:
        pass
for app in desktop:
    try:
        for win in app:
            st = [s.value_nick for s in win.getState().getStates()]
            if "active" in st:
                app_name = app.name or "unknown"
                win_title = win.name or "active"
                walk(win, 0)
                break
        if nodes:
            break
    except Exception:
        continue
print(json.dumps({"app_name": app_name, "window_title": win_title, "nodes": nodes}))
"#;

    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(PYATSPI_SNIPPET).arg(max_elements.to_string());
    if let Some(filter) = window_title_filter {
        cmd.arg(filter);
    }

    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }

    #[derive(Deserialize)]
    struct PyAtspiPayload {
        app_name: String,
        window_title: String,
        nodes: Vec<RawUiNode>,
    }

    let parsed: PyAtspiPayload = serde_json::from_slice(&output.stdout).ok()?;
    Some((parsed.app_name, parsed.window_title, parsed.nodes))
}
