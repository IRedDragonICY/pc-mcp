//! Compact JSON Schemas for local Linux PC desktop (KDE Plasma Wayland) computer-use tools.

use pc_core::{ComputerScope, SecurityProfile};
use serde_json::json;

use super::{ToolAnnotations, ToolDescriptor, ToolPolicy, ToolSpec};

/// Builds the 7 local Linux PC desktop tool specifications when `enable_desktop` is true.
/// Returns an empty vector immediately when desktop tools are disabled.
#[must_use]
pub fn specs(enable_desktop: bool) -> Vec<ToolSpec> {
    if !enable_desktop {
        return Vec::new();
    }

    let ro_ann = ToolAnnotations {
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    };
    let act_ann = ToolAnnotations {
        read_only_hint: false,
        destructive_hint: true,
        idempotent_hint: false,
        open_world_hint: true,
    };

    vec![
        ToolSpec {
            policy: ToolPolicy {
                name: "desktop_list_windows",
                required_profile: SecurityProfile::ReadOnly,
                required_computer_scope: ComputerScope::Observe,
                is_write: false,
                requires_desktop: true,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "desktop_list_windows",
                title: super::tool_title("desktop_list_windows"),
                description: "List open windows on the user's local Linux PC desktop (KDE Plasma Wayland), flagging sensitive windows with redacted titles.",
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                annotations: ro_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "desktop_observe",
                required_profile: SecurityProfile::ReadOnly,
                required_computer_scope: ComputerScope::Observe,
                is_write: false,
                requires_desktop: true,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "desktop_observe",
                title: super::tool_title("desktop_observe"),
                description: "Observe the user's local Linux PC desktop (KDE Plasma Wayland) by capturing the AT-SPI2 UI tree, offline OCR grounding, fresh obs_id token, and optional screenshot.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "window_id": { "type": "string" },
                        "include_image": { "type": "boolean" },
                        "include_ocr": { "type": "boolean" },
                        "max_elements": { "type": "integer", "minimum": 1, "maximum": 500 },
                        "max_width": { "type": "integer", "minimum": 64, "maximum": 3840 },
                        "max_height": { "type": "integer", "minimum": 64, "maximum": 2160 },
                        "max_bytes": { "type": "integer", "minimum": 1024, "maximum": 1048576 },
                        "format": { "type": "string", "enum": ["png", "webp"] }
                    },
                    "additionalProperties": false
                }),
                annotations: ro_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "desktop_wait_and_verify",
                required_profile: SecurityProfile::ReadOnly,
                required_computer_scope: ComputerScope::Observe,
                is_write: false,
                requires_desktop: true,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "desktop_wait_and_verify",
                title: super::tool_title("desktop_wait_and_verify"),
                description: "Wait and re-observe the user's local Linux PC desktop (KDE Plasma Wayland) until expected_text appears or the bounded timeout elapses.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "delay_ms": { "type": "integer", "minimum": 0, "maximum": 10000 },
                        "timeout_ms": { "type": "integer", "minimum": 0, "maximum": 10000 },
                        "expected_text": { "type": "string" },
                        "window_id": { "type": "string" },
                        "include_image": { "type": "boolean" }
                    },
                    "additionalProperties": false
                }),
                annotations: ro_ann,
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "desktop_click",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Act,
                is_write: true,
                requires_desktop: true,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "desktop_click",
                title: super::tool_title("desktop_click"),
                description: "Click a UI element by AT-SPI2 element_id or normalized (0..1000) coordinates on the user's local Linux PC desktop (KDE Plasma Wayland) using a fresh obs_id.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "obs_id": { "type": "integer", "minimum": 1 },
                        "element_id": { "type": "integer", "minimum": 0 },
                        "x": { "type": "integer", "minimum": 0, "maximum": 1000 },
                        "y": { "type": "integer", "minimum": 0, "maximum": 1000 },
                        "button": { "type": "string", "enum": ["left", "right", "middle"] },
                        "kind": { "type": "string", "enum": ["single", "double", "triple"] }
                    },
                    "required": ["obs_id"],
                    "additionalProperties": false
                }),
                annotations: act_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "desktop_type",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Act,
                is_write: true,
                requires_desktop: true,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "desktop_type",
                title: super::tool_title("desktop_type"),
                description: "Type text into an allowlisted window on the user's local Linux PC desktop (KDE Plasma Wayland) using a fresh obs_id.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "obs_id": { "type": "integer", "minimum": 1 },
                        "text": { "type": "string" },
                        "press_enter": { "type": "boolean" }
                    },
                    "required": ["obs_id", "text"],
                    "additionalProperties": false
                }),
                annotations: act_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "desktop_scroll",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Act,
                is_write: true,
                requires_desktop: true,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "desktop_scroll",
                title: super::tool_title("desktop_scroll"),
                description: "Scroll at normalized (0..1000) coordinates inside an allowlisted window on the user's local Linux PC desktop (KDE Plasma Wayland) using a fresh obs_id.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "obs_id": { "type": "integer", "minimum": 1 },
                        "x": { "type": "integer", "minimum": 0, "maximum": 1000 },
                        "y": { "type": "integer", "minimum": 0, "maximum": 1000 },
                        "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                        "amount": { "type": "integer", "minimum": 1, "maximum": 50 }
                    },
                    "required": ["obs_id", "x", "y", "direction"],
                    "additionalProperties": false
                }),
                annotations: act_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "desktop_window_manage",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Act,
                is_write: true,
                requires_desktop: true,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "desktop_window_manage",
                title: super::tool_title("desktop_window_manage"),
                description: "Focus, minimize, maximize, restore, or close an allowlisted window on the user's local Linux PC desktop (KDE Plasma Wayland) using a fresh obs_id.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "obs_id": { "type": "integer", "minimum": 1 },
                        "window_id": { "type": "string" },
                        "action": { "type": "string", "enum": ["focus", "minimize", "maximize", "restore", "close"] }
                    },
                    "required": ["obs_id", "window_id", "action"],
                    "additionalProperties": false
                }),
                annotations: act_ann,
            },
        },
    ]
}
