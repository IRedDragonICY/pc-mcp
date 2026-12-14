//! Compact, token-efficient JSON Schemas for all PC workspace, exec, and
//! Linux computer-use tools, plus a pre-serialized `Arc<[u8]>` cache keyed by
//! `(SecurityProfile, ComputerScope, bool /*enable_desktop*/, bool /*enable_all_tools*/)`
//! for zero-allocation `tools/list` hot paths.

pub mod desktop;
pub mod exec;
pub mod fs_read;
pub mod fs_write;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use pc_core::{ComputerScope, SecurityProfile};
use serde::Serialize;
use serde_json::{Value, json};

use crate::protocol::CacheMeta;

/// Access-control policy for a single MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolPolicy {
    pub name: &'static str,
    pub required_profile: SecurityProfile,
    pub required_computer_scope: ComputerScope,
    pub is_write: bool,
    pub requires_desktop: bool,
    pub requires_all_tools: bool,
}

/// MCP tool annotations (hints for client UX and confirmation prompts).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

/// Compact MCP tool descriptor serialized inside `tools/list`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDescriptor {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

/// Returns a human-readable display title for an MCP tool (recommended by ChatGPT Apps & MCP spec).
#[must_use]
pub(crate) fn tool_title(name: &str) -> &'static str {
    match name {
        "workspace_info" => "Workspace Info",
        "fs_list" => "List Directory",
        "fs_read" => "Read File",
        "fs_read_batch" => "Read Files Batch",
        "fs_outline" => "File Outline",
        "fs_search" => "Search Files",
        "fs_glob" => "Find Files (Glob)",
        "fs_edit" => "Edit File",
        "fs_write" => "Write File",
        "fs_replace_batch" => "Batch Replace",
        "fs_move" => "Move or Rename File",
        "fs_delete" => "Delete File",
        "fs_patch" => "Apply Patch",
        "shell_run" => "Run Shell Command",
        "python_run" => "Run Python",
        "git" => "Git",
        "exec_manage" => "Manage Background Sessions",
        "exec_run" => "Run Executable",
        "desktop_list_windows" => "List Desktop Windows",
        "desktop_observe" => "Observe Desktop",
        "desktop_wait_and_verify" => "Wait and Verify Desktop",
        "desktop_click" => "Desktop Click",
        "desktop_type" => "Desktop Type",
        "desktop_scroll" => "Desktop Scroll",
        "desktop_window_manage" => "Manage Desktop Window",
        _ => "PC Tool",
    }
}

/// Combined policy and MCP descriptor for a single tool.
#[derive(Debug)]
pub struct ToolSpec {
    pub policy: ToolPolicy,
    pub descriptor: ToolDescriptor,
}

/// Builds the active list of tool specifications for the given feature flags.
#[must_use]
pub fn build_tool_specs(enable_desktop: bool, enable_all_tools: bool) -> Vec<ToolSpec> {
    let mut specs = Vec::with_capacity(26);
    specs.extend(fs_read::specs());
    specs.extend(fs_write::specs(enable_all_tools));
    specs.extend(exec::specs(enable_all_tools));
    specs.extend(desktop::specs(enable_desktop));
    specs
}

/// Looks up the static access policy for `name` across all 26 known tools.
///
/// Returns `None` for unknown tools (fail-closed).
#[must_use]
pub fn tool_policy(name: &str) -> Option<ToolPolicy> {
    static POLICIES: OnceLock<HashMap<&'static str, ToolPolicy>> = OnceLock::new();
    let map = POLICIES.get_or_init(|| {
        build_tool_specs(true, true)
            .into_iter()
            .map(|spec| (spec.policy.name, spec.policy))
            .collect()
    });
    map.get(name).copied()
}

/// Pre-serialized `tools/list` JSON result cache keyed by
/// `(SecurityProfile, ComputerScope, bool /*enable_desktop*/, bool /*enable_all_tools*/)`.
///
/// All 36 combinations are pre-serialized into `Arc<[u8]>` so every `tools/list`
/// call is zero-allocation on the hot path.
#[derive(Debug)]
pub struct SchemaCache {
    entries: HashMap<(SecurityProfile, ComputerScope, bool, bool), Arc<[u8]>>,
}

impl Default for SchemaCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SchemaCache {
    /// Builds and pre-warms the cache for all 36
    /// `(SecurityProfile, ComputerScope, enable_desktop, enable_all_tools)` combinations.
    #[must_use]
    pub fn new() -> Self {
        let mut entries = HashMap::with_capacity(36);

        let profiles = [
            SecurityProfile::ReadOnly,
            SecurityProfile::Standard,
            SecurityProfile::Elevated,
        ];
        let scopes = [
            ComputerScope::Disabled,
            ComputerScope::Observe,
            ComputerScope::Act,
        ];

        for enable_desktop in [false, true] {
            for enable_all_tools in [false, true] {
                let specs = build_tool_specs(enable_desktop, enable_all_tools);
                for profile in profiles {
                    for scope in scopes {
                        let bytes = serialize_tools_list(
                            &specs,
                            profile,
                            scope,
                            enable_desktop,
                            enable_all_tools,
                        );
                        entries.insert(
                            (profile, scope, enable_desktop, enable_all_tools),
                            bytes,
                        );
                    }
                }
            }
        }

        Self { entries }
    }

    /// Returns the pre-serialized `tools/list` JSON result payload for
    /// `(profile, scope, enable_desktop, enable_all_tools)`.
    ///
    /// Hot path performs only a `DashMap` lookup and an `Arc::clone` (zero heap allocations).
    #[must_use]
    pub fn get(
        &self,
        profile: SecurityProfile,
        scope: ComputerScope,
        enable_desktop: bool,
        enable_all_tools: bool,
    ) -> Arc<[u8]> {
        let key = (profile, scope, enable_desktop, enable_all_tools);
        if let Some(entry) = self.entries.get(&key) {
            return Arc::clone(entry);
        }

        let specs = build_tool_specs(enable_desktop, enable_all_tools);
        let bytes = serialize_tools_list(
            &specs,
            profile,
            scope,
            enable_desktop,
            enable_all_tools,
        );
        bytes
    }
}

fn serialize_tools_list(
    all_specs: &[ToolSpec],
    profile: SecurityProfile,
    scope: ComputerScope,
    enable_desktop: bool,
    enable_all_tools: bool,
) -> Arc<[u8]> {
    let tools: Vec<&ToolDescriptor> = all_specs
        .iter()
        .filter(|spec| {
            spec.policy.required_profile <= profile
                && spec.policy.required_computer_scope <= scope
                && (!spec.policy.requires_desktop || enable_desktop)
                && (!spec.policy.requires_all_tools || enable_all_tools)
        })
        .map(|spec| &spec.descriptor)
        .collect();

    let payload = json!({
        "tools": tools,
        "_meta": CacheMeta::caller_default(),
    });

    match serde_json::to_vec(&payload) {
        Ok(vec) => Arc::from(vec),
        Err(_) => Arc::from(br#"{"tools":[]}"#.as_slice()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn schema_cache_returns_same_arc_pointer_on_hot_path() {
        let cache = SchemaCache::new();
        let first = cache.get(SecurityProfile::ReadOnly, ComputerScope::Disabled, false, false);
        let second = cache.get(SecurityProfile::ReadOnly, ComputerScope::Disabled, false, false);
        assert!(Arc::ptr_eq(&first, &second));

        let parsed: Value = serde_json::from_slice(&first).expect("valid json");
        assert_eq!(parsed["_meta"]["ttlMs"], 60_000);
        assert_eq!(parsed["_meta"]["cacheScope"], "caller");
    }

    #[test]
    fn schema_cache_filters_by_profile_scope_and_feature_flags() {
        let cache = SchemaCache::new();

        let ro_disabled: Value = serde_json::from_slice(&cache.get(
            SecurityProfile::ReadOnly,
            ComputerScope::Disabled,
            false,
            false,
        ))
        .expect("valid json");
        let ro_names: Vec<&str> = ro_disabled["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();

        assert!(ro_names.contains(&"fs_read"));
        assert!(!ro_names.contains(&"checkpoint"));
        assert!(ro_names.contains(&"git"));
        assert!(!ro_names.contains(&"fs_edit"));
        assert!(!ro_names.contains(&"desktop_observe"));

        // Desktop tools hidden when enable_desktop=false even if scope is Observe.
        let ro_observe_no_flag: Value = serde_json::from_slice(&cache.get(
            SecurityProfile::ReadOnly,
            ComputerScope::Observe,
            false,
            false,
        ))
        .expect("valid json");
        let observe_no_flag_names: Vec<&str> = ro_observe_no_flag["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(!observe_no_flag_names.contains(&"desktop_observe"));

        // Desktop tools visible when enable_desktop=true and scope is Observe.
        let ro_observe_flag: Value = serde_json::from_slice(&cache.get(
            SecurityProfile::ReadOnly,
            ComputerScope::Observe,
            true,
            false,
        ))
        .expect("valid json");
        let observe_flag_names: Vec<&str> = ro_observe_flag["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(observe_flag_names.contains(&"desktop_list_windows"));
        assert!(observe_flag_names.contains(&"desktop_observe"));
        assert!(observe_flag_names.contains(&"desktop_wait_and_verify"));
        assert!(!observe_flag_names.contains(&"desktop_click"));

        // All 25 active tools visible when Elevated + Act + enable_desktop + enable_all_tools.
        let full: Value = serde_json::from_slice(&cache.get(
            SecurityProfile::Elevated,
            ComputerScope::Act,
            true,
            true,
        ))
        .expect("valid json");
        let full_names: Vec<&str> = full["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();

        assert_eq!(full_names.len(), 25);
        assert!(!full_names.contains(&"checkpoint"));
        assert!(full_names.contains(&"desktop_click"));
        assert!(full_names.contains(&"desktop_window_manage"));
    }

    #[test]
    fn tool_policy_covers_all_25_tools_and_excludes_checkpoint() {
        let all = build_tool_specs(true, true);
        assert_eq!(all.len(), 25);

        assert!(tool_policy("checkpoint").is_none());
        assert!(tool_policy("checkpoint_list").is_none());
        assert!(tool_policy("checkpoint_diff").is_none());
        assert!(tool_policy("checkpoint_restore").is_none());
        assert!(tool_policy("nonexistent_tool").is_none());
    }
}
