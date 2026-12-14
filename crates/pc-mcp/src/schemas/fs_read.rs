//! Compact JSON schemas for read-only local Linux PC workspace tools.

use pc_core::{ComputerScope, SecurityProfile};
use serde_json::{Value, json};

use super::{ToolAnnotations, ToolDescriptor, ToolPolicy, ToolSpec};

/// Returns the 7 read-only filesystem and workspace inspection tool specs.
#[must_use]
pub fn specs() -> Vec<ToolSpec> {
    let ro_spec = |name: &'static str, description: &'static str, input_schema: Value| -> ToolSpec {
        ToolSpec {
            policy: ToolPolicy {
                name,
                required_profile: SecurityProfile::ReadOnly,
                required_computer_scope: ComputerScope::Disabled,
                is_write: false,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name,
                title: super::tool_title(name),
                description,
                input_schema,
                annotations: ToolAnnotations {
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
        }
    };

    vec![
        ro_spec(
            "workspace_info",
            "List mounted workspace directories, access modes, and write-pause status on the user's local Linux PC.",
            json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        ),
        ro_spec(
            "fs_list",
            "List files and directories inside a workspace on the user's local Linux PC with depth capping and cursor pagination.",
            json!({
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "path": { "type": "string" },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 8 },
                    "cursor": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "include_hidden": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        ),
        ro_spec(
            "fs_read",
            "Read a bounded UTF-8 file slice on the user's local Linux PC with SHA-256 ETag caching and secret redaction.",
            json!({
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 },
                    "max_bytes": { "type": "integer", "minimum": 1, "maximum": 524288 },
                    "known_etag": { "type": "string" }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        ),
        ro_spec(
            "fs_read_batch",
            "Read multiple files on the user's local Linux PC in one call using max-min fair byte budgeting.",
            json!({
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "workspace": { "type": "string" },
                                "path": { "type": "string" },
                                "start_line": { "type": "integer", "minimum": 1 },
                                "end_line": { "type": "integer", "minimum": 1 },
                                "known_etag": { "type": "string" }
                            },
                            "required": ["path"],
                            "additionalProperties": false
                        },
                        "minItems": 1,
                        "maxItems": 50
                    },
                    "total_byte_budget": { "type": "integer", "minimum": 1, "maximum": 524288 }
                },
                "required": ["items"],
                "additionalProperties": false
            }),
        ),
        ro_spec(
            "fs_outline",
            "Extract code symbols and Markdown headings from a file on the user's local Linux PC.",
            json!({
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "path": { "type": "string" },
                    "max_symbols": { "type": "integer", "minimum": 1, "maximum": 1000 }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        ),
        ro_spec(
            "fs_search",
            "Search file contents with ripgrep-grade literal or regex matching across a workspace on the user's local Linux PC.",
            json!({
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "query": { "type": "string" },
                    "path": { "type": "string" },
                    "glob": { "type": "string" },
                    "is_regex": { "type": "boolean" },
                    "case_sensitive": { "type": "boolean" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 2000 },
                    "max_bytes": { "type": "integer", "minimum": 1024, "maximum": 2097152 },
                    "context_lines": { "type": "integer", "minimum": 0, "maximum": 5 }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        ),
        ro_spec(
            "fs_glob",
            "Find files matching a gitignore-aware glob pattern on the user's local Linux PC, optionally sorted by modification time.",
            json!({
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "pattern": { "type": "string" },
                    "path": { "type": "string" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 2000 },
                    "sort_by_mtime": { "type": "boolean" }
                },
                "required": ["pattern"],
                "additionalProperties": false
            }),
        ),
    ]
}
