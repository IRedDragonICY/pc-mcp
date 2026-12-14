use pc_core::{ComputerScope, SecurityProfile};
use serde_json::json;

use super::{ToolAnnotations, ToolDescriptor, ToolPolicy, ToolSpec};

/// Returns the workspace file-mutation MCP tool specifications.
///
/// Always includes the 5 default write tools (`fs_edit`, `fs_write`, `fs_replace_batch`,
/// `fs_move`, `fs_delete`). Includes `fs_patch` only when `enable_all_tools` is `true`.
#[must_use]
pub fn specs(enable_all_tools: bool) -> Vec<ToolSpec> {
    let mut tools = vec![
        ToolSpec {
            policy: ToolPolicy {
                name: "fs_edit",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "fs_edit",
                title: super::tool_title("fs_edit"),
                description: "Edit a text file in a writable workspace on the user's local Linux PC via exact old_string to new_string replacement.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": {
                            "type": "string",
                            "description": "Target workspace alias (optional when a default workspace is configured)."
                        },
                        "path": {
                            "type": "string",
                            "description": "Workspace-relative path to the UTF-8 file to edit."
                        },
                        "old_string": {
                            "type": "string",
                            "description": "Exact existing text to search for."
                        },
                        "new_string": {
                            "type": "string",
                            "description": "Replacement text."
                        },
                        "replace_all": {
                            "type": "boolean",
                            "default": false,
                            "description": "Replace every occurrence instead of requiring a single unique match."
                        }
                    },
                    "required": ["path", "old_string", "new_string"],
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations {
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "fs_write",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "fs_write",
                title: super::tool_title("fs_write"),
                description: "Create or overwrite a UTF-8 file in a writable workspace on the user's local Linux PC, optionally creating parent directories.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": {
                            "type": "string",
                            "description": "Target workspace alias (optional when a default workspace is configured)."
                        },
                        "path": {
                            "type": "string",
                            "description": "Workspace-relative path to create or overwrite."
                        },
                        "content": {
                            "type": "string",
                            "description": "Full UTF-8 file contents to write."
                        },
                        "create_dirs": {
                            "type": "boolean",
                            "default": true,
                            "description": "Create missing parent directories inside the workspace (default true)."
                        }
                    },
                    "required": ["path", "content"],
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations {
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "fs_replace_batch",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "fs_replace_batch",
                title: super::tool_title("fs_replace_batch"),
                description: "Perform a literal or regex find-and-replace across multiple workspace files on the user's local Linux PC with optional dry-run preview.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": {
                            "type": "string",
                            "description": "Target workspace alias (optional when a default workspace is configured)."
                        },
                        "path": {
                            "type": "string",
                            "description": "Optional workspace-relative subdirectory to scope the search."
                        },
                        "query": {
                            "type": "string",
                            "description": "Literal string or regex pattern to match."
                        },
                        "replacement": {
                            "type": "string",
                            "description": "Replacement text (supports capture groups when is_regex is true)."
                        },
                        "is_regex": {
                            "type": "boolean",
                            "default": false,
                            "description": "Interpret query as a regular expression."
                        },
                        "glob": {
                            "type": "string",
                            "description": "Optional glob pattern restricting which files are modified (e.g. '*.rs')."
                        },
                        "dry_run": {
                            "type": "boolean",
                            "default": false,
                            "description": "Preview matching files and replacement counts without writing to disk."
                        },
                        "max_files": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 500,
                            "description": "Maximum number of files to modify (default 100, max 500)."
                        }
                    },
                    "required": ["query", "replacement"],
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations {
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "fs_move",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "fs_move",
                title: super::tool_title("fs_move"),
                description: "Move or rename a file inside a writable workspace on the user's local Linux PC.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": {
                            "type": "string",
                            "description": "Target workspace alias (optional when a default workspace is configured)."
                        },
                        "from_path": {
                            "type": "string",
                            "description": "Workspace-relative source file path."
                        },
                        "to_path": {
                            "type": "string",
                            "description": "Workspace-relative destination file path."
                        },
                        "overwrite": {
                            "type": "boolean",
                            "default": false,
                            "description": "Allow replacing an existing regular file at to_path (snapshotted before overwrite)."
                        }
                    },
                    "required": ["from_path", "to_path"],
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations {
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "fs_delete",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "fs_delete",
                title: super::tool_title("fs_delete"),
                description: "Delete a regular file inside a writable workspace on the user's local Linux PC.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": {
                            "type": "string",
                            "description": "Target workspace alias (optional when a default workspace is configured)."
                        },
                        "path": {
                            "type": "string",
                            "description": "Workspace-relative path of the regular file to delete."
                        },
                        "expected_sha256": {
                            "type": "string",
                            "description": "Optional 64-char hex SHA-256 checksum required to match before deletion."
                        }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations {
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
        },
    ];

    if enable_all_tools {
        tools.push(ToolSpec {
            policy: ToolPolicy {
                name: "fs_patch",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: true,
            },
            descriptor: ToolDescriptor {
                name: "fs_patch",
                title: super::tool_title("fs_patch"),
                description: "Atomically apply one or more search-or-line-range patch hunks to a workspace file on the user's local Linux PC with SHA-256 conflict checking.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": {
                            "type": "string",
                            "description": "Target workspace alias (optional when a default workspace is configured)."
                        },
                        "path": {
                            "type": "string",
                            "description": "Workspace-relative path to the UTF-8 file to patch."
                        },
                        "expected_sha256": {
                            "type": "string",
                            "description": "Required 64-char hex SHA-256 checksum of the file before patching."
                        },
                        "hunks": {
                            "type": "array",
                            "minItems": 1,
                            "description": "Ordered list of search/replace or 1-indexed line-range hunks.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "search": {
                                        "type": "string",
                                        "description": "Exact substring to replace (mutually exclusive with start_line/end_line)."
                                    },
                                    "start_line": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "description": "1-indexed inclusive start line (requires end_line)."
                                    },
                                    "end_line": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "description": "1-indexed inclusive end line (requires start_line)."
                                    },
                                    "replace": {
                                        "type": "string",
                                        "description": "Replacement text for the matched substring or line range."
                                    },
                                    "replace_all": {
                                        "type": "boolean",
                                        "default": false,
                                        "description": "Replace all occurrences of search when using substring mode."
                                    }
                                },
                                "required": ["replace"],
                                "additionalProperties": false
                            }
                        }
                    },
                    "required": ["path", "expected_sha256", "hunks"],
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations {
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
        });
    }

    tools
}
