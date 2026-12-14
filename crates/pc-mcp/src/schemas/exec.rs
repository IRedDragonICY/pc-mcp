//! Compact JSON schemas for local Linux PC command, Python, Git, and job-management tools.

use pc_core::{ComputerScope, SecurityProfile};
use serde_json::json;

use super::{ToolAnnotations, ToolDescriptor, ToolPolicy, ToolSpec};

/// Returns execution, Python, Git, and background job management tool specifications.
#[must_use]
pub fn specs(enable_all_tools: bool) -> Vec<ToolSpec> {
    let exec_ann = ToolAnnotations {
        read_only_hint: false,
        destructive_hint: true,
        idempotent_hint: false,
        open_world_hint: true,
    };

    let mut tools = vec![
        ToolSpec {
            policy: ToolPolicy {
                name: "shell_run",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "shell_run",
                title: super::tool_title("shell_run"),
                description: "Run a bash shell command inside a workspace on the user's local Linux PC with optional working directory, timeout, and background execution.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": { "type": "string" },
                        "command": { "type": "string" },
                        "cwd": { "type": "string" },
                        "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 },
                        "max_output_bytes": { "type": "integer", "minimum": 1, "maximum": 262144 },
                        "background": { "type": "boolean" }
                    },
                    "required": ["command"],
                    "additionalProperties": false
                }),
                annotations: exec_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "python_run",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "python_run",
                title: super::tool_title("python_run"),
                description: "Run a multi-line Python script via stdin on the user's local Linux PC, auto-detecting a workspace virtual environment.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": { "type": "string" },
                        "code": { "type": "string" },
                        "cwd": { "type": "string" },
                        "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 },
                        "max_output_bytes": { "type": "integer", "minimum": 1, "maximum": 262144 }
                    },
                    "required": ["code"],
                    "additionalProperties": false
                }),
                annotations: exec_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "git",
                required_profile: SecurityProfile::ReadOnly,
                required_computer_scope: ComputerScope::Disabled,
                is_write: false,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "git",
                title: super::tool_title("git"),
                description: "Run a git subcommand directly in a workspace on the user's local Linux PC with output compaction and secret redaction.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": { "type": "string" },
                        "args": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                        "cwd": { "type": "string" },
                        "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 },
                        "max_bytes": { "type": "integer", "minimum": 1, "maximum": 262144 }
                    },
                    "required": ["args"],
                    "additionalProperties": false
                }),
                annotations: exec_ann.clone(),
            },
        },
        ToolSpec {
            policy: ToolPolicy {
                name: "exec_manage",
                required_profile: SecurityProfile::ReadOnly,
                required_computer_scope: ComputerScope::Disabled,
                is_write: false,
                requires_desktop: false,
                requires_all_tools: false,
            },
            descriptor: ToolDescriptor {
                name: "exec_manage",
                title: super::tool_title("exec_manage"),
                description: "List, poll incremental output from, or cancel tracked background jobs on the user's local Linux PC.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["list", "poll", "cancel"] },
                        "job_id": { "type": "string" },
                        "stdout_offset": { "type": "integer", "minimum": 0 },
                        "stderr_offset": { "type": "integer", "minimum": 0 },
                        "max_bytes": { "type": "integer", "minimum": 1, "maximum": 262144 }
                    },
                    "required": ["action"],
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations {
                    read_only_hint: false,
                    destructive_hint: false,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
        },
    ];

    if enable_all_tools {
        tools.push(ToolSpec {
            policy: ToolPolicy {
                name: "exec_run",
                required_profile: SecurityProfile::Standard,
                required_computer_scope: ComputerScope::Disabled,
                is_write: true,
                requires_desktop: false,
                requires_all_tools: true,
            },
            descriptor: ToolDescriptor {
                name: "exec_run",
                title: super::tool_title("exec_run"),
                description: "Run an allowlisted executable directly without a shell inside a workspace on the user's local Linux PC.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "workspace": { "type": "string" },
                        "program": { "type": "string" },
                        "args": { "type": "array", "items": { "type": "string" } },
                        "cwd": { "type": "string" },
                        "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 },
                        "max_output_bytes": { "type": "integer", "minimum": 1, "maximum": 262144 },
                        "background": { "type": "boolean" },
                        "mutating": { "type": "boolean" }
                    },
                    "required": ["program"],
                    "additionalProperties": false
                }),
                annotations: exec_ann,
            },
        });
    }

    tools
}
