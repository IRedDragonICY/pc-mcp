//! Centralized fail-closed MCP request router & tool dispatcher.
//!
//! Enforces:
//! - Feature-flag gates (`enable_desktop`, `enable_all_tools`)
//! - Monotonic `effective_profile` (`min(global, caller.max_profile, endpoint_cap)`)
//! - Monotonic `effective_computer_scope` (respecting `computer_paused` and `writes_paused`)
//! - `writes_paused` kill-switch -> HTTP `423 Locked` + MCP `isError: true`
//! - Descriptive MCP tool-level errors (`isError: true`) instead of HTTP 500s
//! - Gemini Web response adaptation (`coalesce_text_blocks`, omitting duplicate `structuredContent`)

use std::sync::atomic::Ordering;

use pc_computer::{
    ClickRequest, ObserveRequest, ObserveResult, ScrollRequest, TypeRequest, WaitAndVerifyRequest,
    WindowManageRequest,
};
use pc_core::mini_http::StatusCode;
use pc_core::{AuditEvent, CallerIdentity, PcError, SecurityProfile};
use pc_exec::{
    ExecManageRequest, ExecRunRequest, GitRequest, PythonRunRequest, ShellRunRequest,
};
use pc_workspace::{
    BatchReplaceRequest, DeleteRequest, EditRequest, FsListRequest, FsOutlineRequest,
    FsReadBatchRequest, FsReadRequest, GlobRequest, MoveRequest, PatchRequest, SearchRequest,
    WriteFileRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;

use crate::McpServer;
use crate::protocol::{
    CallToolParams, CallToolResult, ContentBlock, DiscoverResult, ERR_INTERNAL,
    ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE, InitializeResult,
    JsonRpcId, JsonRpcRequest, JsonRpcResponse, PROTOCOL_VERSION_LATEST,
    adapt_tool_result_for_client, frame_raw_result, negotiate_protocol_version,
};
use crate::schemas::tool_policy;

/// Result of handling a single JSON-RPC frame (shared by HTTP and stdio transports).
#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    pub status: StatusCode,
    pub protocol_version: &'static str,
    pub method: Option<String>,
    pub tool_name: Option<String>,
    /// Serialized JSON-RPC response bytes, or `None` for JSON-RPC notifications.
    pub body: Option<Vec<u8>>,
}

impl McpServer {
    /// Parses and dispatches a single JSON-RPC 2.0 request frame synchronously.
    pub fn handle_jsonrpc_bytes(
        &self,
        raw: &[u8],
        caller: &CallerIdentity,
        endpoint_cap: SecurityProfile,
        protocol_version_hint: Option<&str>,
    ) -> DispatchOutcome {
        let negotiated = negotiate_protocol_version(protocol_version_hint);

        if let Some(fast_method) = pc_metal::simd_json::fast_extract_jsonrpc_method(raw) {
            pc_core::pc_debug!("pc-mcp fast-path jsonrpc method={fast_method:?}");
        }

        let req: JsonRpcRequest = match serde_json::from_slice(raw) {
            Ok(req) => req,
            Err(err) => {
                return jsonrpc_error_outcome(
                    StatusCode::OK,
                    negotiated,
                    None,
                    None,
                    JsonRpcId::Null,
                    ERR_PARSE,
                    format!("invalid JSON-RPC payload: {err}"),
                );
            }
        };

        if req.jsonrpc != "2.0" {
            let id = req.id.unwrap_or(JsonRpcId::Null);
            return jsonrpc_error_outcome(
                StatusCode::OK,
                negotiated,
                Some(req.method),
                None,
                id,
                ERR_INVALID_REQUEST,
                "jsonrpc version must be \"2.0\"".to_owned(),
            );
        }

        // JSON-RPC notifications carry no `id` and expect no response payload.
        let Some(id) = req.id else {
            pc_core::pc_debug!("handled MCP notification: method={}", req.method);
            return DispatchOutcome {
                status: StatusCode::ACCEPTED,
                protocol_version: negotiated,
                method: Some(req.method),
                tool_name: None,
                body: None,
            };
        };

        let method = req.method;
        match method.as_str() {
            "server/discover" => {
                let version = extract_requested_version(req.params.as_deref())
                    .map(|v| negotiate_protocol_version(Some(v)))
                    .unwrap_or(negotiated);
                let result = DiscoverResult::for_version(version);
                jsonrpc_ok_outcome(version, Some(method), None, id, &result)
            }

            "initialize" => {
                let version = extract_requested_version(req.params.as_deref())
                    .map(|v| negotiate_protocol_version(Some(v)))
                    .unwrap_or(negotiated);
                let result = InitializeResult::for_version(version);
                jsonrpc_ok_outcome(version, Some(method), None, id, &result)
            }

            "ping" => jsonrpc_ok_outcome(negotiated, Some(method), None, id, &json!({})),

            "tools/list" => {
                let cfg = self.state.config.load();
                let effective_profile = self.state.effective_profile(caller, endpoint_cap);
                let effective_scope = self.state.effective_computer_scope(caller);
                let cached = self.schemas.get(
                    effective_profile,
                    effective_scope,
                    cfg.enable_desktop,
                    cfg.enable_all_tools,
                );
                let framed = frame_raw_result(&id, &cached);
                DispatchOutcome {
                    status: StatusCode::OK,
                    protocol_version: negotiated,
                    method: Some(method),
                    tool_name: None,
                    body: Some(framed),
                }
            }

            "tools/call" => {
                let params: CallToolParams = match req.params {
                    Some(raw_params) => match serde_json::from_str(raw_params.get()) {
                        Ok(p) => p,
                        Err(err) => {
                            return jsonrpc_error_outcome(
                                StatusCode::OK,
                                negotiated,
                                Some(method),
                                None,
                                id,
                                ERR_INVALID_PARAMS,
                                format!("invalid tools/call params: {err}"),
                            );
                        }
                    },
                    None => {
                        return jsonrpc_error_outcome(
                            StatusCode::OK,
                            negotiated,
                            Some(method),
                            None,
                            id,
                            ERR_INVALID_PARAMS,
                            "missing tools/call params".to_owned(),
                        );
                    }
                };

                let tool_name = params.name.clone();
                let (status, raw_result) = self.dispatch_tool_call(&params, caller, endpoint_cap);

                let cfg = self.state.config.load();
                let adapted = adapt_tool_result_for_client(
                    raw_result,
                    caller.is_gemini_web,
                    cfg.coalesce_text_blocks,
                    cfg.omit_structured_content_for_web,
                );

                let resp = JsonRpcResponse::ok(
                    id,
                    serde_json::to_value(&adapted).unwrap_or_else(|_| json!({})),
                );
                let body = serialize_jsonrpc_response(&resp);

                DispatchOutcome {
                    status,
                    protocol_version: negotiated,
                    method: Some(method),
                    tool_name: Some(tool_name),
                    body: Some(body),
                }
            }

            _ => jsonrpc_error_outcome(
                StatusCode::OK,
                negotiated,
                Some(method.clone()),
                None,
                id,
                ERR_METHOD_NOT_FOUND,
                format!("unknown MCP method: {method}"),
            ),
        }
    }

    /// Centralized fail-closed capability gate + tool execution dispatcher.
    ///
    /// Always returns a descriptive MCP [`CallToolResult`] (with `isError: true` on failure)
    /// rather than HTTP 500s. When `writes_paused` blocks a mutating tool, returns
    /// `(StatusCode::LOCKED, CallToolResult { is_error: Some(true), .. })`.
    pub fn dispatch_tool_call(
        &self,
        params: &CallToolParams,
        caller: &CallerIdentity,
        endpoint_cap: SecurityProfile,
    ) -> (StatusCode, CallToolResult) {
        let started = std::time::Instant::now();
        let (status, result) = self.dispatch_tool_call_inner(params, caller, endpoint_cap);
        let duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.record_live_tool_log(params, caller, status, &result, duration_us);
        (status, result)
    }

    fn dispatch_tool_call_inner(
        &self,
        params: &CallToolParams,
        caller: &CallerIdentity,
        endpoint_cap: SecurityProfile,
    ) -> (StatusCode, CallToolResult) {
        let tool_name = params.name.as_str();

        // 1. Fail-closed policy lookup.
        let Some(policy) = tool_policy(tool_name) else {
            self.record_tool_audit(caller, tool_name, "deny_unknown_tool");
            return (
                StatusCode::OK,
                CallToolResult::tool_error("unknown_tool", format!("unknown tool '{tool_name}'")),
            );
        };

        // 2. Fail-closed feature-flag gates (`enable_desktop` / `enable_all_tools`).
        let cfg = self.state.config.load();
        if policy.requires_desktop && !cfg.enable_desktop {
            self.record_tool_audit(caller, tool_name, "deny_desktop_disabled");
            return (
                StatusCode::OK,
                CallToolResult::tool_error(
                    "desktop_disabled",
                    format!(
                        "tool '{tool_name}' requires desktop tools to be enabled; restart pc with `--enable-desktop` or set `PC_ENABLE_DESKTOP=1`"
                    ),
                ),
            );
        }
        if policy.requires_all_tools && !cfg.enable_all_tools {
            self.record_tool_audit(caller, tool_name, "deny_all_tools_disabled");
            return (
                StatusCode::OK,
                CallToolResult::tool_error(
                    "tool_disabled",
                    format!(
                        "tool '{tool_name}' requires all tools to be enabled; restart pc with `--enable-all-tools` or set `PC_ENABLE_ALL_TOOLS=1`"
                    ),
                ),
            );
        }

        // 3. Check writes_paused kill-switch for mutating tools -> 423 Locked + isError: true.
        if policy.is_write && self.state.writes_paused.load(Ordering::Acquire) {
            self.record_tool_audit(caller, tool_name, "deny_writes_paused");
            return (
                StatusCode::LOCKED,
                CallToolResult::tool_error(
                    "writes_paused",
                    format!(
                        "tool '{tool_name}' is blocked because PC writes are currently paused (HTTP 423 Locked); resume via `pc resume`"
                    ),
                ),
            );
        }

        // 4. Enforce monotonic effective SecurityProfile = min(global, caller.max_profile, endpoint_cap).
        let effective_profile = self.state.effective_profile(caller, endpoint_cap);
        if policy.required_profile > effective_profile {
            self.record_tool_audit(caller, tool_name, "deny_profile");
            return (
                StatusCode::OK,
                CallToolResult::tool_error(
                    "forbidden",
                    format!(
                        "tool '{tool_name}' requires security profile '{}', but effective profile is '{}' (endpoint cap '{}')",
                        policy.required_profile, effective_profile, endpoint_cap
                    ),
                ),
            );
        }

        // 5. Enforce monotonic effective ComputerScope (includes computer_paused check).
        let effective_scope = self.state.effective_computer_scope(caller);
        if policy.required_computer_scope > effective_scope {
            self.record_tool_audit(caller, tool_name, "deny_computer_scope");
            return (
                StatusCode::OK,
                CallToolResult::tool_error(
                    "forbidden",
                    format!(
                        "tool '{tool_name}' requires computer scope '{}', but effective computer scope is '{}'",
                        policy.required_computer_scope, effective_scope
                    ),
                ),
            );
        }

        // 6. Execute the tool and convert any PcError into a descriptive MCP tool-level error.
        let include_structured = !(caller.is_gemini_web && cfg.omit_structured_content_for_web);
        let exec_res = self.execute_permitted_tool(
            tool_name,
            params.arguments.as_deref(),
            caller,
            effective_profile,
            include_structured,
        );

        match exec_res {
            Ok(result) => {
                self.record_tool_audit(caller, tool_name, "allow");
                (StatusCode::OK, result)
            }
            Err(PcError::Locked(msg)) => {
                self.record_tool_audit(caller, tool_name, "error_locked");
                (
                    StatusCode::LOCKED,
                    CallToolResult::tool_error("locked", msg),
                )
            }
            Err(err) => {
                self.record_tool_audit(caller, tool_name, err.error_code());
                (
                    StatusCode::OK,
                    CallToolResult::tool_error(err.error_code(), err.to_string()),
                )
            }
        }
    }

    fn execute_permitted_tool(
        &self,
        tool_name: &str,
        arguments: Option<&RawValue>,
        caller: &CallerIdentity,
        effective_profile: SecurityProfile,
        include_structured: bool,
    ) -> Result<CallToolResult, PcError> {
        match tool_name {
            // --- Workspace Tools (pure synchronous bare-metal I/O) ---
            "workspace_info" => {
                let resp = self.workspace.workspace_info();
                to_json_tool_result(&resp, include_structured)
            }
            "fs_list" => {
                let req: FsListRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_list(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_read" => {
                let req: FsReadRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_read(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_read_batch" => {
                let req: FsReadBatchRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_read_batch(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_outline" => {
                let req: FsOutlineRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_outline(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_search" => {
                let req: SearchRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_search(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_glob" => {
                let req: GlobRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_glob(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_edit" => {
                let req: EditRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_edit(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_write" => {
                let req: WriteFileRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_write(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_replace_batch" => {
                let req: BatchReplaceRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_replace_batch(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_patch" => {
                let req: PatchRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_patch(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_move" => {
                let req: MoveRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_move(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "fs_delete" => {
                let req: DeleteRequest = parse_args(arguments, tool_name)?;
                let resp = self.workspace.fs_delete(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "git" => {
                let mut req: GitRequest = parse_args(arguments, tool_name)?;
                req.profile = effective_profile;
                let resp = self.exec.git_run(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "python_run" => {
                let mut req: PythonRunRequest = parse_args(arguments, tool_name)?;
                req.profile = effective_profile;
                let resp = self.exec.python_run(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "exec_run" => {
                let mut req: ExecRunRequest = parse_args(arguments, tool_name)?;
                // Always override caller-supplied profile with the monotonic effective profile.
                req.profile = effective_profile;
                let resp = self.exec.exec_run(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "shell_run" => {
                let mut req: ShellRunRequest = parse_args(arguments, tool_name)?;
                req.profile = effective_profile;
                let resp = self.exec.shell_run(req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "exec_manage" => {
                let req: ExecManageRequest = parse_args(arguments, tool_name)?;
                let resp = self.exec.exec_manage(req)?;
                to_json_tool_result(&resp, include_structured)
            }

            // --- Linux Computer Use Tools ---
            "desktop_list_windows" => {
                let resp = self.computer.desktop_list_windows(caller)?;
                to_json_tool_result(&resp, include_structured)
            }
            "desktop_observe" => {
                let req: ObserveRequest = parse_args(arguments, tool_name)?;
                let obs = self.computer.desktop_observe(caller, req)?;
                Ok(observe_to_tool_result(
                    &obs,
                    caller.is_gemini_web,
                    include_structured,
                ))
            }
            "desktop_click" => {
                let req: ClickRequest = parse_args(arguments, tool_name)?;
                let resp = self.computer.desktop_click(caller, req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "desktop_type" => {
                let req: TypeRequest = parse_args(arguments, tool_name)?;
                let resp = self.computer.desktop_type(caller, req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "desktop_scroll" => {
                let req: ScrollRequest = parse_args(arguments, tool_name)?;
                let resp = self.computer.desktop_scroll(caller, req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "desktop_window_manage" => {
                let req: WindowManageRequest = parse_args(arguments, tool_name)?;
                let resp = self.computer.desktop_window_manage(caller, req)?;
                to_json_tool_result(&resp, include_structured)
            }
            "desktop_wait_and_verify" => {
                let req: WaitAndVerifyRequest = parse_args(arguments, tool_name)?;
                let resp = self.computer.desktop_wait_and_verify(caller, req)?;
                let mut blocks = vec![ContentBlock::text(format!(
                    "matched={} elapsed_ms={}\n\n{}",
                    resp.matched, resp.elapsed_ms, resp.observation.grounding_text
                ))];
                if !caller.is_gemini_web {
                    if let Some(ref b64) = resp.observation.capture.image_base64 {
                        blocks.push(ContentBlock::image(
                            b64.clone(),
                            resp.observation.capture.mime_type.clone(),
                        ));
                    }
                }
                let structured = if include_structured {
                    serde_json::to_value(&resp).ok()
                } else {
                    None
                };
                Ok(CallToolResult::ok_blocks(blocks, structured))
            }

            _ => Err(PcError::NotFound(format!("unknown tool '{tool_name}'"))),
        }
    }

    fn record_live_tool_log(
        &self,
        params: &CallToolParams,
        caller: &CallerIdentity,
        status: StatusCode,
        result: &CallToolResult,
        duration_us: u64,
    ) {
        let tool_name = params.name.as_str();
        let ok = result.is_error != Some(true) && status == StatusCode::OK;
        let status_label = if status == StatusCode::LOCKED {
            "locked"
        } else if ok {
            "ok"
        } else {
            "error"
        };

        let (summary, args_pretty) =
            format_tool_args_for_log(tool_name, params.arguments.as_deref());
        let (output_preview, output_bytes) = format_tool_output_for_log(result);

        let connector_label = normalize_connector_name(&caller.client_name);
        self.state.tool_logs.record(
            connector_label,
            tool_name,
            &summary,
            &args_pretty,
            &output_preview,
            ok,
            status_label,
            duration_us,
            output_bytes,
        );
    }

    fn record_tool_audit(&self, caller: &CallerIdentity, tool_name: &str, outcome: &str) {
        let event = AuditEvent::new("mcp.tool", tool_name, outcome).with_details(json!({
            "grant_id": caller.grant_id,
            "client_name": caller.client_name,
            "is_gemini_web": caller.is_gemini_web,
        }));
        self.state.audit.record(event);
    }
}

fn observe_to_tool_result(
    obs: &ObserveResult,
    is_gemini_web: bool,
    include_structured: bool,
) -> CallToolResult {
    let mut blocks = vec![ContentBlock::text(obs.grounding_text.clone())];
    if !is_gemini_web {
        if let Some(ref b64) = obs.capture.image_base64 {
            blocks.push(ContentBlock::image(
                b64.clone(),
                obs.capture.mime_type.clone(),
            ));
        }
    }
    let structured = if include_structured {
        serde_json::to_value(obs).ok()
    } else {
        None
    };
    CallToolResult::ok_blocks(blocks, structured)
}

fn parse_args<T: serde::de::DeserializeOwned>(
    raw: Option<&RawValue>,
    tool_name: &str,
) -> Result<T, PcError> {
    let json_str = match raw.map(RawValue::get).map(str::trim) {
        None | Some("") | Some("null") => "{}",
        Some(s) => s,
    };
    serde_json::from_str(json_str)
        .map_err(|err| PcError::InvalidInput(format!("invalid arguments for '{tool_name}': {err}")))
}

fn to_json_tool_result<T: Serialize>(
    value: &T,
    include_structured: bool,
) -> Result<CallToolResult, PcError> {
    let text = serde_json::to_string(value)?;
    let structured = if include_structured {
        Some(serde_json::to_value(value)?)
    } else {
        None
    };
    Ok(CallToolResult::ok_text(text, structured))
}

#[derive(Deserialize)]
struct InitParams<'a> {
    #[serde(rename = "protocolVersion")]
    protocol_version: Option<&'a str>,
}

fn extract_requested_version(params: Option<&RawValue>) -> Option<&str> {
    let raw = params?.get();
    serde_json::from_str::<InitParams<'_>>(raw)
        .ok()?
        .protocol_version
}

fn jsonrpc_ok_outcome<T: Serialize>(
    protocol_version: &'static str,
    method: Option<String>,
    tool_name: Option<String>,
    id: JsonRpcId,
    result: &T,
) -> DispatchOutcome {
    match serde_json::to_value(result) {
        Ok(val) => {
            let resp = JsonRpcResponse::ok(id, val);
            DispatchOutcome {
                status: StatusCode::OK,
                protocol_version,
                method,
                tool_name,
                body: Some(serialize_jsonrpc_response(&resp)),
            }
        }
        Err(err) => jsonrpc_error_outcome(
            StatusCode::OK,
            protocol_version,
            method,
            tool_name,
            id,
            ERR_INTERNAL,
            format!("response serialization failed: {err}"),
        ),
    }
}

fn jsonrpc_error_outcome(
    status: StatusCode,
    protocol_version: &'static str,
    method: Option<String>,
    tool_name: Option<String>,
    id: JsonRpcId,
    code: i32,
    message: String,
) -> DispatchOutcome {
    let resp = JsonRpcResponse::err(id, code, message, None);
    DispatchOutcome {
        status,
        protocol_version,
        method,
        tool_name,
        body: Some(serialize_jsonrpc_response(&resp)),
    }
}

fn serialize_jsonrpc_response(resp: &JsonRpcResponse) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    match serde_json::to_writer(&mut buf, resp) {
        Ok(()) => buf,
        Err(_) => br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization error"}}"#.to_vec(),
    }
}

/// Ensures `PROTOCOL_VERSION_LATEST` stays referenced for metadata consistency.
#[allow(dead_code)]
const _DEFAULT_VER: &str = PROTOCOL_VERSION_LATEST;

fn format_tool_args_for_log(tool_name: &str, raw: Option<&RawValue>) -> (String, String) {
    let Some(raw) = raw else {
        return (String::new(), "{}".to_owned());
    };
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw.get()) else {
        let s = raw.get().to_owned();
        return (s.clone(), s);
    };
    pc_core::redact_json_value(&mut val);

    let summary = match tool_name {
        "shell_run" => val
            .get("command")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned(),
        "python_run" => val
            .get("code")
            .and_then(serde_json::Value::as_str)
            .and_then(|c| c.lines().find(|l| !l.trim().is_empty()))
            .unwrap_or("")
            .trim()
            .to_owned(),
        "git" => {
            let sub = val
                .get("subcommand")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("status");
            let extra = val
                .get("args")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            if extra.is_empty() {
                sub.to_owned()
            } else {
                format!("{sub} {extra}")
            }
        }
        "fs_read" | "fs_edit" | "fs_write" | "fs_delete" | "fs_outline" | "fs_patch" => val
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned(),
        "fs_read_batch" => {
            let count = val
                .get("paths")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            format!("{count} file(s)")
        }
        "fs_list" => val
            .get("path")
            .and_then(serde_json::Value::as_str)
            .filter(|p| !p.is_empty())
            .unwrap_or(".")
            .to_owned(),
        "fs_search" | "fs_glob" => val
            .get("pattern")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned(),
        "fs_move" => {
            let from = val
                .get("from")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let to = val
                .get("to")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            format!("{from} -> {to}")
        }
        "fs_replace_batch" => {
            let find = val
                .get("find")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let repl = val
                .get("replace")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            format!("{find} -> {repl}")
        }
        "exec_manage" => val
            .get("action")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("list")
            .to_owned(),
        _ => val
            .as_object()
            .and_then(|obj| {
                obj.iter().next().map(|(k, v)| {
                    let vs = v
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string());
                    format!("{k}={vs}")
                })
            })
            .unwrap_or_default(),
    };

    let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    (summary.replace('\n', " "), pretty)
}

fn format_tool_output_for_log(result: &CallToolResult) -> (String, usize) {
    let mut out = String::new();
    let mut total_bytes = 0usize;
    for block in &result.content {
        if !out.is_empty() {
            out.push('\n');
        }
        match block {
            ContentBlock::Text { text } => {
                total_bytes += text.len();
                out.push_str(text);
            }
            ContentBlock::Image { data, mime_type } => {
                total_bytes += data.len();
                out.push_str(&format!("[image {mime_type}, {} bytes base64]", data.len()));
            }
        }
    }
    (out, total_bytes)
}


/// Normalizes OAuth/MCP client names into concise connector tab labels for the local TUI.
fn normalize_connector_name(raw: &str) -> &str {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("codex") {
        "Codex"
    } else if lower.contains("chatgpt") || lower.contains("openai") {
        "ChatGPT"
    } else if lower.contains("gemini") || lower.contains("google") {
        "Gemini"
    } else if lower.contains("claude") || lower.contains("anthropic") {
        "Claude"
    } else {
        let trimmed = raw.trim();
        if trimmed.is_empty() { "MCP" } else { trimmed }
    }
}
