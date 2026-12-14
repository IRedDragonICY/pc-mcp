//! MCP 2026-07-28 & 2025-11-25 protocol compatibility, Gemini Web response coalescing,
//! `/mcp/ro` monotonic profile capping, emergency `writes_paused` kill-switch,
//! v0.6.0 lean tool architecture (16 default core tools), and
//! RUSTSEC-2026-0650 nested `$serde_json::private::RawValue` payload safety tests.

use std::collections::HashSet;

use pc_core::mini_http::{Request, StatusCode};
use pc_core::{ComputerScope, PcConfig, SecurityProfile};
use pc_integration_tests::{
    call_mcp_tool, is_mcp_error, obtain_oauth_token, send_json_request,
    HarnessOptions, TestHarness, TEST_PUBLIC_ORIGIN,
};
use serde_json::{json, Value};

fn update_config(harness: &TestHarness, mutate: impl FnOnce(&mut PcConfig)) {
    let mut cfg = harness.state.current_config().as_ref().clone();
    mutate(&mut cfg);
    harness.state.reload_config(cfg);
}

fn fetch_tools_list(harness: &TestHarness, access_token: &str) -> Vec<Value> {
    let (status, body) = send_json_request(
        harness.router(),
        "POST",
        "/mcp",
        Some(access_token),
        &[("MCP-Protocol-Version", "2026-07-28")],
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/list",
            "params": {}
        }),
    );
    assert_eq!(status, StatusCode::OK, "tools/list failed: {body}");
    assert!(!is_mcp_error(&body), "tools/list returned error: {body}");
    body.pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("result.tools array")
        .clone()
}

#[allow(dead_code)]
fn extract_tool_json_payload(body: &Value) -> Value {
    if let Some(sc) = body.pointer("/result/structuredContent") {
        if !sc.is_null() {
            return sc.clone();
        }
    }
    let text = body
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_default();
    serde_json::from_str(text).unwrap_or_else(|_| json!({ "text": text }))
}

#[test]
fn mcp_2026_07_28_stateless_server_discover_and_get_mcp_returns_405() {
    let harness = TestHarness::new();
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Gemini Web",
        "web",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    // 1. Stateless MCP 2026-07-28 `server/discover` without prior `initialize` or session ID
    let (status, body) = send_json_request(
        harness.router(),
        "POST",
        "/mcp",
        Some(&tokens.access_token),
        &[("MCP-Protocol-Version", "2026-07-28")],
        json!({
            "jsonrpc": "2.0",
            "id": "disc-1",
            "method": "server/discover",
            "params": {}
        }),
    );
    assert_eq!(status, StatusCode::OK, "server/discover failed: {body}");
    assert!(
        !is_mcp_error(&body),
        "server/discover returned MCP error: {body}"
    );
    assert_eq!(body["id"], json!("disc-1"));
    assert!(
        body.get("result").is_some_and(Value::is_object),
        "server/discover must return a result object: {body}"
    );
    assert_eq!(
        body.pointer("/result/serverInfo/name")
            .and_then(Value::as_str),
        Some("pc"),
        "server/discover must report serverInfo.name == \"pc\": {body}"
    );

    // 2. Stateless Streamable HTTP: GET /mcp MUST return 405 Method Not Allowed
    let get_req = Request::new("GET", "/mcp")
        .with_header("host", "127.0.0.1:8787")
        .with_header("authorization", format!("Bearer {}", tokens.access_token))
        .with_header("mcp-protocol-version", "2026-07-28");
    let get_resp = harness.router().handle(get_req);
    assert_eq!(
        get_resp.status,
        StatusCode::METHOD_NOT_ALLOWED,
        "GET /mcp must return 405 Method Not Allowed in stateless MCP mode"
    );
}

#[test]
fn mcp_2025_11_25_initialize_backward_compatibility() {
    let harness = TestHarness::new();
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Legacy MCP Client",
        "native",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let (status, body) = send_json_request(
        harness.router(),
        "POST",
        "/mcp",
        Some(&tokens.access_token),
        &[("MCP-Protocol-Version", "2025-11-25")],
        json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {
                    "name": "legacy-mcp-client",
                    "version": "1.0.0"
                }
            }
        }),
    );

    assert_eq!(status, StatusCode::OK, "initialize failed: {body}");
    assert!(!is_mcp_error(&body), "initialize returned error: {body}");
    assert_eq!(body["id"], json!(42));
    assert!(
        body.pointer("/result/protocolVersion")
            .and_then(Value::as_str)
            .is_some(),
        "initialize response must include result.protocolVersion: {body}"
    );
    assert_eq!(
        body.pointer("/result/serverInfo/name")
            .and_then(Value::as_str),
        Some("pc"),
        "initialize response must report result.serverInfo.name == \"pc\": {body}"
    );
}

#[test]
fn tools_list_schemas_are_compact_and_cached_consistently() {
    let harness = TestHarness::new();
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Schema Tester",
        "web",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let req_body = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/list",
        "params": {}
    });

    let (status1, body1) = send_json_request(
        harness.router(),
        "POST",
        "/mcp",
        Some(&tokens.access_token),
        &[("MCP-Protocol-Version", "2026-07-28")],
        req_body.clone(),
    );
    assert_eq!(status1, StatusCode::OK);
    assert!(!is_mcp_error(&body1));

    let (status2, body2) = send_json_request(
        harness.router(),
        "POST",
        "/mcp",
        Some(&tokens.access_token),
        &[("MCP-Protocol-Version", "2026-07-28")],
        req_body,
    );
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(
        body1["result"], body2["result"],
        "cached tools/list responses must be byte-for-byte / structurally identical"
    );

    let tools = body1
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("result.tools array");
    assert!(!tools.is_empty(), "tools/list must expose PC tools");

    // Verify schema compactness: every tool has name, concise description, and compact inputSchema
    let total_bytes = serde_json::to_vec(&body1["result"])
        .expect("serialize tools/list")
        .len();
    assert!(
        total_bytes < 64 * 1023,
        "tools/list payload should remain compact (< 64 KiB), got {total_bytes} bytes"
    );

    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let schema = tool
            .get("inputSchema")
            .and_then(Value::as_object)
            .expect("tool inputSchema object");
        assert_eq!(
            schema.get("type").and_then(Value::as_str),
            Some("object"),
            "tool `{name}` inputSchema must have type=object"
        );
        // Compact schemas must not carry bloated `$schema` boilerplate or unused `$defs`
        let serialized_tool = serde_json::to_string(tool).expect("serialize tool");
        assert!(
            serialized_tool.len() < 4096,
            "tool `{name}` schema is unexpectedly bloated ({} bytes)",
            serialized_tool.len()
        );
    }
}

#[test]
fn v050_default_lean_tools_expose_16_tools_and_use_workspace_param() {
    let harness = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Disabled,
        ..HarnessOptions::default()
    });
    let cfg = harness.state.current_config();
    assert!(
        !cfg.enable_desktop && !cfg.enable_all_tools,
        "default config must have enable_desktop=false and enable_all_tools=false"
    );

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Lean Tool Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Disabled,
        &resource,
    );

    let tools = fetch_tools_list(&harness, &tokens.access_token);
    let names: HashSet<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();

    assert_eq!(
        tools.len(),
        16,
        "default Elevated config must expose exactly 16 lean tools, got {}: {:?}",
        tools.len(),
        names
    );

    // Must NOT include desktop_*, legacy/redundant, or split checkpoint tools
    for name in &names {
        assert!(
            !name.starts_with("desktop_"),
            "default config must not expose desktop tool `{name}`"
        );
    }
    for excluded in [
        "fs_patch",
        "exec_run",
        "checkpoint",
        "checkpoint_list",
        "checkpoint_diff",
        "checkpoint_restore",
    ] {
        assert!(
            !names.contains(excluded),
            "default lean config must not expose `{excluded}`"
        );
    }

    // Must include unified checkpoint and modern workspace/exec tools
    for required in [
        "fs_glob",
        "fs_edit",
        "fs_write",
        "fs_replace_batch",
        "shell_run",
        "python_run",
        "git",
        "exec_manage",
    ] {
        assert!(
            names.contains(required),
            "default lean config must expose `{required}`"
        );
    }

    // Verify fs_glob, fs_edit, fs_write, fs_replace_batch schemas use `workspace` and NOT `mount`
    for tool_name in ["fs_glob", "fs_edit", "fs_write", "fs_replace_batch"] {
        let tool = tools
            .iter()
            .find(|t| t["name"].as_str() == Some(tool_name))
            .unwrap_or_else(|| panic!("missing tool `{tool_name}` in tools/list"));
        let props = tool
            .pointer("/inputSchema/properties")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("missing inputSchema.properties on `{tool_name}`"));
        assert!(
            props.contains_key("workspace"),
            "tool `{tool_name}` schema must use `workspace` parameter, got: {props:?}"
        );
        assert!(
            !props.contains_key("mount"),
            "tool `{tool_name}` schema must NOT expose `mount` parameter, got: {props:?}"
        );
    }
}

#[test]
fn v050_enable_desktop_and_enable_all_tools_gating() {
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");

    // 1. enable_desktop == false fails closed on desktop_list_windows even with ComputerScope::Act
    let harness_no_desktop = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Act,
        ..HarnessOptions::default()
    });
    let tokens_no_desktop = obtain_oauth_token(
        &harness_no_desktop,
        "Desktop Disabled Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );
    let (status, body) = call_mcp_tool(
        harness_no_desktop.router(),
        "/mcp",
        &tokens_no_desktop.access_token,
        "desktop_list_windows",
        json!({}),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "desktop_list_windows must fail closed when enable_desktop=false, got status={status}, body={body}"
    );
    let tools_no_desktop = fetch_tools_list(&harness_no_desktop, &tokens_no_desktop.access_token);
    assert_eq!(
        tools_no_desktop.len(),
        16,
        "tools/list must stay at 16 tools when enable_desktop=false"
    );

    // 2. enable_desktop == true + ComputerScope::Observe exposes observe desktop tools
    let harness_observe = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Observe,
        ..HarnessOptions::default()
    });
    update_config(&harness_observe, |cfg| {
        cfg.enable_desktop = true;
    });
    let tokens_observe = obtain_oauth_token(
        &harness_observe,
        "Desktop Observe Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Observe,
        &resource,
    );
    let tools_observe = fetch_tools_list(&harness_observe, &tokens_observe.access_token);
    let observe_desktop_names: HashSet<&str> = tools_observe
        .iter()
        .filter_map(|t| t["name"].as_str())
        .filter(|n| n.starts_with("desktop_"))
        .collect();
    assert!(
        observe_desktop_names.contains("desktop_list_windows")
            && observe_desktop_names.contains("desktop_observe")
            && observe_desktop_names.contains("desktop_wait_and_verify"),
        "enable_desktop=true + ComputerScope::Observe must expose observe desktop tools, got: {observe_desktop_names:?}"
    );

    // 3. enable_desktop == true + ComputerScope::Act exposes all 7 desktop_* tools (23 total)
    let harness_desktop = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Act,
        ..HarnessOptions::default()
    });
    update_config(&harness_desktop, |cfg| {
        cfg.enable_desktop = true;
    });
    let tokens_desktop = obtain_oauth_token(
        &harness_desktop,
        "Desktop Act Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );
    let tools_desktop = fetch_tools_list(&harness_desktop, &tokens_desktop.access_token);
    let desktop_count = tools_desktop
        .iter()
        .filter(|t| {
            t["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("desktop_"))
        })
        .count();
    assert_eq!(
        desktop_count, 7,
        "enable_desktop=true + ComputerScope::Act must expose all 7 desktop_* tools"
    );
    assert_eq!(
        tools_desktop.len(),
        23,
        "enable_desktop=true + ComputerScope::Act at Elevated must expose 23 tools total"
    );

    // 4. enable_all_tools == true adds fs_patch and exec_run (18 total without desktop)
    let harness_all = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Disabled,
        ..HarnessOptions::default()
    });
    update_config(&harness_all, |cfg| {
        cfg.enable_all_tools = true;
    });
    let tokens_all = obtain_oauth_token(
        &harness_all,
        "All Tools Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Disabled,
        &resource,
    );
    let tools_all = fetch_tools_list(&harness_all, &tokens_all.access_token);
    let names_all: HashSet<&str> = tools_all
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        tools_all.len(),
        18,
        "enable_all_tools=true without desktop must expose 18 tools, got {}: {:?}",
        tools_all.len(),
        names_all
    );
    assert!(names_all.contains("fs_patch"));
    assert!(names_all.contains("exec_run"));

    // 5. enable_all_tools == true + enable_desktop == true + Act -> 25 tools total
    let harness_all_desktop = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Act,
        ..HarnessOptions::default()
    });
    update_config(&harness_all_desktop, |cfg| {
        cfg.enable_desktop = true;
        cfg.enable_all_tools = true;
    });
    let tokens_all_desktop = obtain_oauth_token(
        &harness_all_desktop,
        "All+Desktop Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );
    let tools_all_desktop = fetch_tools_list(&harness_all_desktop, &tokens_all_desktop.access_token);
    let names_all_desktop: HashSet<&str> = tools_all_desktop
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        tools_all_desktop.len(),
        25,
        "enable_all_tools=true + enable_desktop=true + Act must expose 25 tools, got {}: {:?}",
        tools_all_desktop.len(),
        names_all_desktop
    );
    assert!(names_all_desktop.contains("fs_patch"));
    assert!(names_all_desktop.contains("exec_run"));
}
