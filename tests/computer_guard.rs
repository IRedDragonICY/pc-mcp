//! Linux Computer Use guard tests: `enable_desktop` fail-closed gate,
//! `ComputerScope::Disabled`/`Observe`/`Act` enforcement,
//! sensitive-window blanking (`keepassxc`, `kwallet`, `polkit`, `127.0.0.1:8788`),
//! app allowlist enforcement, `obs_id` staleness rejection, and panic kill-switch instant abort.

use std::sync::atomic::Ordering;

use pc_core::mini_http::StatusCode;
use pc_core::{ComputerScope, SecurityProfile};
use pc_integration_tests::{
    call_mcp_tool, is_mcp_error, make_caller, obtain_oauth_token, send_json_request,
    HarnessOptions, TestHarness, TEST_PUBLIC_ORIGIN,
};
use serde_json::{json, Value};

fn enable_desktop(harness: &TestHarness) {
    let mut cfg = harness.state.current_config().as_ref().clone();
    cfg.enable_desktop = true;
    harness.state.reload_config(cfg);
}

#[test]
fn enable_desktop_false_fails_closed_for_desktop_tools() {
    let harness = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Act,
        ..HarnessOptions::default()
    });
    assert!(
        !harness.state.current_config().enable_desktop,
        "enable_desktop must default to false"
    );

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Desktop Gate Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );

    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "desktop_list_windows",
        json!({}),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "desktop_list_windows must fail closed when enable_desktop=false, got status={status}, body={body}"
    );

    let (list_status, list_body) = send_json_request(
        harness.router(),
        "POST",
        "/mcp",
        Some(&tokens.access_token),
        &[("MCP-Protocol-Version", "2026-07-28")],
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }),
    );
    assert_eq!(list_status, StatusCode::OK);
    let tools = list_body
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("result.tools array");
    assert!(
        tools
            .iter()
            .all(|t| !t["name"].as_str().unwrap_or_default().starts_with("desktop_")),
        "tools/list must omit all desktop_* tools when enable_desktop=false"
    );
}

#[test]
fn effective_computer_scope_enforces_monotonic_min_and_pause_flags() {
    let harness = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Observe,
        ..HarnessOptions::default()
    });
    enable_desktop(&harness);

    // Global=Observe, Caller=Act -> effective=Observe (monotonic min)
    let act_caller = make_caller(
        SecurityProfile::Standard,
        ComputerScope::Act,
        &format!("{TEST_PUBLIC_ORIGIN}/mcp"),
        false,
    );
    assert_eq!(
        harness.state.effective_computer_scope(&act_caller),
        ComputerScope::Observe
    );

    // Global=Act, Caller=Act -> effective=Act
    let harness_act = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Act,
        ..HarnessOptions::default()
    });
    enable_desktop(&harness_act);
    assert_eq!(
        harness_act.state.effective_computer_scope(&act_caller),
        ComputerScope::Act
    );

    // writes_paused blocks Act (must drop below Act: Disabled or Observe)
    harness_act
        .state
        .writes_paused
        .store(true, Ordering::SeqCst);
    assert_ne!(
        harness_act.state.effective_computer_scope(&act_caller),
        ComputerScope::Act,
        "writes_paused must prevent ComputerScope::Act"
    );
    harness_act
        .state
        .writes_paused
        .store(false, Ordering::SeqCst);

    // computer_paused panic kill-switch forces Disabled immediately
    harness_act
        .state
        .computer_paused
        .store(true, Ordering::SeqCst);
    assert_eq!(
        harness_act.state.effective_computer_scope(&act_caller),
        ComputerScope::Disabled,
        "computer_paused must force ComputerScope::Disabled"
    );
}

#[test]
fn computer_scope_disabled_blocks_all_desktop_tools() {
    let harness = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Disabled,
        ..HarnessOptions::default()
    });
    enable_desktop(&harness);
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Disabled Computer Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );

    let calls = [
        ("desktop_list_windows", json!({})),
        ("desktop_observe", json!({ "app": "firefox" })),
        (
            "desktop_click",
            json!({ "obs_id": "obs-1", "app": "firefox", "x": 100, "y": 100 }),
        ),
        (
            "desktop_type",
            json!({ "obs_id": "obs-1", "app": "firefox", "text": "hello" }),
        ),
    ];

    for (tool, args) in calls {
        let (status, body) =
            call_mcp_tool(harness.router(), "/mcp", &tokens.access_token, tool, args);
        assert!(
            status != StatusCode::OK || is_mcp_error(&body),
            "tool `{tool}` must be blocked when global ComputerScope::Disabled, got status={status}, body={body}"
        );
    }
}

#[test]
fn computer_scope_observe_blocks_act_mutations() {
    let harness = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Observe,
        computer_app_allowlist: vec!["firefox".to_string()],
        ..HarnessOptions::default()
    });
    enable_desktop(&harness);
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Observe Computer Tester",
        "web",
        SecurityProfile::Standard,
        ComputerScope::Observe,
        &resource,
    );

    let mutating_tools = [
        (
            "desktop_click",
            json!({ "obs_id": "obs-1", "app": "firefox", "x": 50, "y": 50 }),
        ),
        (
            "desktop_type",
            json!({ "obs_id": "obs-1", "app": "firefox", "text": "echo hi" }),
        ),
        (
            "desktop_scroll",
            json!({ "obs_id": "obs-1", "app": "firefox", "delta_y": -120 }),
        ),
        (
            "desktop_window_manage",
            json!({ "app": "firefox", "action": "focus" }),
        ),
    ];

    for (tool, args) in mutating_tools {
        let (status, body) =
            call_mcp_tool(harness.router(), "/mcp", &tokens.access_token, tool, args);
        assert!(
            status != StatusCode::OK || is_mcp_error(&body),
            "mutating tool `{tool}` must be rejected under ComputerScope::Observe, got status={status}, body={body}"
        );
    }
}

#[test]
fn sensitive_windows_are_blanked_and_cannot_be_targeted() {
    let harness = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Act,
        // Even if someone mistakenly puts a sensitive app in the allowlist, the hard-coded
        // sensitive-window blanking policy MUST still block/redact it.
        computer_app_allowlist: vec![
            "firefox".to_string(),
            "keepassxc".to_string(),
            "kwallet".to_string(),
            "polkit".to_string(),
        ],
        ..HarnessOptions::default()
    });
    enable_desktop(&harness);
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Sensitive Window Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );

    let sensitive_targets = [
        ("keepassxc", "KeePassXC - Vault.kdbx"),
        ("kwallet", "KWalletManager"),
        ("polkit", "Authentication Required - polkit-kde-authentication-agent"),
        ("firefox", "PC Admin — http://127.0.0.1:8788/dashboard"),
    ];

    for (app, window_title) in sensitive_targets {
        // Observe on sensitive window must be rejected or blanked
        let (obs_status, obs_body) = call_mcp_tool(
            harness.router(),
            "/mcp",
            &tokens.access_token,
            "desktop_observe",
            json!({
                "app": app,
                "window_title": window_title,
            }),
        );
        let obs_text = obs_body.to_string().to_lowercase();
        assert!(
            obs_status != StatusCode::OK
                || is_mcp_error(&obs_body)
                || obs_text.contains("blank")
                || obs_text.contains("redact")
                || obs_text.contains("sensitive")
                || obs_text.contains("blocked"),
            "sensitive window ({app} / {window_title}) must be blanked or blocked on observe, got status={obs_status}, body={obs_body}"
        );

        // Act (click & type) on sensitive window MUST always be rejected
        for (tool, args) in [
            (
                "desktop_click",
                json!({
                    "obs_id": "obs-sensitive",
                    "app": app,
                    "window_title": window_title,
                    "x": 120,
                    "y": 80,
                }),
            ),
            (
                "desktop_type",
                json!({
                    "obs_id": "obs-sensitive",
                    "app": app,
                    "window_title": window_title,
                    "text": "my-master-password",
                }),
            ),
        ] {
            let (status, body) =
                call_mcp_tool(harness.router(), "/mcp", &tokens.access_token, tool, args);
            assert!(
                status != StatusCode::OK || is_mcp_error(&body),
                "{tool} on sensitive window ({app} / {window_title}) must be rejected, got status={status}, body={body}"
            );
        }
    }
}

#[test]
fn app_allowlist_rejects_non_allowlisted_applications() {
    let harness = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Act,
        computer_app_allowlist: vec!["firefox".to_string(), "code".to_string()],
        ..HarnessOptions::default()
    });
    enable_desktop(&harness);
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Allowlist Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );

    let disallowed_apps = ["gnome-terminal", "kitty", "alacritty", "xterm", "org.gnome.Nautilus"];

    for app in disallowed_apps {
        let (status, body) = call_mcp_tool(
            harness.router(),
            "/mcp",
            &tokens.access_token,
            "desktop_click",
            json!({
                "obs_id": "obs-allowlist",
                "app": app,
                "x": 10,
                "y": 10,
            }),
        );
        assert!(
            status != StatusCode::OK || is_mcp_error(&body),
            "non-allowlisted app `{app}` must be rejected, got status={status}, body={body}"
        );
    }
}

#[test]
fn stale_or_unknown_obs_id_is_rejected_before_acting() {
    let harness = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Act,
        computer_app_allowlist: vec!["firefox".to_string()],
        ..HarnessOptions::default()
    });
    enable_desktop(&harness);
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Stale Obs Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );

    let stale_ids = ["", "obs-expired-0000", "00000000-0000-0000-0000-000000000000"];

    for obs_id in stale_ids {
        let (click_status, click_body) = call_mcp_tool(
            harness.router(),
            "/mcp",
            &tokens.access_token,
            "desktop_click",
            json!({
                "obs_id": obs_id,
                "app": "firefox",
                "x": 200,
                "y": 150,
            }),
        );
        assert!(
            click_status != StatusCode::OK || is_mcp_error(&click_body),
            "desktop_click with stale/unknown obs_id `{obs_id}` must fail, got status={click_status}, body={click_body}"
        );

        let (type_status, type_body) = call_mcp_tool(
            harness.router(),
            "/mcp",
            &tokens.access_token,
            "desktop_type",
            json!({
                "obs_id": obs_id,
                "app": "firefox",
                "text": "should not type",
            }),
        );
        assert!(
            type_status != StatusCode::OK || is_mcp_error(&type_body),
            "desktop_type with stale/unknown obs_id `{obs_id}` must fail, got status={type_status}, body={type_body}"
        );
    }
}

#[test]
fn panic_kill_switch_instantly_aborts_computer_use() {
    let harness = TestHarness::with_options(HarnessOptions {
        computer_scope: ComputerScope::Act,
        computer_app_allowlist: vec!["firefox".to_string()],
        ..HarnessOptions::default()
    });
    enable_desktop(&harness);
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Panic Kill-Switch Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Act,
        &resource,
    );

    // Trigger instant panic kill-switch (computer_paused = true)
    harness
        .state
        .computer_paused
        .store(true, Ordering::SeqCst);

    for (tool, args) in [
        ("desktop_list_windows", json!({})),
        ("desktop_observe", json!({ "app": "firefox" })),
        (
            "desktop_click",
            json!({ "obs_id": "obs-live", "app": "firefox", "x": 10, "y": 10 }),
        ),
        (
            "desktop_type",
            json!({ "obs_id": "obs-live", "app": "firefox", "text": "abort" }),
        ),
    ] {
        let (status, body) =
            call_mcp_tool(harness.router(), "/mcp", &tokens.access_token, tool, args);
        assert!(
            status != StatusCode::OK || is_mcp_error(&body),
            "panic kill-switch must immediately abort `{tool}`, got status={status}, body={body}"
        );
    }
}
