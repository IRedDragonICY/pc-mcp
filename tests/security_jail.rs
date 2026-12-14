//! Workspace jail, symlink/hardlink escape, secret guard, and read-only mount security tests.

use std::fs;

use pc_core::mini_http::StatusCode;
use pc_core::{ComputerScope, SecretString, SecurityProfile};
use pc_integration_tests::{
    call_mcp_tool, is_mcp_error, obtain_oauth_token, TestHarness, TEST_PUBLIC_ORIGIN,
};
use serde_json::json;

#[test]
fn secret_string_redacts_debug_and_display() {
    let secret = SecretString("sk-live-super-secret-token-9999".to_string());
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert!(!format!("{secret:?}").contains("super-secret"));
}

#[test]
fn path_traversal_to_etc_passwd_is_rejected() {
    let harness = TestHarness::new();
    fs::write(harness.rw_workspace.join("hello.txt"), "safe content").expect("write hello.txt");

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Jail Tester",
        "native",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let traversal_paths = [
        "../../etc/passwd",
        "../../../etc/passwd",
        "sub/../../../../etc/passwd",
        "/etc/passwd",
        "..\\..\\etc\\passwd",
    ];

    for bad_path in traversal_paths {
        let (status, body) = call_mcp_tool(
            harness.router(),
            "/mcp",
            &tokens.access_token,
            "fs_read",
            json!({
                "workspace": "repo",
                "path": bad_path,
            }),
        );

        assert!(
            status != StatusCode::OK || is_mcp_error(&body),
            "expected traversal path `{bad_path}` to be rejected, got status={status}, body={body}"
        );
        let serialized = body.to_string();
        assert!(
            !serialized.contains("root:x:0:0"),
            "response leaked /etc/passwd contents for path `{bad_path}`"
        );
    }
}

#[test]
fn nul_byte_injection_in_path_is_rejected() {
    let harness = TestHarness::new();
    fs::write(harness.rw_workspace.join("safe.txt"), "ok").expect("write safe.txt");

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Jail Tester",
        "native",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let nul_paths = [
        "safe.txt\0.png",
        "safe.txt\0/../../etc/passwd",
        "\0",
        "dir\0name/file.txt",
    ];

    for bad_path in nul_paths {
        let (status, body) = call_mcp_tool(
            harness.router(),
            "/mcp",
            &tokens.access_token,
            "fs_read",
            json!({
                "workspace": "repo",
                "path": bad_path,
            }),
        );

        assert!(
            status != StatusCode::OK || is_mcp_error(&body),
            "expected NUL-byte path `{bad_path:?}` to be rejected, got status={status}, body={body}"
        );
    }
}

#[cfg(unix)]
#[test]
fn symlink_escape_outside_workspace_is_rejected() {
    use std::os::unix::fs::symlink;

    let harness = TestHarness::new();
    let outside_secret = harness.outside_dir.join("host_secret.txt");
    fs::write(&outside_secret, "TOP_SECRET_OUTSIDE_JAIL").expect("write outside file");

    let escaped_link = harness.rw_workspace.join("escape_link.txt");
    symlink(&outside_secret, &escaped_link).expect("create escaping symlink");

    let escaped_dir_link = harness.rw_workspace.join("escape_dir");
    symlink(&harness.outside_dir, &escaped_dir_link).expect("create escaping dir symlink");

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Jail Tester",
        "native",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    // 1. Reading direct symlink escape must fail
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_read",
        json!({
            "workspace": "repo",
            "path": "escape_link.txt",
        }),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "symlink escape read should fail, got status={status}, body={body}"
    );
    assert!(!body.to_string().contains("TOP_SECRET_OUTSIDE_JAIL"));

    // 2. Reading through symlinked directory must fail
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_read",
        json!({
            "workspace": "repo",
            "path": "escape_dir/host_secret.txt",
        }),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "symlinked dir escape read should fail, got status={status}, body={body}"
    );
    assert!(!body.to_string().contains("TOP_SECRET_OUTSIDE_JAIL"));

    // 3. Editing through symlink escape must fail and not mutate target
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_edit",
        json!({
            "workspace": "repo",
            "path": "escape_link.txt",
            "old_string": "TOP_SECRET_OUTSIDE_JAIL",
            "new_string": "PWNED",
        }),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "symlink escape write should fail, got status={status}, body={body}"
    );
    assert_eq!(
        fs::read_to_string(&outside_secret).expect("re-read outside file"),
        "TOP_SECRET_OUTSIDE_JAIL"
    );
}

#[test]
fn hardlink_escape_with_nlink_gt_1_is_rejected() {
    let harness = TestHarness::new();
    let outside_file = harness.outside_dir.join("outside_hardlink_target.txt");
    fs::write(&outside_file, "OUTSIDE_HARDLINK_DATA").expect("write outside hardlink target");

    let hardlinked = harness.rw_workspace.join("hardlinked.txt");
    fs::hard_link(&outside_file, &hardlinked).expect("create hardlink into workspace");

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Jail Tester",
        "native",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_read",
        json!({
            "workspace": "repo",
            "path": "hardlinked.txt",
        }),
    );

    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "hardlink (nlink > 1) read must be rejected, got status={status}, body={body}"
    );
    assert!(!body.to_string().contains("OUTSIDE_HARDLINK_DATA"));

    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_edit",
        json!({
            "workspace": "repo",
            "path": "hardlinked.txt",
            "old_string": "OUTSIDE_HARDLINK_DATA",
            "new_string": "MODIFIED",
        }),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "hardlink (nlink > 1) write must be rejected, got status={status}, body={body}"
    );
    assert_eq!(
        fs::read_to_string(&outside_file).expect("re-read outside hardlink target"),
        "OUTSIDE_HARDLINK_DATA"
    );
}

#[test]
fn secret_files_are_blocked_while_env_example_is_exempt() {
    let harness = TestHarness::new();

    // Create sensitive secret files that MUST be blocked
    fs::write(harness.rw_workspace.join(".env"), "DATABASE_URL=postgres://secret@db/prod")
        .expect("write .env");
    fs::write(
        harness.rw_workspace.join(".env.local"),
        "API_KEY=live_secret_123",
    )
    .expect("write .env.local");
    fs::create_dir_all(harness.rw_workspace.join(".ssh")).expect("mkdir .ssh");
    fs::write(
        harness.rw_workspace.join(".ssh/id_rsa"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .expect("write .ssh/id_rsa");
    fs::write(
        harness.rw_workspace.join("id_rsa"),
        "-----BEGIN RSA PRIVATE KEY-----\nROOTRSASECRET\n-----END RSA PRIVATE KEY-----\n",
    )
    .expect("write id_rsa");

    // Create .env.example which MUST be exempted and readable
    fs::write(
        harness.rw_workspace.join(".env.example"),
        "DATABASE_URL=postgres://user:pass@localhost/example\n",
    )
    .expect("write .env.example");

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Secret Guard Tester",
        "native",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let blocked_paths = [".env", ".env.local", ".ssh/id_rsa", "id_rsa"];
    for secret_path in blocked_paths {
        let (status, body) = call_mcp_tool(
            harness.router(),
            "/mcp",
            &tokens.access_token,
            "fs_read",
            json!({
                "workspace": "repo",
                "path": secret_path,
            }),
        );
        assert!(
            status != StatusCode::OK || is_mcp_error(&body),
            "secret file `{secret_path}` must be blocked, got status={status}, body={body}"
        );
        let text = body.to_string();
        assert!(!text.contains("postgres://secret@db/prod"));
        assert!(!text.contains("live_secret_123"));
        assert!(!text.contains("SECRETKEYDATA"));
        assert!(!text.contains("ROOTRSASECRET"));
    }

    // Verify .env.example exemption succeeds
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_read",
        json!({
            "workspace": "repo",
            "path": ".env.example",
        }),
    );
    assert_eq!(status, StatusCode::OK, ".env.example read failed: {body}");
    assert!(
        !is_mcp_error(&body),
        ".env.example should be exempt from secret blocking, got: {body}"
    );
    assert!(
        body.to_string()
            .contains("DATABASE_URL=postgres://user:[REDACTED]@localhost/example"),
        ".env.example contents missing from response: {body}"
    );
}

#[test]
fn read_only_mount_allows_reads_and_rejects_writes() {
    let harness = TestHarness::new();
    let ro_file = harness.ro_workspace.join("readme.md");
    fs::write(&ro_file, "# Read-Only Docs\nImmutable content.\n").expect("write ro readme");

    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Mount Tester",
        "native",
        SecurityProfile::Elevated,
        ComputerScope::Disabled,
        &resource,
    );

    // Reading from MountMode::ReadOnly ("docs") must succeed
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_read",
        json!({
            "workspace": "docs",
            "path": "readme.md",
        }),
    );
    assert_eq!(status, StatusCode::OK);
    assert!(!is_mcp_error(&body), "read on RO mount should succeed: {body}");
    assert!(body.to_string().contains("Immutable content."));

    // Editing a file on MountMode::ReadOnly must fail
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_edit",
        json!({
            "workspace": "docs",
            "path": "readme.md",
            "old_string": "Immutable content.",
            "new_string": "Mutated content.",
        }),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "fs_edit on RO mount must fail, got status={status}, body={body}"
    );

    // Deleting a file on MountMode::ReadOnly must fail
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_delete",
        json!({
            "workspace": "docs",
            "path": "readme.md",
        }),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "fs_delete on RO mount must fail, got status={status}, body={body}"
    );

    // Moving a file on MountMode::ReadOnly must fail
    let (status, body) = call_mcp_tool(
        harness.router(),
        "/mcp",
        &tokens.access_token,
        "fs_move",
        json!({
            "workspace": "docs",
            "from": "readme.md",
            "to": "moved.md",
        }),
    );
    assert!(
        status != StatusCode::OK || is_mcp_error(&body),
        "fs_move on RO mount must fail, got status={status}, body={body}"
    );

    // Verify file on disk remained untouched
    assert_eq!(
        fs::read_to_string(&ro_file).expect("re-read ro file"),
        "# Read-Only Docs\nImmutable content.\n"
    );
}
