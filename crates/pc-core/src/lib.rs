#![forbid(unsafe_code)]

//! Core zero-trust types, TOML configuration, atomic JSON state store,
//! bounded zero-runtime JSONL audit logger, structured stderr logger,
//! zero-dependency utilities, and hot-reloadable runtime state for PC.

pub mod audit;
pub mod config;
pub mod error;
pub mod log;
pub mod mini_diff;
pub mod mini_http;
pub mod mini_toml;
pub mod policy;
pub mod state;
pub mod store;
pub mod sync;
pub mod util;

pub use audit::{
    AuditEvent, AuditLogger, REDACTED_MARKER, ToolCallLog, ToolCallRecord, redact_event,
    redact_inline_secrets, redact_json_value, redact_str,
};
pub use config::{DEFAULT_EXEC_ALLOWLIST, PcConfig};
pub use error::{PcError, PcResult};
pub use log::LogLevel;
pub use policy::{
    CallerIdentity, ComputerScope, MountMode, SecretString, SecurityProfile, WorkspaceMount,
};
pub use state::{ConfigCell, PcState};
pub use store::{
    CheckpointRecord, OAuthClientRecord, OAuthCodeRecord, OAuthGrantRecord, OAuthTokenRecord,
    PairingCodeRecord, StateStore, StoreData,
};
pub use sync::ShutdownSignal;
pub use util::{NamedTempFile, TempDir};

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    fn test_caller(max_profile: SecurityProfile, computer_scope: ComputerScope) -> CallerIdentity {
        CallerIdentity {
            grant_id: "grant-001".to_owned(),
            client_name: "Gemini Web".to_owned(),
            max_profile,
            computer_scope,
            resource: "https://pc.example.com/mcp".to_owned(),
            is_gemini_web: true,
        }
    }

    #[test]
    fn effective_profile_is_strictly_monotonic() {
        let store = Arc::new(StateStore::open_in_memory().expect("in-memory store"));
        let audit = Arc::new(AuditLogger::noop());
        let mut cfg = PcConfig::default();
        cfg.profile = SecurityProfile::Elevated;
        let state = PcState::new(cfg, store, audit);

        let profiles = [
            SecurityProfile::ReadOnly,
            SecurityProfile::Standard,
            SecurityProfile::Elevated,
        ];

        for &global in &profiles {
            let mut next_cfg = state.current_config().as_ref().clone();
            next_cfg.profile = global;
            state.reload_config(next_cfg);

            for &caller_max in &profiles {
                let caller = test_caller(caller_max, ComputerScope::Act);
                for &endpoint_cap in &profiles {
                    let expected = global.min(caller_max).min(endpoint_cap);
                    let actual = state.effective_profile(&caller, endpoint_cap);
                    assert_eq!(
                        actual, expected,
                        "expected min({global}, {caller_max}, {endpoint_cap}) == {expected}, got {actual}"
                    );
                }
            }
        }

        // Verify writes_paused caps effective_profile to ReadOnly.
        let mut elevated_cfg = PcConfig::default();
        elevated_cfg.profile = SecurityProfile::Elevated;
        elevated_cfg.computer_scope = ComputerScope::Act;
        state.reload_config(elevated_cfg);

        let elevated_caller = test_caller(SecurityProfile::Elevated, ComputerScope::Act);
        assert_eq!(
            state.effective_profile(&elevated_caller, SecurityProfile::Elevated),
            SecurityProfile::Elevated
        );
        assert_eq!(
            state.effective_computer_scope(&elevated_caller),
            ComputerScope::Act
        );

        state.set_writes_paused(true);
        assert_eq!(
            state.effective_profile(&elevated_caller, SecurityProfile::Elevated),
            SecurityProfile::ReadOnly
        );
        assert_eq!(
            state.effective_computer_scope(&elevated_caller),
            ComputerScope::Disabled
        );

        // Observe remains permitted when only writes_paused is set, but Disabled when computer_paused is set.
        let observe_caller = test_caller(SecurityProfile::Standard, ComputerScope::Observe);
        assert_eq!(
            state.effective_computer_scope(&observe_caller),
            ComputerScope::Observe
        );
        state.set_computer_paused(true);
        assert_eq!(
            state.effective_computer_scope(&observe_caller),
            ComputerScope::Disabled
        );
    }

    #[test]
    fn secret_string_and_audit_redaction() {
        let secret = SecretString::new("super-secret-bearer-token-12345");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.expose_secret(), "super-secret-bearer-token-12345");

        let serialized = serde_json::to_string(&secret).expect("serialize secret");
        assert_eq!(serialized, "\"[REDACTED]\"");
        assert!(!serialized.contains("super-secret-bearer-token-12345"));

        let (logger, rx) = AuditLogger::channel_only(8);
        let event = AuditEvent::new("oauth.token", "exchange", "allow").with_details(json!({
            "access_token": "raw_access_val",
            "nested": {
                "client_secret": "raw_client_secret",
                "header": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
                "safe_key": "workspace-repo"
            }
        }));
        logger.record(event);

        let received = rx.try_recv().expect("audit event queued");
        assert_eq!(received.details["access_token"], json!("[REDACTED]"));
        assert_eq!(
            received.details["nested"]["client_secret"],
            json!("[REDACTED]")
        );
        assert_eq!(received.details["nested"]["header"], json!("[REDACTED]"));
        assert_eq!(
            received.details["nested"]["safe_key"],
            json!("workspace-repo")
        );
    }

    #[test]
    fn toml_config_round_trip() {
        let original = PcConfig {
            listen_mcp: SocketAddr::from(([127, 0, 0, 1], 9001)),
            listen_admin: SocketAddr::from(([127, 0, 0, 1], 9002)),
            public_origin: Some("https://pc.example.com".to_owned()),
            profile: SecurityProfile::Standard,
            computer_scope: ComputerScope::Observe,
            computer_app_allowlist: vec!["firefox".to_owned(), "code".to_owned()],
            workspaces: vec![
                WorkspaceMount {
                    alias: "repo".to_owned(),
                    path: PathBuf::from("/tmp/repo"),
                    mode: MountMode::ReadWrite,
                },
                WorkspaceMount {
                    alias: "docs".to_owned(),
                    path: PathBuf::from("/tmp/docs"),
                    mode: MountMode::ReadOnly,
                },
            ],
            data_dir: PathBuf::from("/tmp/pc-data"),
            exec_allowlist: vec!["git".to_owned(), "cargo".to_owned()],
            coalesce_text_blocks: true,
            omit_structured_content_for_web: false,
            idle_timeout_secs: 600,
            enable_desktop: true,
            enable_all_tools: true,
        };

        let toml_str = original.to_toml_string().expect("serialize toml");
        let parsed = PcConfig::from_toml_str(&toml_str).expect("parse toml");
        assert_eq!(parsed, original);

        // Verify defaults when parsing an empty TOML document.
        let defaults = PcConfig::from_toml_str("").expect("default toml");
        assert_eq!(defaults.listen_mcp, SocketAddr::from(([127, 0, 0, 1], 43871)));
        assert_eq!(
            defaults.listen_admin,
            SocketAddr::from(([127, 0, 0, 1], 43872))
        );
        assert_eq!(defaults.profile, SecurityProfile::ReadOnly);
        assert_eq!(defaults.computer_scope, ComputerScope::Disabled);
        assert!(defaults.coalesce_text_blocks);
        assert!(defaults.omit_structured_content_for_web);
        assert_eq!(defaults.idle_timeout_secs, 0);
        assert!(!defaults.enable_desktop);
        assert!(!defaults.enable_all_tools);
        assert_eq!(defaults.exec_allowlist.len(), DEFAULT_EXEC_ALLOWLIST.len());
    }

    #[test]
    fn json_store_crud_and_persistence() {
        let dir = TempDir::new().expect("temp dir");
        let state_path = dir.path().join("state.json");
        let store = StateStore::open(&state_path).expect("open json state store");

        // Single-use pairing code round-trip.
        store
            .insert_pairing_code(PairingCodeRecord {
                code_hash: "hash-pair-1".to_owned(),
                max_profile: SecurityProfile::Standard,
                computer_scope: ComputerScope::Observe,
                created_at: 1000,
                expires_at: 1120,
                consumed_at: None,
            })
            .expect("insert pairing code");

        let first = store
            .consume_pairing_code("hash-pair-1".to_owned(), 1050)
            .expect("consume pairing code");
        assert!(first.is_some());
        let second = store
            .consume_pairing_code("hash-pair-1".to_owned(), 1051)
            .expect("second consume must be None");
        assert!(second.is_none());

        // Checkpoint round-trip.
        store
            .insert_checkpoint(CheckpointRecord {
                checkpoint_id: "chk-1".to_owned(),
                workspace_alias: "repo".to_owned(),
                description: "before patch".to_owned(),
                created_at: 2000,
                files_json: "[]".to_owned(),
            })
            .expect("insert checkpoint");

        drop(store);

        // Reload from disk and verify persisted state.
        let reloaded = StateStore::open(&state_path).expect("reopen json state store");
        let listed = reloaded
            .list_checkpoints(Some("repo".to_owned()), 10)
            .expect("list checkpoints");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].checkpoint_id, "chk-1");
    }
}
