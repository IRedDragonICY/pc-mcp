# PC Shared Crate Interface Contracts (v0.5.0)

Workspace root: `/working_dir/c_f4a92a2d5af6de01/pc`
All crates MUST follow `unsafe_code = "forbid"` and avoid `.unwrap()` / `.expect()` in non-test code.

## 1. `pc-core` Exports
- `SecurityProfile`: `#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]` with variants `ReadOnly = 0`, `Standard = 1`, `Elevated = 2`.
- `ComputerScope`: `#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]` with variants `Disabled = 0`, `Observe = 1`, `Act = 2`.
- `MountMode`: `ReadOnly`, `ReadWrite`.
- `WorkspaceMount { pub alias: String, pub path: PathBuf, pub mode: MountMode }`.
- `PcConfig`: TOML-serializable config (stored at `~/.config/pc/config.toml`) containing:
  - `listen_mcp: SocketAddr` (default `127.0.0.1:43871`)
  - `listen_admin: SocketAddr` (default `127.0.0.1:43872`)
  - `public_origin: Option<String>`
  - `profile: SecurityProfile` (default `ReadOnly`)
  - `computer_scope: ComputerScope` (default `Disabled`)
  - `computer_app_allowlist: Vec<String>`
  - `workspaces: Vec<WorkspaceMount>`
  - `data_dir: PathBuf` (default `~/.local/share/pc`)
  - `exec_allowlist: Vec<String>` (default `["git", "cargo", "rustc", "pytest", "python3", "npm", "pnpm", "bun", "go", "make"]`)
  - `coalesce_text_blocks: bool` (default `true` for Gemini Web)
  - `omit_structured_content_for_web: bool` (default `true`)
  - `idle_timeout_secs: u64` (default `0`, disabled)
  - `enable_desktop: bool` (default `false`; also controllable via `--enable-desktop` / `PC_ENABLE_DESKTOP=1`)
  - `enable_all_tools: bool` (default `false`; also controllable via `--enable-all-tools` / `PC_ENABLE_ALL_TOOLS=1`)
- `SecretString(String)`: zeroize-on-drop wrapper whose `Debug` and `Display` always output `"[REDACTED]"`.
- `CallerIdentity { pub grant_id: String, pub client_name: String, pub max_profile: SecurityProfile, pub computer_scope: ComputerScope, pub resource: String, pub is_gemini_web: bool }`.
- `PcState`:
  - `pub config: ArcSwap<PcConfig>`
  - `pub writes_paused: AtomicBool`
  - `pub computer_paused: AtomicBool`
  - `pub store: Arc<StateStore>`
  - `pub audit: Arc<AuditLogger>`
  - `pub fn effective_profile(&self, caller: &CallerIdentity, endpoint_cap: SecurityProfile) -> SecurityProfile` (monotonic `min(global, caller.max_profile, endpoint_cap)`)
  - `pub fn effective_computer_scope(&self, caller: &CallerIdentity) -> ComputerScope` (returns `Disabled` if `computer_paused` or `writes_paused` for `Act`, else `min(global, caller.computer_scope)`)
- `PcError`: `thiserror::Error` enum with variants `Unauthorized(String)`, `Forbidden(String)`, `Locked(String)`, `RateLimited(String)`, `NotFound(String)`, `Conflict(String)`, `InvalidInput(String)`, `Internal(String)`.
- `StateStore`: SQLite WAL store (wrapped in `parking_lot::Mutex<Connection>` accessed via `tokio::task::spawn_blocking`) managing tables: `oauth_clients`, `pairing_codes`, `oauth_codes`, `oauth_grants`, `oauth_tokens`, `checkpoints`.
- `AuditLogger`: bounded `tokio::sync::mpsc::Sender<AuditEvent>` background JSONL writer with secret redaction.

## 2. `pc-auth` Exports
- `AuthService::new(state: Arc<PcState>) -> Self`
- `AuthService::oauth_router(&self) -> axum::Router` handling:
  - `GET /.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp/ro` (RFC 9728)
  - `GET /.well-known/oauth-authorization-server` (RFC 8414)
  - `POST /oauth/register` (RFC 7591 DCR with `application_type` SEP-837)
  - `GET /oauth/authorize` & `POST /oauth/authorize` (zero-JS HTML consent requiring 2-min pairing code; returns `iss` per RFC 9207)
  - `POST /oauth/token` (PKCE S256 mandatory, RFC 8707 `resource` binding, refresh token family rotation & replay revocation)
- `AuthService::issue_pairing_code(&self, max_profile: SecurityProfile, computer_scope: ComputerScope) -> Result<PairingCodeReceipt, PcError>`
- `AuthService::verify_bearer(&self, token: &str, expected_resource: &str, peer_ip: IpAddr) -> Result<CallerIdentity, PcError>` (in-memory LRU cache + single-flight + Fail2Ban)
- `AuthService::revoke_all_sessions(&self) -> Result<usize, PcError>`
- `Fail2Ban`: 5 auth failures -> 15 min IP ban.
- `validate_origin_and_host(headers: &HeaderMap, allowed_hosts: &[String]) -> Result<(), PcError>` (HTTP 403 on DNS rebinding).
- `has_proxy_headers(headers: &HeaderMap) -> bool` (404 kill-switch for local admin routes).

## 3. `pc-workspace` Exports
- `WorkspaceEngine::new(state: Arc<PcState>) -> Result<Self, PcError>`
- `WorkspaceJail` (`jail.rs`), `SecretGuard` (`secrets.rs`), `CheckpointManager` (`checkpoint.rs`)
- Uniform parameter invariant: all workspace-scoped tools accept `workspace` (no `mount` parameter).
- Default FS read methods (7): `workspace_info`, `fs_list`, `fs_read`, `fs_read_batch`, `fs_outline`, `fs_search`, `fs_glob`.
- Default FS write methods (5): `fs_edit`, `fs_write`, `fs_replace_batch`, `fs_move`, `fs_delete`.
- Unified checkpoint tool (1): `checkpoint` (`action: "list" | "diff" | "restore"`), dispatching to `checkpoint_list`, `checkpoint_diff`, `checkpoint_restore`.
- Opt-in legacy/compat method (`--enable-all-tools` / `PC_ENABLE_ALL_TOOLS=1`, default `false`): `fs_patch`.

## 4. `pc-exec` Exports
- `ExecEngine::new(state: Arc<PcState>) -> Self`
- Default exec/py/git tools (4): `shell_run`, `python_run`, `git`, `exec_manage`.
- Opt-in legacy/compat tool (`--enable-all-tools` / `PC_ENABLE_ALL_TOOLS=1`, default `false`): `exec_run`.

## 5. `pc-computer` Exports
- `ComputerEngine::new(state: Arc<PcState>) -> Self`
- Opt-in desktop tools (+7, exposed only when `--enable-desktop` or `PC_ENABLE_DESKTOP=1` is set; default `false`): `desktop_list_windows`, `desktop_observe`, `desktop_wait_and_verify`, `desktop_click`, `desktop_type`, `desktop_scroll`, `desktop_window_manage`.
- Grounding invariant: `desktop_observe` ALWAYS returns structured text (AT-SPI2 pruned interactive tree + optional `tesseract` offline OCR fallback) so Gemini Web (which strips `ImageContent`) never goes blind, plus optional base64 image for multimodal clients.

## 6. `pc-mcp` Exports
- MCP server identity: `"pc"` (`v0.5.0` lean tool-calling architecture).
- Default exposed tool count: **17** (7 FS read + 5 FS write + 1 unified `checkpoint` + 4 exec/py/git).
- Optional tool expansion:
  - `--enable-desktop` / `PC_ENABLE_DESKTOP=1` (default `false`): adds 7 `desktop_*` tools.
  - `--enable-all-tools` / `PC_ENABLE_ALL_TOOLS=1` (default `false`): adds `fs_patch` and `exec_run`.
- `McpServer::new(state: Arc<PcState>, auth: Arc<AuthService>, workspace: Arc<WorkspaceEngine>, exec: Arc<ExecEngine>, computer: Arc<ComputerEngine>) -> Self`
- `McpServer::http_router(&self) -> axum::Router` serving `/mcp`, `/mcp/ro`, `/healthz`, plus `auth.oauth_router()`.
- `McpServer::run_stdio(&self) -> Result<(), PcError>` (zero-overhead stdio transport).

## 7. `pc-cli` Exports
- Binary name: `pc` (installed to `~/.local/bin/pc`), systemd user unit `pc.service`, KDE desktop entry `~/.local/share/applications/pc.desktop` (`Name=PC — Local Linux MCP`).
- CLI flags & environment variables:
  - `--enable-desktop` / `PC_ENABLE_DESKTOP=1` (default `false`)
  - `--enable-all-tools` / `PC_ENABLE_ALL_TOOLS=1` (default `false`)
