# PC Security Architecture, Threat Model & Incident Runbook

**PC (Local Linux MCP)** exposes local Linux workspaces, allowlisted developer tools, and optional Wayland desktop control to remote MCP clients such as Gemini Apps under server name `"pc"`. This document defines PC's threat model, trust boundaries, guardrail limitations, privacy protections, physical panic kill-switch, and emergency rotation procedures.

---

## 1. Security Posture & Design Invariants

- **Official Protocol Only**: PC uses Official Remote MCP + OAuth 2.1. It never scrapes browser cookies, stores Google account passwords, or automates undocumented web endpoints.
- **Minimal Default Tool Surface (v0.5.0)**: Exposes only 17 lean core tools by default (7 FS read, 5 FS write, unified `checkpoint`, and 4 exec/py/git tools: `shell_run`, `python_run`, `git`, `exec_manage`), all using uniform `workspace` parameters. Desktop Computer Use (`--enable-desktop` / `PC_ENABLE_DESKTOP=1`) and extra legacy tools (`--enable-all-tools` / `PC_ENABLE_ALL_TOOLS=1`) default to `false`.
- **Default-Deny Startup**: Out of the box, `profile = ReadOnly`, `computer_scope = Disabled`, and no workspaces are mounted until explicitly declared in `~/.config/pc/config.toml`.
- **Memory & Panic Safety**: Workspace-wide `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`, `ZeroizeOnDrop` `SecretString` (always formatting as `"[REDACTED]"`), and `serde_json >= 1.0.157` (mitigating RUSTSEC-2026-0649 & RUSTSEC-2026-0650).
- **Monotonic Capability Attenuation**:
  - Effective security profile is always:
    `effective_profile = min(global_config.profile, caller.max_profile, endpoint_cap)`
    where `/mcp/ro` hard-caps `endpoint_cap = ReadOnly`.
  - Effective computer scope is always `Disabled` whenever `computer_paused == true` (or `writes_paused == true` for `Act`), otherwise `min(global_config.computer_scope, caller.computer_scope)`.

---

## 2. Threat Model & Mitigations

| Threat / Attack Vector | Mitigation in PC |
| --- | --- |
| **Prompt Injection via Remote Web/Repo Content** | Default-deny `ReadOnly` profile, `/mcp/ro` read-only endpoint, opt-in desktop tools (`--enable-desktop` default `false`), explicit workspace mounts, `exec_allowlist`, atomic workspace edits with automatic SQLite-backed `checkpoint` rollback (`action: "list" \| "diff" \| "restore"`), and instant `writes_paused` / `computer_paused` flags. |
| **Stolen OAuth Authorization Code or Token** | Mandatory RFC 7636 PKCE `S256`, RFC 8707 `resource` audience binding, RFC 9207 `iss` verification, short-lived access tokens, and refresh-token family rotation with **automatic full-family revocation** on replay. |
| **Unauthorized OAuth Consent / Brute Force** | Zero-JS HTML `/oauth/authorize` page gated by a **2-minute, single-use local pairing code** + IP Fail2Ban (**5 auth failures → 15-minute IP ban**). |
| **DNS Rebinding from Malicious Browser Tabs** | `validate_origin_and_host` strictly validates `Host` and `Origin` headers against configured allowlisted hosts and returns HTTP `403 Forbidden` on mismatch. |
| **Reverse Proxy Exposing Local Admin Plane** | Admin plane binds exclusively to `127.0.0.1:43872` AND enforces `has_proxy_headers` — any request containing proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, etc.) triggers an immediate **HTTP 404 kill-switch**. |
| **Path Traversal & Symlink Escape** | `WorkspaceJail` uses capability-based directory handles (`cap-std`) anchored to each configured `WorkspaceMount` root; canonical escapes and out-of-tree symlinks are rejected. |
| **Secret Leakage into Model Context or Logs** | `SecretGuard` blocks/redacts sensitive files and credential patterns before returning tool output; `AuditLogger` writes structured JSONL with secret redaction; `SecretString` zeroizes on drop. |
| **Unattended Session Abuse** | Configurable `idle_timeout_secs` automatically locks/pauses idle gateways. |

---

## 3. Trust Boundaries

1. **Untrusted Internet → HTTPS Tunnel (Tailscale Funnel / Cloudflare Tunnel)**
   - Terminates TLS and forwards **only** to `127.0.0.1:43871`.
   - Never routes to `127.0.0.1:43872`.
2. **MCP Data Plane (`127.0.0.1:43871`)**
   - Unauthenticated routes are strictly limited to `/healthz`, `/.well-known/*`, `/oauth/register`, `/oauth/authorize` (requires 2-minute pairing code), and `/oauth/token` (requires valid PKCE S256 + code/refresh token).
   - `/mcp` and `/mcp/ro` require a valid, resource-bound Bearer token verified through `AuthService::verify_bearer` (in-memory LRU cache + single-flight + Fail2Ban).
3. **Local Admin Control Plane (`127.0.0.1:43872`)**
   - Strictly loopback-only, guarded by the proxy-header 404 kill-switch. Used for pairing code issuance, pause/panic toggles, and session revocation.
4. **Host OS / Desktop Session**
   - Controlled by `WorkspaceJail`, `ExecEngine` (`exec_allowlist`), and opt-in `ComputerEngine` (`--enable-desktop` / `PC_ENABLE_DESKTOP=1`, `computer_app_allowlist`, and Wayland `xdg-desktop-portal` user consent).

---

## 4. Workspace Guardrail Disclaimer

**Important Security Boundary:** PC's `WorkspaceJail` (`cap-std`), `SecretGuard`, `exec_allowlist`, and checkpointing provide strong application-layer defense-in-depth against accidental leaks and prompt-injected tool calls, **not** a kernel-level virtual machine or hardware isolation boundary.

- If you enable `Standard` or `Elevated` profiles with shell/interpreter/build tools (`shell_run`, `python_run`, or binaries in `exec_allowlist` such as `python3`, `cargo`, `npm`, `make`, or `go`), code executed by those tools runs with the permissions of your Linux user account and can read or modify files outside mounted workspaces unless you add OS-level containment (e.g., running PC under a dedicated unprivileged Linux user, Bubblewrap/`bwrap`, Firejail, or a rootless container/VM).
- **Recommended Operating Practice**:
  1. Keep `profile = "ReadOnly"` and use `/mcp/ro` for routine research, review, and Q&A.
  2. Mount only the specific repository directories you are actively working on, with `mode = "ReadOnly"` unless edits are required.
  3. Keep `--enable-desktop` and `--enable-all-tools` disabled unless specifically needed.
  4. Trim `exec_allowlist` to the minimum set of binaries needed (or empty `[]` when command execution is not required).
  5. Never mount `$HOME`, `~/.ssh`, `~/.gnupg`, `~/.aws`, or `~/.config`.

---

## 5. Sensitive-Window Blanking & Desktop Privacy

When `--enable-desktop` (`PC_ENABLE_DESKTOP=1`) is enabled and `computer_scope` is set to `Observe` or `Act`:

- **App Allowlist First**: `computer_app_allowlist` restricts desktop interaction to explicitly named application IDs. Any window outside the allowlist is excluded from action targets.
- **Sensitive-Window Blanking**: Password managers (e.g., KeePassXC, Bitwarden, 1Password), KDE Wallet (`kwallet`), Polkit/sudo authentication dialogs, private/incognito browser windows, 2FA/banking views, and screen-lock surfaces must never be added to `computer_app_allowlist` and are treated as sensitive surfaces—blanked/excluded from `desktop_observe` AT-SPI2 trees, OCR text extraction, and optional multimodal screenshots so credentials are not exfiltrated to remote LLM context.
- **Portal Visibility**: KDE Plasma 6.1+ displays an active indicator in the system tray whenever a Wayland ScreenCast or RemoteDesktop portal session is active, allowing one-click revocation directly from the compositor.

---

## 6. Physical Panic Kill-Switch

If you ever observe unexpected tool calls, edits, or desktop input, you have **three immediate physical kill-switch layers**:

1. **Atomic In-Process Pause (Sub-Millisecond)**
   - Flips `writes_paused` and `computer_paused` atomically (`AtomicBool`), immediately forcing `effective_computer_scope()` to `Disabled` and blocking all mutating filesystem/exec/desktop operations without waiting for network teardown.
2. **KDE Plasma Global Shortcut (Recommended)**
   - Bind a physical keyboard shortcut (for example `Ctrl+Alt+Shift+Backspace`) in **KDE System Settings → Shortcuts → Custom Shortcuts** to immediately terminate PC and sever the tunnel:
     ```bash
     systemctl --user stop pc.service; pkill -TERM -x pc; tailscale funnel off 2>/dev/null || true
     ```
3. **Compositor Portal Revocation**
   - Click the KDE Plasma system tray ScreenCast/RemoteDesktop icon and select **Stop Sharing** to immediately revoke compositor-level screen and input access.

---

## 7. Emergency Token & Session Rotation Runbook

Follow this runbook if you suspect a leaked OAuth token, compromised client device, or unintended prompt-injected action:

1. **Halt Activity Immediately**
   ```bash
   systemctl --user stop pc.service
   # Also disable your HTTPS tunnel if exposure is suspected:
   tailscale funnel off   # or stop cloudflared
   ```
2. **Revoke All Active OAuth Sessions & Pairing Codes**
   - Invoke `pc revoke-all` (calls `AuthService::revoke_all_sessions()`), which invalidates all active `oauth_tokens`, `oauth_grants`, `oauth_codes`, and `pairing_codes` in the SQLite WAL `StateStore` and clears the in-memory verification cache.
3. **Inspect the Audit Trail**
   - Review the redacted JSONL audit log under `data_dir` (`~/.local/share/pc/`) to identify every tool call, timestamp, workspace, and caller `grant_id`.
4. **Revert Unwanted File Changes**
   - Use PC's unified `checkpoint` tool (`action: "list" | "diff" | "restore"`) or `git` (`git status` / `git diff`) to inspect and roll back any modified workspace files.
5. **Re-Establish Trust Cleanly**
   - Review `~/.config/pc/config.toml` (restore `profile = "ReadOnly"` and `computer_scope = "Disabled"` while investigating).
   - If using Cloudflare Tunnel, optionally rotate the tunnel hostname or credentials file.
   - Restart `pc.service`, mint a fresh 2-minute pairing code (`pc pair`), and re-authorize Gemini Apps Developer Mode.
