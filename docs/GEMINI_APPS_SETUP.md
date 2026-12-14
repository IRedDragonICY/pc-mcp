# Gemini Apps Developer Mode & Linux Wayland Setup Guide

This guide walks through connecting **PC (Local Linux MCP)** to **Gemini Apps Developer Mode** (`https://gemini.google.com/devmode`) using an HTTPS tunnel, OAuth 2.1 with a 2-minute pairing code, and optional KDE Plasma 6.1+ Wayland Computer Use (`--enable-desktop` / `PC_ENABLE_DESKTOP=1`) with offline `tesseract` OCR fallback.

---

## 1. Prerequisites

- **OS / Arch**: Linux `x86_64`
- **Toolchain**: Rust `1.85+` (Edition 2024)
- **PC Binary**: Installed via `./scripts/install.sh` to `~/.local/bin/pc`
- **HTTPS Tunnel** (pick one):
  - **Tailscale** with Funnel enabled (`tailscale funnel`)
  - **Cloudflare Tunnel** (`cloudflared`)
- **Optional (for Computer Use, disabled by default)**:
  - Launch with `--enable-desktop` or `PC_ENABLE_DESKTOP=1`
  - KDE Plasma `6.1+` on Wayland (`xdg-desktop-portal` + `xdg-desktop-portal-kde`)
  - `tesseract` + English language data (`tesseract-ocr` / `tesseract-data-eng`) for offline OCR fallback

Verify `pc` is installed and on your `PATH`:

```bash
./scripts/install.sh --with-systemd
pc --help
```

---

## 2. Configure PC (`~/.config/pc/config.toml`)

PC defaults to a lean **17-tool core surface** (7 FS read, 5 FS write, unified `checkpoint`, and 4 exec/py/git tools: `shell_run`, `python_run`, `git`, `exec_manage`) under MCP server name `"pc"`, with uniform `workspace` parameters and `desktop_*` / legacy tools disabled by default.

Edit `~/.config/pc/config.toml` to declare your allowed workspaces and set `public_origin` to the exact HTTPS URL your tunnel will serve:

```toml
listen_mcp = "127.0.0.1:43871"
listen_admin = "127.0.0.1:43872"

# Must match your exact HTTPS tunnel origin (no trailing slash).
# Used for RFC 9728 / RFC 8414 metadata, RFC 9207 `iss`, and RFC 8707 `resource`.
public_origin = "https://your-host.your-tailnet.ts.net"

# Start ReadOnly; raise to "Standard" only when you want workspace edits (fs_edit / fs_write).
profile = "ReadOnly"

# Keep "Disabled" until Wayland portal permissions, allowlist, and --enable-desktop are configured (Section 6).
computer_scope = "Disabled"
computer_app_allowlist = ["org.kde.konsole", "code", "firefox"]

data_dir = "/home/YOUR_USER/.local/share/pc"

# Gemini Web compatibility defaults (recommended)
coalesce_text_blocks = true
omit_structured_content_for_web = true

# Optional automatic idle pause (seconds; 0 disables)
idle_timeout_secs = 0

exec_allowlist = ["git", "cargo", "rustc", "pytest", "python3", "npm", "pnpm", "bun", "go", "make"]

[[workspaces]]
alias = "project"
path = "/home/YOUR_USER/src/my-project"
mode = "ReadOnly"
```

Start PC (either directly via `pc`, from the KDE launcher **PC — Local Linux MCP**, or via `systemd --user`):

```bash
systemctl --user enable --now pc.service
# Verify local health check:
curl -fsS http://127.0.0.1:43871/healthz
```

### Optional Tool Surface Flags (Default `false`)

- `--enable-desktop` or `PC_ENABLE_DESKTOP=1`: exposes the 7 `desktop_*` Wayland/KDE Computer Use tools.
- `--enable-all-tools` or `PC_ENABLE_ALL_TOOLS=1`: exposes additional legacy/compat tools (`fs_patch`, `exec_run`).

---

## 3. Expose ONLY the MCP Data Plane Over HTTPS

**Never expose port `43872` (`listen_admin`) to any tunnel or reverse proxy.** Even though PC enforces a proxy-header 404 kill-switch on admin routes, only `127.0.0.1:43871` should ever be tunneled.

### Option A: Tailscale Funnel (Fastest Zero-Config HTTPS)

```bash
tailscale funnel --bg 43871
tailscale funnel status
```

Verify public OAuth metadata discovery from your Funnel URL:

```bash
curl -fsS "https://your-host.your-tailnet.ts.net/healthz"
curl -fsS "https://your-host.your-tailnet.ts.net/.well-known/oauth-protected-resource"
curl -fsS "https://your-host.your-tailnet.ts.net/.well-known/oauth-authorization-server"
```

### Option B: Cloudflare Tunnel (`cloudflared`)

Create a named tunnel (`cloudflared tunnel create pc`) and configure `~/.cloudflared/config.yml`:

```yaml
tunnel: <YOUR-TUNNEL-UUID>
credentials-file: /home/YOUR_USER/.cloudflared/<YOUR-TUNNEL-UUID>.json

ingress:
  - hostname: pc.example.com
    service: http://127.0.0.1:43871
  - service: http_status:404
```

Route DNS (`cloudflared tunnel route dns pc pc.example.com`), start `cloudflared tunnel run pc`, and set `public_origin = "https://pc.example.com"` in `~/.config/pc/config.toml` before restarting PC.

---

## 4. Issue a 2-Minute One-Time Pairing Code

Before authorizing Gemini Apps, generate a short-lived (2-minute) single-use pairing code locally on the host machine. The pairing code caps the granted session's `max_profile` and `computer_scope`:

```bash
# Example: Read-only workspace grant, Computer Use disabled
pc pair --profile read-only --computer disabled

# Example: Standard workspace writes + Observe-only desktop grounding
pc pair --profile standard --computer observe
```

Copy the printed pairing code—it expires automatically after **2 minutes** and is invalidated immediately after a single use.

---

## 5. Connect in Gemini Apps Developer Mode

1. Open **[https://gemini.google.com/devmode](https://gemini.google.com/devmode)** in your browser while signed in to your Google account.
2. Enable **Developer Mode** and select **Add Remote MCP Server** (or equivalent MCP connector entry).
3. Enter your PC MCP endpoint URL:
   - **Guaranteed read-only endpoint** (hard-capped at `ReadOnly` regardless of global config):
     `https://<your-public-origin>/mcp/ro`
   - **Profile-governed endpoint** (governed by `min(global_config, caller_grant)`):
     `https://<your-public-origin>/mcp`
4. Choose **OAuth 2.1** authentication. Gemini Apps automatically performs:
   - `GET /.well-known/oauth-protected-resource` (RFC 9728)
   - `GET /.well-known/oauth-authorization-server` (RFC 8414)
   - `POST /oauth/register` (RFC 7591 Dynamic Client Registration with `application_type`)
   - Redirect to `GET /oauth/authorize` with PKCE `S256` and RFC 8707 `resource`
5. Your browser opens PC's **zero-JavaScript HTML consent screen**:
   - Verify the requested client name, `resource` URL, and capability ceiling.
   - Enter your **2-minute pairing code** and click **Approve**.
6. PC redirects back to Gemini Apps with the authorization code and `iss` (RFC 9207). Gemini Apps exchanges the code at `POST /oauth/token` using PKCE `S256` and begins listing tools from server `"pc"`.
7. Run a quick read-only smoke test in Gemini:
   > *"Call `workspace_info` and list the top-level files in my `project` workspace."*

---

## 6. Opt-In KDE Plasma 6.1+ Wayland Computer Use & `tesseract` OCR Fallback

PC's `pc-computer` crate uses native Wayland portals and AT-SPI2 rather than X11 scraping. In **v0.5.0**, the 7 `desktop_*` tools are **disabled by default** to keep the tool surface lean; pass `--enable-desktop` or set `PC_ENABLE_DESKTOP=1` when launching `pc` to opt in.

### 6.1 Verify `xdg-desktop-portal` on KDE Plasma 6.1+

Ensure both the core portal and KDE backend are installed and active in your Wayland graphical session:

```bash
systemctl --user status xdg-desktop-portal xdg-desktop-portal-kde
```

On Debian/Ubuntu/Arch/Fedora, install them if missing:

- **Arch**: `sudo pacman -S xdg-desktop-portal xdg-desktop-portal-kde`
- **Fedora**: `sudo dnf install xdg-desktop-portal xdg-desktop-portal-kde`
- **Ubuntu/Debian**: `sudo apt install xdg-desktop-portal xdg-desktop-portal-kde`

When PC first invokes `desktop_observe` or an input action (`desktop_click`, `desktop_type`, `desktop_scroll`), KDE Plasma displays the native **ScreenCast / RemoteDesktop portal consent dialog** so you explicitly approve desktop access and can revoke it from the Plasma system tray at any time.

### 6.2 Enable AT-SPI2 Accessibility Tree Grounding

`desktop_observe` always returns a pruned, structured AT-SPI2 interactive UI tree so Gemini Web (which strips `ImageContent` blocks) can still reason accurately over buttons, inputs, tabs, and labels.

1. In KDE **System Settings → Accessibility → Screen Reader**, enable accessibility support (or ensure `org.a11y.Bus` is running on the session D-Bus).
2. For Qt/KDE apps, verify `QT_ACCESSIBILITY=1` is exported in your graphical session environment.
3. Verify the AT-SPI2 bus is reachable:

   ```bash
   busctl --user status org.a11y.Bus
   ```

### 6.3 Install `tesseract` Offline OCR Fallback

Some Wayland surfaces (GPU canvases, games, PDF viewers, or Electron apps launched without `--force-renderer-accessibility`) expose sparse AT-SPI2 trees. PC automatically falls back to offline `tesseract` OCR to populate structured text grounding alongside the UI tree.

Install `tesseract`:

- **Arch**: `sudo pacman -S tesseract tesseract-data-eng`
- **Fedora**: `sudo dnf install tesseract tesseract-langpack-eng`
- **Ubuntu/Debian**: `sudo apt install tesseract-ocr tesseract-ocr-eng`

Verify it is available on `PATH`:

```bash
tesseract --version
```

### 6.4 Enable Computer Use Safely

1. Populate `computer_app_allowlist` in `~/.config/pc/config.toml` with only the specific desktop app IDs you want PC to observe or interact with.
2. Start with `computer_scope = "Observe"` (read-only screen/UI inspection) before considering `computer_scope = "Act"`.
3. Launch `pc` with `--enable-desktop` (or `PC_ENABLE_DESKTOP=1`) so the 7 `desktop_*` tools are advertised.
4. Issue a new pairing code scoped to `--computer observe` (or `--computer act`) if you want an existing Gemini Apps session to receive the new cap.

---

## 7. Troubleshooting

| Symptom | Cause & Fix |
| --- | --- |
| `403 Forbidden` on `/mcp` or `/oauth/*` | `Host` / `Origin` mismatch (DNS rebinding protection). Ensure `public_origin` in `config.toml` matches the exact HTTPS tunnel hostname and that your tunnel preserves the public `Host` header. |
| `400 invalid_target` / `resource` mismatch | RFC 8707 `resource` parameter did not match `public_origin` + `/mcp` (or `/mcp/ro`). Re-check trailing slashes and `public_origin`. |
| Pairing code rejected | Pairing codes expire after **2 minutes** and are single-use. Run `pc pair` to mint a fresh code. |
| `429` / temporary IP lockout | Fail2Ban triggers a **15-minute ban** after 5 consecutive auth failures from the same IP. Fix credentials before retrying. |
| `404` on admin endpoint | Expected if accessed via a reverse proxy carrying forwarding headers (`X-Forwarded-For`, `Forwarded`, etc.). Admin calls must originate directly from `127.0.0.1`. |
| `desktop_*` tools missing from `tools/list` | Desktop Computer Use is opt-in (`false` by default). Launch with `--enable-desktop` or `PC_ENABLE_DESKTOP=1`. |
| `fs_patch` or `exec_run` missing from `tools/list` | Legacy tools are opt-in (`false` by default). Use `fs_edit`/`fs_write` and `shell_run`/`python_run`, or launch with `--enable-all-tools` / `PC_ENABLE_ALL_TOOLS=1`. |
| Empty UI tree in `desktop_observe` | Confirm `org.a11y.Bus` is active, the target app is in `computer_app_allowlist`, and `tesseract` is installed for OCR fallback. |
