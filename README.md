# `pc-mcp` (`pc`)

**Zero-runtime, bare-metal Rust MCP bridge & Linux Computer Use server** for **Gemini, ChatGPT, Codex, and Claude**.

- **2.0 MB stripped binary** — zero `tokio`, zero `hyper`, zero `axum`, zero `tower`, zero `tracing`.
- **Bare-metal Linux reactor** — custom `epoll` + `eventfd` + AVX2 `simdjson` scanner isolated inside `pc-mcp-metal` (`libc` only); **100% `#![forbid(unsafe_code)]`** across all 7 other crates.
- **Sub-10 µs workspace search** — AVX2 trigram inverted index (`fs_search` in **8.4 µs**, `fs_replace_batch` in **8.6 µs** across 500 files).
- **Codex-style live multi-connector TUI** — inspect `Gemini`, `ChatGPT`, `Codex`, `Claude`, and `OAuth` traffic live in separate tabs (`[Tab]` / `[1-9]` / mouse click) with expandable verbose args & output and automatic secret redaction.
- **Zero-trust security** — OAuth 2.1 + PKCE S256 + DCR, 2-minute pairing codes, `openat2(RESOLVE_BENEATH)` filesystem confinement, Tailscale Funnel auto-HTTPS, Fail2Ban, and instant `[p]` write-pause / `[k]` CPU kill-switch.

## Quick Start

```bash
cargo install pc-mcp
pc
```

1. Press **`[c]`** in the TUI to generate a 2-minute pairing code.
2. Connect your AI client (**Gemini Apps**, **ChatGPT Custom MCP**, **Codex**, or **Claude**) to your Tailscale Funnel HTTPS endpoint (`https://<your-host>.ts.net/mcp`) with **OAuth (DCR)**.
3. Watch every tool call, OAuth handshake, and MCP request stream live in the TUI — click any row or press **`Enter`** to expand verbose arguments and output.

## Built-in Core Tools (16)

| Category | Tools |
| :--- | :--- |
| **Filesystem (Read)** | `workspace_info`, `fs_list`, `fs_read`, `fs_read_batch`, `fs_outline`, `fs_search`, `fs_glob` |
| **Filesystem (Write)** | `fs_edit`, `fs_write`, `fs_replace_batch`, `fs_move`, `fs_delete` |
| **Execution & Git** | `shell_run`, `python_run`, `git`, `exec_manage` |

Optional Linux desktop computer-use tools (`desktop_list_windows`, `desktop_observe`, `desktop_wait_and_verify`, `desktop_click`, `desktop_type`, `desktop_scroll`, `desktop_window_manage`) can be opted in via `--enable-desktop`.

## TUI Controls

- **`[Tab]` / `[←→]` / `[1-9]` / Click tab**: Switch connector log tabs (`All`, `Gemini`, `ChatGPT`, `Codex`, `Claude`, `OAuth`)
- **`Click` / `[Enter]` / `[Space]`**: Expand or collapse verbose args & output
- **`[v]`**: Toggle all-verbose / compact mode
- **`[c]`**: Issue a 2-minute OAuth pairing code
- **`[p]` / `[k]`**: Emergency pause workspace writes / kill computer-use
- **`[i]` / `[?]`**: Toggle endpoints & workspaces drawer / shortcuts help
- **`[t]` / `[r]` / `[x]` / `[q]`**: Toggle Tailscale Funnel / revoke sessions / clear logs / quit

## License

MIT © [IRedDragonICY](https://github.com/IRedDragonICY)
