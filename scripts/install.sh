#!/usr/bin/env bash
set -euo pipefail

# PC v0.7.0 (Local Linux MCP) — Linux x86_64 Build & Install Script
# Installs ~/.local/bin/pc, prepares cloudflared if missing, KDE launcher, and optional hardened systemd --user service.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

PREFIX="${HOME}/.local"
INSTALL_SYSTEMD=0
SKIP_BUILD=0
SKIP_CLOUDFLARED=0
UNINSTALL=0
FORCE_ARCH=0
NATIVE_CPU=0

usage() {
    cat <<'EOF'
PC v0.7.0 (Local Linux MCP) Linux x86_64 Installer

Usage:
  ./scripts/install.sh [OPTIONS]

Options:
  --prefix <DIR>     Install prefix (default: ~/.local; binary goes to <DIR>/bin/pc)
  --native           Compile with RUSTFLAGS="-C target-cpu=native" (AVX2/AVX-512 LLVM auto-vectorization)
  --with-systemd     Install hardened systemd --user unit (~/.config/systemd/user/pc.service)
  --skip-build       Skip `cargo build --release` and install existing target/release/pc
  --no-cloudflared   Skip automatic installation of cloudflared tunnel helper
  --uninstall        Remove installed pc binary, desktop launcher, and systemd --user unit (preserves config/data)
  --force-arch       Allow building on non-x86_64 Linux hosts
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            [[ $# -ge 2 ]] || { echo "Error: --prefix requires a directory argument" >&2; exit 1; }
            PREFIX="$2"
            shift 2
            ;;
        --native)
            NATIVE_CPU=1
            shift
            ;;
        --with-systemd)
            INSTALL_SYSTEMD=1
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --no-cloudflared)
            SKIP_CLOUDFLARED=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --force-arch)
            FORCE_ARCH=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1' (use --help)" >&2
            exit 1
            ;;
    esac
done

BIN_DIR="${PREFIX}/bin"
BIN_DEST="${BIN_DIR}/pc"
CLOUDFLARED_DEST="${BIN_DIR}/cloudflared"
CONFIG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/pc"
CONFIG_FILE="${CONFIG_DIR}/config.toml"
DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/pc"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"
SYSTEMD_UNIT="${SYSTEMD_USER_DIR}/pc.service"
DESKTOP_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
DESKTOP_FILE="${DESKTOP_DIR}/pc.desktop"

if [[ "${UNINSTALL}" -eq 1 ]]; then
    if command -v systemctl >/dev/null 2>&1 && [[ -f "${SYSTEMD_UNIT}" ]]; then
        systemctl --user disable --now pc.service 2>/dev/null || true
    fi
    if [[ -f "${SYSTEMD_UNIT}" ]]; then
        rm -f "${SYSTEMD_UNIT}"
        echo "Removed systemd user unit: ${SYSTEMD_UNIT}"
        command -v systemctl >/dev/null 2>&1 && systemctl --user daemon-reload 2>/dev/null || true
    fi
    if [[ -f "${DESKTOP_FILE}" ]]; then
        rm -f "${DESKTOP_FILE}"
        echo "Removed app launcher: ${DESKTOP_FILE}"
    fi
    if [[ -f "${BIN_DEST}" ]]; then
        rm -f "${BIN_DEST}"
        echo "Removed binary: ${BIN_DEST}"
    fi
    echo "Preserved config (${CONFIG_DIR}) and data (${DATA_DIR}). Remove them manually if desired."
    exit 0
fi

# 1. Verify Linux x86_64 host
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [[ "${OS_NAME}" != "Linux" ]]; then
    echo "Error: PC install.sh supports Linux only (detected: ${OS_NAME})." >&2
    exit 1
fi
if [[ "${ARCH_NAME}" != "x86_64" && "${FORCE_ARCH}" -ne 1 ]]; then
    echo "Error: expected x86_64 Linux host (detected: ${ARCH_NAME}). Pass --force-arch to override." >&2
    exit 1
fi

# 2. Build release binary
BIN_SRC="${REPO_ROOT}/target/release/pc"
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
        echo "Error: Rust toolchain (cargo + rustc >= 1.85) is required. Install via https://rustup.rs" >&2
        exit 1
    fi

    RUSTC_VER="$(rustc --version | awk '{print $2}')"
    RUSTC_MAJOR="$(echo "${RUSTC_VER}" | cut -d. -f1)"
    RUSTC_MINOR="$(echo "${RUSTC_VER}" | cut -d. -f2)"
    if [[ "${RUSTC_MAJOR}" -lt 1 ]] || { [[ "${RUSTC_MAJOR}" -eq 1 ]] && [[ "${RUSTC_MINOR}" -lt 85 ]]; }; then
        echo "Error: Rust 1.85+ (Edition 2024) is required; found rustc ${RUSTC_VER}." >&2
        exit 1
    fi

    if [[ "${NATIVE_CPU}" -eq 1 ]]; then
        echo "Building PC v0.7.0 release binary (rustc ${RUSTC_VER}, RUSTFLAGS=\"-C target-cpu=native\")..."
        (
            cd "${REPO_ROOT}"
            RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C target-cpu=native" cargo build --release -p pc-cli --bin pc
        )
    else
        echo "Building PC v0.7.0 release binary (rustc ${RUSTC_VER})..."
        (
            cd "${REPO_ROOT}"
            cargo build --release -p pc-cli --bin pc
        )
    fi
fi

if [[ ! -x "${BIN_SRC}" ]]; then
    echo "Error: release binary not found at ${BIN_SRC}." >&2
    exit 1
fi

# 3. Install binary and private XDG directories
install -Dm755 "${BIN_SRC}" "${BIN_DEST}"
mkdir -p -m 0700 "${CONFIG_DIR}" "${DATA_DIR}"
chmod 0700 "${CONFIG_DIR}" "${DATA_DIR}"

echo "Installed PC v0.7.0 binary to ${BIN_DEST}"

# 4. Prepare cloudflared automatically if neither cloudflared nor tailscale is installed
if [[ "${SKIP_CLOUDFLARED}" -eq 0 ]]; then
    if command -v cloudflared >/dev/null 2>&1 || [[ -x "${CLOUDFLARED_DEST}" ]]; then
        echo "Tunnel helper ready: cloudflared detected (toggle manually with [t] in the TUI, or use Tailscale Funnel when a .ts.net public_origin is set)."
    elif command -v tailscale >/dev/null 2>&1; then
        echo "Tunnel helper ready: tailscale detected (auto-starts Tailscale Funnel when a .ts.net public_origin is set; install cloudflared to toggle quick tunnels with [t] in the TUI)."
    else
        echo "Neither cloudflared nor tailscale found; installing static cloudflared to ${CLOUDFLARED_DEST}..."
        CF_URL="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
        if command -v curl >/dev/null 2>&1; then
            if curl -fsSL "${CF_URL}" -o "${CLOUDFLARED_DEST}.tmp"; then
                install -Dm755 "${CLOUDFLARED_DEST}.tmp" "${CLOUDFLARED_DEST}"
                rm -f "${CLOUDFLARED_DEST}.tmp"
                echo "Installed cloudflared to ${CLOUDFLARED_DEST} (toggle manually with [t] in the TUI)."
            else
                rm -f "${CLOUDFLARED_DEST}.tmp"
                echo "Warning: failed to download cloudflared automatically; you can install it manually later." >&2
            fi
        elif command -v wget >/dev/null 2>&1; then
            if wget -qO "${CLOUDFLARED_DEST}.tmp" "${CF_URL}"; then
                install -Dm755 "${CLOUDFLARED_DEST}.tmp" "${CLOUDFLARED_DEST}"
                rm -f "${CLOUDFLARED_DEST}.tmp"
                echo "Installed cloudflared to ${CLOUDFLARED_DEST} (toggle manually with [t] in the TUI)."
            else
                rm -f "${CLOUDFLARED_DEST}.tmp"
                echo "Warning: failed to download cloudflared automatically; you can install it manually later." >&2
            fi
        else
            echo "Warning: neither curl nor wget found; skipping automatic cloudflared download." >&2
        fi
    fi
fi

# 5. Write starter config (canonical snake_case) only if absent
if [[ ! -f "${CONFIG_FILE}" ]]; then
    umask 077
    cat > "${CONFIG_FILE}" <<EOF
# PC v0.7.0 — Local Linux MCP Configuration
listen_mcp = "127.0.0.1:43871"
listen_admin = "127.0.0.1:43872"

# Optional static HTTPS origin (auto-starts Tailscale Funnel when .ts.net is set):
# public_origin = "https://your-host.your-tailnet.ts.net"

profile = "elevated"
computer_scope = "act"
computer_app_allowlist = []
data_dir = "${DATA_DIR}"

coalesce_text_blocks = true
omit_structured_content_for_web = true
idle_timeout_secs = 0

# Opt-in tool groups (default false; override via --enable-desktop / PC_ENABLE_DESKTOP=1
# or --enable-all-tools / PC_ENABLE_ALL_TOOLS=1):
# enable_desktop = false
# enable_all_tools = false

exec_allowlist = ["*"]

# Add explicit workspace mounts below (if empty, pc auto-mounts cwd & \$HOME read-write):
# [[workspaces]]
# alias = "project"
# path = "${HOME}/src/my-project"
# mode = "read_only"
EOF
    chmod 0600 "${CONFIG_FILE}"
    echo "Created config at ${CONFIG_FILE}"
else
    echo "Kept existing config at ${CONFIG_FILE}"
fi

# 6. Optional hardened systemd --user service
if [[ "${INSTALL_SYSTEMD}" -eq 1 ]]; then
    mkdir -p "${SYSTEMD_USER_DIR}"
    cat > "${SYSTEMD_UNIT}" <<EOF
[Unit]
Description=PC — Local Linux MCP & Computer Use Bridge
Documentation=file://${REPO_ROOT}/docs/GEMINI_APPS_SETUP.md
After=network-online.target graphical-session.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DEST} up --no-tui --tunnel auto --config ${CONFIG_FILE}
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
Environment=RUST_LOG=info

[Install]
WantedBy=default.target
EOF
    echo "Installed systemd user unit at ${SYSTEMD_UNIT}"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload || true
        echo "Enable and start with: systemctl --user enable --now pc.service"
    fi
fi

# 6b. Install clickable KDE Plasma / XDG application launcher
mkdir -p "${DESKTOP_DIR}"
cat > "${DESKTOP_FILE}" <<DESKTOP_EOF
[Desktop Entry]
Type=Application
Name=PC — Local Linux MCP
Comment=Start PC Remote MCP + HTTPS Tunnel + Live Control TUI
Exec=${BIN_DEST}
Icon=utilities-terminal
Terminal=true
Categories=Development;System;
DESKTOP_EOF
echo "Installed clickable app launcher at ${DESKTOP_FILE}"

# 7. PATH check
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        echo ""
        echo "Note: ${BIN_DIR} is not currently in your PATH."
        echo "Add this line to your shell profile (~/.bashrc or ~/.zshrc):"
        echo "  export PATH=\"${BIN_DIR}:\$PATH\""
        ;;
esac

echo ""
echo "Ready! Just run:"
echo "  pc"
echo ""
echo "That single command starts the MCP daemon (16 lean core tools), mints a 2-minute"
echo "pairing code, and opens the live control TUI in one terminal. Press [t] in the TUI"
echo "to toggle cloudflared manually, or set a .ts.net public_origin for automatic"
echo "Tailscale Funnel. Optional flags: --enable-desktop, --enable-all-tools."
