//! Zero-overhead newline-delimited JSON-RPC 2.0 transport over `stdin`/`stdout`
//! for local Gemini CLI, Antigravity, and MCP Inspector clients.

use std::io::{BufRead, Write};

use pc_core::{CallerIdentity, PcError, SecurityProfile};

use crate::McpServer;

impl McpServer {
    /// Runs the MCP server synchronously over newline-delimited `stdin` / `stdout`.
    ///
    /// All diagnostic logging MUST go to `stderr` (never `stdout`) so the JSON-RPC
    /// frame stream remains clean.
    pub fn run_stdio(&self) -> Result<(), PcError> {
        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        let mut lines = stdin.lock().lines();

        pc_core::pc_debug!("pc-mcp stdio transport started");

        while let Some(line_res) = lines.next() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cfg = self.state.config.load();
            let caller = CallerIdentity {
                grant_id: "local-stdio".to_owned(),
                client_name: "stdio".to_owned(),
                max_profile: cfg.profile,
                computer_scope: cfg.computer_scope,
                resource: "stdio://local".to_owned(),
                is_gemini_web: false,
            };

            let outcome = self.handle_jsonrpc_bytes(
                trimmed.as_bytes(),
                &caller,
                SecurityProfile::Elevated,
                None,
            );

            if let Some(body) = outcome.body {
                if let Err(err) = stdout.write_all(&body) {
                    pc_core::pc_warn!("stdio stdout write failed: {err}");
                    return Err(PcError::from(err));
                }
                if let Err(err) = stdout.write_all(b"\n") {
                    pc_core::pc_warn!("stdio stdout newline write failed: {err}");
                    return Err(PcError::from(err));
                }
                if let Err(err) = stdout.flush() {
                    pc_core::pc_warn!("stdio stdout flush failed: {err}");
                    return Err(PcError::from(err));
                }
            }
        }

        pc_core::pc_debug!("pc-mcp stdio transport reached EOF");
        Ok(())
    }
}
