#![forbid(unsafe_code)]

//! PC Official Remote MCP (Streamable HTTP + stdio) server, zero-allocation
//! `tools/list` schema cache, and centralized fail-closed capability gate.

pub mod dispatch;
pub mod http;
pub mod protocol;
pub mod schemas;
pub mod stdio;

use std::sync::Arc;

use pc_auth::AuthService;
use pc_computer::ComputerEngine;
use pc_core::PcState;
use pc_exec::ExecEngine;
use pc_workspace::WorkspaceEngine;

pub use crate::http::{McpHttpState, PcRouter, build_http_router, build_router};
use crate::schemas::SchemaCache;

/// Core MCP server aggregating state, OAuth authentication, execution engines,
/// and the pre-serialized `tools/list` schema cache.
#[derive(Debug, Clone)]
pub struct McpServer {
    pub state: Arc<PcState>,
    pub auth: Arc<AuthService>,
    pub workspace: Arc<WorkspaceEngine>,
    pub exec: Arc<ExecEngine>,
    pub computer: Arc<ComputerEngine>,
    pub schemas: Arc<SchemaCache>,
}

impl McpServer {
    /// Constructs a new `McpServer` with pre-warmed `tools/list` schema cache.
    #[must_use]
    pub fn new(
        state: Arc<PcState>,
        auth: Arc<AuthService>,
        workspace: Arc<WorkspaceEngine>,
        exec: Arc<ExecEngine>,
        computer: Arc<ComputerEngine>,
    ) -> Self {
        Self {
            state,
            auth,
            workspace,
            exec,
            computer,
            schemas: Arc::new(SchemaCache::new()),
        }
    }

    /// Returns the native HTTP/1.1 Streamable MCP router serving `/mcp`, `/mcp/ro`,
    /// `/healthz`, and the OAuth 2.1 endpoints (`/.well-known/*`, `/oauth/*`).
    #[must_use]
    pub fn http_router(&self) -> PcRouter {
        http::build_router(Arc::new(self.clone()))
    }
}
