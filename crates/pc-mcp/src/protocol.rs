//! JSON-RPC 2.0 and Model Context Protocol (MCP) wire types.
//!
//! Supports:
//! - MCP `2026-07-28` stateless `server/discover` with `_meta` (`ttlMs`, `cacheScope`)
//! - MCP `2025-11-25` `initialize` backward compatibility
//! - Standard HTTP headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`)
//! - Gemini Web response normalization (`coalesce_text_blocks`, omitting duplicate `structuredContent`)

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};

/// Latest stateless MCP protocol revision supported by PC.
pub const PROTOCOL_VERSION_LATEST: &str = "2026-07-28";

/// Backward-compatible MCP protocol revisions (`initialize` handshake).
pub const PROTOCOL_VERSION_COMPAT: &str = "2025-11-25";
pub const PROTOCOL_VERSION_2025_06: &str = "2025-06-18";
pub const PROTOCOL_VERSION_2025_03: &str = "2025-03-26";

/// All supported MCP protocol versions ordered newest-first.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    PROTOCOL_VERSION_LATEST,
    PROTOCOL_VERSION_COMPAT,
    PROTOCOL_VERSION_2025_06,
    PROTOCOL_VERSION_2025_03,
];

/// HTTP header carrying the negotiated MCP protocol version.
pub const HEADER_MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";

/// HTTP header carrying the JSON-RPC method name (for observability/routing).
pub const HEADER_MCP_METHOD: &str = "mcp-method";

/// HTTP header carrying the tool/prompt/resource name when applicable.
pub const HEADER_MCP_NAME: &str = "mcp-name";

/// Default server metadata cache TTL in milliseconds (60 seconds).
pub const DEFAULT_CACHE_TTL_MS: u64 = 60_000;

/// Default cache scope for caller-scoped capability discovery & tool lists.
pub const CACHE_SCOPE_CALLER: &str = "caller";

// Standard JSON-RPC 2.0 error codes
pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL: i32 = -32603;

// PC / MCP application-specific JSON-RPC error codes
pub const ERR_UNAUTHORIZED: i32 = -32001;
pub const ERR_FORBIDDEN: i32 = -32003;
pub const ERR_LOCKED: i32 = -32023;
pub const ERR_RATE_LIMITED: i32 = -32029;

/// Negotiates the MCP protocol version from a client-supplied version string.
///
/// Falls back to [`PROTOCOL_VERSION_LATEST`] when omitted or unrecognized.
#[must_use]
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested.map(str::trim) {
        Some(v) if v == PROTOCOL_VERSION_LATEST => PROTOCOL_VERSION_LATEST,
        Some(v) if v == PROTOCOL_VERSION_COMPAT => PROTOCOL_VERSION_COMPAT,
        Some(v) if v == PROTOCOL_VERSION_2025_06 => PROTOCOL_VERSION_2025_06,
        Some(v) if v == PROTOCOL_VERSION_2025_03 => PROTOCOL_VERSION_2025_03,
        _ => PROTOCOL_VERSION_LATEST,
    }
}

/// JSON-RPC 2.0 request identifier (string, integer, or null).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    String(String),
    Number(i64),
    Null,
}

/// Incoming JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<JsonRpcId>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Box<RawValue>>,
}

impl JsonRpcRequest {
    /// Returns `true` when this message is a notification (no `id`).
    #[must_use]
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// Outgoing JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Creates a successful JSON-RPC 2.0 response.
    #[must_use]
    pub fn ok(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Creates an error JSON-RPC 2.0 response.
    #[must_use]
    pub fn err(id: JsonRpcId, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// JSON-RPC 2.0 error payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Cache metadata emitted inside MCP `2026-07-28` `_meta` objects.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CacheMeta {
    pub ttl_ms: u64,
    pub cache_scope: String,
}

impl CacheMeta {
    /// Caller-scoped cache metadata with the default TTL.
    #[must_use]
    pub fn caller_default() -> Self {
        Self {
            ttl_ms: DEFAULT_CACHE_TTL_MS,
            cache_scope: CACHE_SCOPE_CALLER.to_owned(),
        }
    }
}

/// Server identity metadata reported in `server/discover` and `initialize`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
}

impl Default for ServerInfo {
    fn default() -> Self {
        Self {
            name: "pc".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Server capabilities advertised to MCP clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerCapabilities {
    pub tools: ToolsCapability,
}

/// Tool capability flags.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolsCapability {
    pub list_changed: bool,
}

impl Default for ServerCapabilities {
    fn default() -> Self {
        Self {
            tools: ToolsCapability {
                list_changed: false,
            },
        }
    }
}

/// Response payload for MCP `2026-07-28` stateless `server/discover`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverResult {
    pub protocol_version: String,
    pub supported_protocol_versions: Vec<String>,
    pub server_info: ServerInfo,
    pub capabilities: ServerCapabilities,
    pub stateless: bool,
    #[serde(rename = "_meta")]
    pub meta: CacheMeta,
}

impl DiscoverResult {
    /// Builds a `server/discover` payload for the negotiated protocol version.
    #[must_use]
    pub fn for_version(version: &str) -> Self {
        Self {
            protocol_version: version.to_owned(),
            supported_protocol_versions: SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            server_info: ServerInfo::default(),
            capabilities: ServerCapabilities::default(),
            stateless: true,
            meta: CacheMeta::caller_default(),
        }
    }
}

/// Response payload for MCP `2025-11-25` `initialize` (backward compatibility).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    pub protocol_version: String,
    pub server_info: ServerInfo,
    pub capabilities: ServerCapabilities,
    pub instructions: String,
    #[serde(rename = "_meta")]
    pub meta: CacheMeta,
}

impl InitializeResult {
    /// Builds an `initialize` payload for the negotiated protocol version.
    #[must_use]
    pub fn for_version(version: &str) -> Self {
        Self {
            protocol_version: version.to_owned(),
            server_info: ServerInfo::default(),
            capabilities: ServerCapabilities::default(),
            instructions: "MCP bridge to the user's local Linux PC. Use tools/list to inspect tools permitted for your active grant and security profile.".to_owned(),
            meta: CacheMeta::caller_default(),
        }
    }
}

/// Parameters for `tools/call`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallToolParams {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Box<RawValue>>,
}

/// MCP content block inside a `tools/call` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
}

impl ContentBlock {
    /// Creates a plain text content block.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }

    /// Creates a base64-encoded image content block.
    #[must_use]
    pub fn image(data: impl Into<String>, mime_type: impl Into<String>) -> Self {
        Self::Image {
            data: data.into(),
            mime_type: mime_type.into(),
        }
    }
}

/// Result payload for MCP `tools/call`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolResult {
    pub content: Vec<ContentBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
    #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

impl CallToolResult {
    /// Creates a successful tool result with text and optional structured JSON.
    #[must_use]
    pub fn ok_text(text: impl Into<String>, structured: Option<Value>) -> Self {
        Self {
            content: vec![ContentBlock::text(text)],
            structured_content: structured,
            is_error: None,
            meta: None,
        }
    }

    /// Creates a successful tool result from explicit content blocks and optional structured JSON.
    #[must_use]
    pub fn ok_blocks(content: Vec<ContentBlock>, structured: Option<Value>) -> Self {
        Self {
            content,
            structured_content: structured,
            is_error: None,
            meta: None,
        }
    }

    /// Creates a descriptive MCP tool-level error result (`isError: true`).
    #[must_use]
    pub fn tool_error(code: &str, message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            content: vec![ContentBlock::text(format!("[{code}] {msg}"))],
            structured_content: Some(json!({
                "error": {
                    "code": code,
                    "message": msg,
                }
            })),
            is_error: Some(true),
            meta: None,
        }
    }
}

/// Joins multiple `ContentBlock::Text` blocks into a single text block separated by `"\n\n"`.
///
/// Gemini Web clients may drop or mis-render subsequent text blocks when a tool
/// returns multiple text entries; coalescing them guarantees full delivery while
/// preserving any non-text blocks (such as images) in their relative order after
/// the coalesced text block.
#[must_use]
pub fn coalesce_text_blocks(blocks: Vec<ContentBlock>) -> Vec<ContentBlock> {
    let text_count = blocks
        .iter()
        .filter(|b| matches!(b, ContentBlock::Text { .. }))
        .count();

    if text_count <= 1 {
        return blocks;
    }

    let mut texts = Vec::with_capacity(text_count);
    let mut non_texts = Vec::new();

    for block in blocks {
        match block {
            ContentBlock::Text { text } => texts.push(text),
            other => non_texts.push(other),
        }
    }

    let mut out = Vec::with_capacity(1 + non_texts.len());
    out.push(ContentBlock::Text {
        text: texts.join("\n\n"),
    });
    out.extend(non_texts);
    out
}

/// Applies client-specific adaptations to a [`CallToolResult`].
///
/// - When `coalesce_enabled` is true (default for Gemini Web), joins multiple text blocks with `"\n\n"`.
/// - When `is_gemini_web && omit_structured_for_web` is true, omits `structuredContent` to prevent
///   duplicate payload rendering in Gemini Web.
#[must_use]
pub fn adapt_tool_result_for_client(
    mut result: CallToolResult,
    is_gemini_web: bool,
    coalesce_enabled: bool,
    omit_structured_for_web: bool,
) -> CallToolResult {
    if coalesce_enabled {
        result.content = coalesce_text_blocks(result.content);
    }
    if is_gemini_web && omit_structured_for_web {
        result.structured_content = None;
    }
    result
}

/// Builds a JSON-RPC 2.0 response envelope around pre-serialized `result` JSON bytes.
///
/// Avoids re-parsing or re-serializing cached `tools/list` payloads on the hot path.
#[must_use]
pub fn frame_raw_result(id: &JsonRpcId, raw_result: &[u8]) -> Vec<u8> {
    let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_owned());
    let mut buf = Vec::with_capacity(32 + id_json.len() + raw_result.len());
    buf.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    buf.extend_from_slice(id_json.as_bytes());
    buf.extend_from_slice(br#","result":"#);
    buf.extend_from_slice(raw_result);
    buf.extend_from_slice(b"}");
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_info_uses_pc_name_and_crate_version() {
        let info = ServerInfo::default();
        assert_eq!(info.name, "pc");
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn coalesce_text_blocks_joins_multiple_text_blocks_with_double_newline() {
        let blocks = vec![
            ContentBlock::text("First paragraph."),
            ContentBlock::text("Second paragraph."),
            ContentBlock::text("Third paragraph."),
        ];

        let coalesced = coalesce_text_blocks(blocks);
        assert_eq!(coalesced.len(), 1);
        assert_eq!(
            coalesced[0],
            ContentBlock::text("First paragraph.\n\nSecond paragraph.\n\nThird paragraph.")
        );
    }

    #[test]
    fn coalesce_text_blocks_preserves_images_and_single_text() {
        let blocks = vec![
            ContentBlock::text("Tree summary"),
            ContentBlock::image("base64data", "image/png"),
            ContentBlock::text("OCR fallback"),
        ];

        let coalesced = coalesce_text_blocks(blocks);
        assert_eq!(coalesced.len(), 2);
        assert_eq!(coalesced[0], ContentBlock::text("Tree summary\n\nOCR fallback"));
        assert_eq!(coalesced[1], ContentBlock::image("base64data", "image/png"));
    }

    #[test]
    fn adapt_tool_result_omits_structured_content_for_gemini_web() {
        let res = CallToolResult::ok_blocks(
            vec![ContentBlock::text("A"), ContentBlock::text("B")],
            Some(json!({"key": "value"})),
        );

        let web = adapt_tool_result_for_client(res.clone(), true, true, true);
        assert_eq!(web.content, vec![ContentBlock::text("A\n\nB")]);
        assert!(web.structured_content.is_none());

        let cli = adapt_tool_result_for_client(res, false, true, true);
        assert!(cli.structured_content.is_some());
    }

    #[test]
    fn negotiate_protocol_version_supports_2026_and_2025() {
        assert_eq!(negotiate_protocol_version(Some("2026-07-28")), "2026-07-28");
        assert_eq!(negotiate_protocol_version(Some("2025-11-25")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(None), "2026-07-28");
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2026-07-28");
    }
}
