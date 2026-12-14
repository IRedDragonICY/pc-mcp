#![forbid(unsafe_code)]

//! Bare-metal, zero-runtime RFC 9112 HTTP/1.1 server and Unix-socket client.
//!
//! Powered by `pc_metal::epoll_rt::EpollReactor`, `ShutdownSignal`, and standard
//! blocking sockets on per-connection OS threads (zero Tokio).
//!
//! Security hardening:
//! - Caps header blocks at 32 KiB and 128 headers.
//! - Rejects bare CR/LF and whitespace before header colons.
//! - Rejects simultaneous `Transfer-Encoding` and `Content-Length` (`400 Bad Request`)
//!   to prevent HTTP request smuggling.
//! - Rejects duplicate conflicting `Content-Length` headers (`400 Bad Request`).
//! - Enforces `max_body_bytes` on both fixed-length and chunked bodies (`413 Payload Too Large`).
//! - Supports HTTP/1.1 keep-alive with a 15-second idle read timeout.

use std::fmt;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::io::AsRawFd as _;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pc_metal::epoll_rt::{EpollEvent, EpollReactor};

use crate::sync::ShutdownSignal;

/// Maximum total size of the HTTP request/response header block (including `\r\n\r\n`).
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Maximum number of HTTP headers accepted per message.
pub const MAX_HEADERS: usize = 128;
/// Idle read timeout for HTTP/1.1 keep-alive connections and reads.
pub const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(15);

const MAX_CHUNK_LINE_BYTES: usize = 4096;
#[cfg(unix)]
const MAX_CLIENT_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

const TOKEN_LISTENER: u64 = 1;
const TOKEN_SHUTDOWN: u64 = 2;

/// HTTP status code wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(pub u16);

impl StatusCode {
    pub const OK: Self = Self(200);
    pub const ACCEPTED: Self = Self(202);
    pub const NO_CONTENT: Self = Self(204);
    pub const FOUND: Self = Self(302);
    pub const SEE_OTHER: Self = Self(303);
    pub const BAD_REQUEST: Self = Self(400);
    pub const UNAUTHORIZED: Self = Self(401);
    pub const FORBIDDEN: Self = Self(403);
    pub const NOT_FOUND: Self = Self(404);
    pub const METHOD_NOT_ALLOWED: Self = Self(405);
    pub const PAYLOAD_TOO_LARGE: Self = Self(413);
    pub const LOCKED: Self = Self(423);
    pub const TOO_MANY_REQUESTS: Self = Self(429);
    pub const REQUEST_HEADER_FIELDS_TOO_LARGE: Self = Self(431);
    pub const INTERNAL_SERVER_ERROR: Self = Self(500);
    pub const BAD_GATEWAY: Self = Self(502);
    pub const SERVICE_UNAVAILABLE: Self = Self(503);

    /// Returns the numeric status code.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the canonical RFC 9110 reason phrase for common status codes.
    #[must_use]
    pub const fn canonical_reason(self) -> &'static str {
        match self.0 {
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            204 => "No Content",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            409 => "Conflict",
            411 => "Length Required",
            413 => "Payload Too Large",
            414 => "URI Too Long",
            415 => "Unsupported Media Type",
            422 => "Unprocessable Content",
            423 => "Locked",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            505 => "HTTP Version Not Supported",
            _ => "",
        }
    }

    /// Returns `true` if the status code is in the `2xx` range (`200..=299`).
    #[must_use]
    pub const fn is_success(self) -> bool {
        self.0 >= 200 && self.0 < 300
    }
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = self.canonical_reason();
        if reason.is_empty() {
            write!(f, "{}", self.0)
        } else {
            write!(f, "{} {reason}", self.0)
        }
    }
}

/// Parsed or outbound HTTP/1.1 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    /// Header pairs with lowercased header names.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub remote_addr: Option<SocketAddr>,
}

impl Request {
    /// Creates a new request from an HTTP method and target URI (splitting any `?query`).
    #[must_use]
    pub fn new(method: &str, uri: &str) -> Self {
        let (path, query) = match uri.split_once('?') {
            Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
            None => (uri.to_owned(), None),
        };
        Self {
            method: method.to_owned(),
            path,
            query,
            headers: Vec::new(),
            body: Vec::new(),
            remote_addr: None,
        }
    }

    /// Looks up the first header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Appends a header with a lowercased name.
    #[must_use]
    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_ascii_lowercase(), value.into()));
        self
    }

    /// Replaces the request body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Attaches a remote peer socket address.
    #[must_use]
    pub fn with_remote_addr(mut self, addr: SocketAddr) -> Self {
        self.remote_addr = Some(addr);
        self
    }

    /// Reconstructs the request target URI (`path` or `path?query`).
    #[must_use]
    pub fn uri(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }
}

/// HTTP/1.1 response.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// Creates an empty response with the given status code.
    #[must_use]
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Creates a `text/plain; charset=utf-8` response.
    #[must_use]
    pub fn text(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![(
                "content-type".to_owned(),
                "text/plain; charset=utf-8".to_owned(),
            )],
            body: body.into().into_bytes(),
        }
    }

    /// Creates a `text/html; charset=utf-8` response.
    #[must_use]
    pub fn html(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![(
                "content-type".to_owned(),
                "text/html; charset=utf-8".to_owned(),
            )],
            body: body.into().into_bytes(),
        }
    }

    /// Serializes `value` as JSON (`application/json`).
    ///
    /// Falls back to `500 Internal Server Error` if serialization fails.
    #[must_use]
    pub fn json<T: serde::Serialize>(status: StatusCode, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(bytes) => Self::json_bytes(status, bytes),
            Err(_) => Self::text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "JSON serialization failed",
            ),
        }
    }

    /// Creates an `application/json` response from pre-serialized JSON bytes.
    #[must_use]
    pub fn json_bytes(status: StatusCode, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body,
        }
    }

    /// Creates an empty response with the given status code.
    #[must_use]
    pub fn empty(status: StatusCode) -> Self {
        Self::new(status)
    }

    /// Creates a redirect response with a `location` header.
    #[must_use]
    pub fn redirect(status: StatusCode, location: impl Into<String>) -> Self {
        Self::new(status).with_header("location", location)
    }

    /// Appends a header with a lowercased name.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers
            .push((name.into().to_ascii_lowercase(), value.into()));
        self
    }

    /// Looks up the first header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the response status code.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }
}

/// Serves HTTP/1.1 requests over a TCP listener until `shutdown` is triggered.
pub fn serve_http1<F>(
    listener: TcpListener,
    max_body_bytes: usize,
    shutdown: ShutdownSignal,
    handler: F,
) -> io::Result<()>
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    listener.set_nonblocking(true)?;

    let reactor = EpollReactor::new()?;
    reactor.add(listener.as_raw_fd(), TOKEN_LISTENER, EpollReactor::READABLE)?;
    let shutdown_fd = shutdown.as_raw_fd();
    if shutdown_fd >= 0 {
        reactor.add(shutdown_fd, TOKEN_SHUTDOWN, EpollReactor::READABLE)?;
    }

    let mut events: Vec<EpollEvent> = Vec::with_capacity(16);

    loop {
        if shutdown.is_triggered() {
            break;
        }

        let n = reactor.wait(&mut events, 250)?;
        let mut listener_ready = false;
        for ev in &events[..n] {
            if ev.token == TOKEN_SHUTDOWN {
                return Ok(());
            }
            if ev.token == TOKEN_LISTENER {
                listener_ready = true;
            }
        }

        if shutdown.is_triggered() {
            break;
        }
        if !listener_ready {
            continue;
        }

        loop {
            if shutdown.is_triggered() {
                return Ok(());
            }
            match listener.accept() {
                Ok((stream, remote_addr)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(IDLE_READ_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(IDLE_READ_TIMEOUT));
                    let handler = Arc::clone(&handler);
                    let _ = std::thread::Builder::new()
                        .name("pc-http".into())
                        .spawn(move || {
                            handle_connection(
                                stream,
                                Some(remote_addr),
                                max_body_bytes,
                                handler,
                                |s| {
                                    let _ = s.shutdown(Shutdown::Both);
                                },
                            );
                        });
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if is_transient_accept_error(&err) => continue,
                Err(err) => return Err(err),
            }
        }
    }

    Ok(())
}

/// Serves HTTP/1.1 requests over a Unix domain socket listener until `shutdown` is triggered.
#[cfg(unix)]
pub fn serve_unix_http1<F>(
    listener: UnixListener,
    max_body_bytes: usize,
    shutdown: ShutdownSignal,
    handler: F,
) -> io::Result<()>
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    listener.set_nonblocking(true)?;

    let reactor = EpollReactor::new()?;
    reactor.add(listener.as_raw_fd(), TOKEN_LISTENER, EpollReactor::READABLE)?;
    let shutdown_fd = shutdown.as_raw_fd();
    if shutdown_fd >= 0 {
        reactor.add(shutdown_fd, TOKEN_SHUTDOWN, EpollReactor::READABLE)?;
    }

    let mut events: Vec<EpollEvent> = Vec::with_capacity(16);

    loop {
        if shutdown.is_triggered() {
            break;
        }

        let n = reactor.wait(&mut events, 250)?;
        let mut listener_ready = false;
        for ev in &events[..n] {
            if ev.token == TOKEN_SHUTDOWN {
                return Ok(());
            }
            if ev.token == TOKEN_LISTENER {
                listener_ready = true;
            }
        }

        if shutdown.is_triggered() {
            break;
        }
        if !listener_ready {
            continue;
        }

        loop {
            if shutdown.is_triggered() {
                return Ok(());
            }
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(IDLE_READ_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(IDLE_READ_TIMEOUT));
                    let handler = Arc::clone(&handler);
                    let _ = std::thread::Builder::new()
                        .name("pc-unix-http".into())
                        .spawn(move || {
                            handle_connection(stream, None, max_body_bytes, handler, |s| {
                                let _ = s.shutdown(Shutdown::Both);
                            });
                        });
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if is_transient_accept_error(&err) => continue,
                Err(err) => return Err(err),
            }
        }
    }

    Ok(())
}

/// Alias for [`serve_unix_http1`].
#[cfg(unix)]
pub fn serve_http1_unix<F>(
    listener: UnixListener,
    max_body_bytes: usize,
    shutdown: ShutdownSignal,
    handler: F,
) -> io::Result<()>
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    serve_unix_http1(listener, max_body_bytes, shutdown, handler)
}

/// Sends a single HTTP/1.1 request over a Unix domain socket and reads the response.
#[cfg(unix)]
pub fn send_http1_unix(socket_path: &Path, req: &Request) -> Result<Response, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|err| format!("failed to connect to unix socket: {err}"))?;
    let _ = stream.set_read_timeout(Some(IDLE_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IDLE_READ_TIMEOUT));

    let raw_req = serialize_request(req)?;
    stream
        .write_all(&raw_req)
        .map_err(|err| format!("failed writing HTTP request: {err}"))?;
    stream
        .flush()
        .map_err(|err| format!("failed flushing HTTP request: {err}"))?;

    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    read_response(&mut stream, is_head)
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

#[derive(Debug)]
enum ReadRequestError {
    Eof,
    Timeout,
    Io,
    Protocol(StatusCode, &'static str),
}

fn handle_connection<S, F, C>(
    mut stream: S,
    remote_addr: Option<SocketAddr>,
    max_body_bytes: usize,
    handler: Arc<F>,
    close_fn: C,
) where
    S: Read + Write,
    F: Fn(Request) -> Response + Send + Sync + 'static,
    C: FnOnce(&S),
{
    let mut buf = Vec::with_capacity(4096);

    loop {
        match read_http1_request(&mut stream, &mut buf, max_body_bytes, remote_addr) {
            Ok((req, mut keep_alive)) => {
                let is_head = req.method.eq_ignore_ascii_case("HEAD");
                let resp = handler(req);

                if resp
                    .header("connection")
                    .is_some_and(|v| header_has_token(v, "close"))
                {
                    keep_alive = false;
                }

                let wire = serialize_response(&resp, keep_alive, is_head);
                let write_ok = stream.write_all(&wire).is_ok() && stream.flush().is_ok();

                if !write_ok || !keep_alive {
                    break;
                }
            }
            Err(ReadRequestError::Protocol(status, msg)) => {
                let resp = Response::text(status, msg);
                let wire = serialize_response(&resp, false, false);
                let _ = stream.write_all(&wire);
                let _ = stream.flush();
                break;
            }
            Err(ReadRequestError::Eof | ReadRequestError::Timeout | ReadRequestError::Io) => {
                break;
            }
        }
    }

    close_fn(&stream);
}

const fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn parse_strict_content_length(raw: &str) -> Option<usize> {
    let mut parsed: Option<usize> = None;
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let val = trimmed.parse::<usize>().ok()?;
        if let Some(prev) = parsed {
            if prev != val {
                return None;
            }
        } else {
            parsed = Some(val);
        }
    }
    parsed
}

struct ParsedRequestHead {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
    keep_alive: bool,
}

fn parse_request_head(
    head_bytes: &[u8],
    max_body_bytes: usize,
) -> Result<ParsedRequestHead, (StatusCode, &'static str)> {
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid UTF-8 in HTTP headers"))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or((StatusCode::BAD_REQUEST, "missing HTTP request line"))?;

    if request_line.is_empty() || request_line.contains('\r') || request_line.contains('\n') {
        return Err((StatusCode::BAD_REQUEST, "malformed HTTP request line"));
    }

    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .ok_or((StatusCode::BAD_REQUEST, "missing HTTP method"))?;
    let target = parts
        .next()
        .ok_or((StatusCode::BAD_REQUEST, "missing HTTP request target"))?;
    let version = parts
        .next()
        .ok_or((StatusCode::BAD_REQUEST, "missing HTTP version"))?;
    if parts.next().is_some() {
        return Err((StatusCode::BAD_REQUEST, "unexpected spaces in request line"));
    }

    if method.is_empty() || !method.bytes().all(is_http_token_byte) {
        return Err((StatusCode::BAD_REQUEST, "invalid HTTP method"));
    }
    if target.is_empty()
        || target
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err((StatusCode::BAD_REQUEST, "invalid HTTP request target"));
    }

    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Err((StatusCode::BAD_REQUEST, "unsupported HTTP version"));
        }
    };

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (target.to_owned(), None),
    };

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut transfer_encodings: Vec<String> = Vec::new();
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err((StatusCode::BAD_REQUEST, "bare CR/LF in header"));
        }
        if headers.len() >= MAX_HEADERS {
            return Err((StatusCode::BAD_REQUEST, "too many HTTP headers"));
        }
        let (raw_name, raw_value) = line
            .split_once(':')
            .ok_or((StatusCode::BAD_REQUEST, "malformed HTTP header"))?;
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_token_byte) {
            return Err((StatusCode::BAD_REQUEST, "invalid HTTP header name"));
        }
        if raw_value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err((StatusCode::BAD_REQUEST, "invalid HTTP header value"));
        }
        let name = raw_name.to_ascii_lowercase();
        let value = raw_value.trim_matches([' ', '\t']).to_owned();

        if name == "content-length" {
            let parsed = parse_strict_content_length(&value)
                .ok_or((StatusCode::BAD_REQUEST, "invalid Content-Length"))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "conflicting duplicate Content-Length headers",
                    ));
                }
            } else {
                content_length = Some(parsed);
            }
        } else if name == "transfer-encoding" {
            for token in value.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if t.is_empty() {
                    return Err((StatusCode::BAD_REQUEST, "empty Transfer-Encoding token"));
                }
                transfer_encodings.push(t);
            }
        } else if name == "connection" {
            if header_has_token(&value, "close") {
                conn_close = true;
            }
            if header_has_token(&value, "keep-alive") {
                conn_keep_alive = true;
            }
        }

        headers.push((name, value));
    }

    // RFC 9112 Section 6.3: reject simultaneous Transfer-Encoding + Content-Length.
    if !transfer_encodings.is_empty() && content_length.is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            "simultaneous Transfer-Encoding and Content-Length headers are forbidden",
        ));
    }

    let framing = if !transfer_encodings.is_empty() {
        if transfer_encodings.len() == 1 && transfer_encodings[0] == "chunked" {
            BodyFraming::Chunked
        } else {
            return Err((StatusCode::BAD_REQUEST, "unsupported Transfer-Encoding"));
        }
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "payload too large"));
        }
        if len == 0 {
            BodyFraming::None
        } else {
            BodyFraming::ContentLength(len)
        }
    } else {
        BodyFraming::None
    };

    let keep_alive = if is_http11 {
        !conn_close
    } else {
        conn_keep_alive && !conn_close
    };

    Ok(ParsedRequestHead {
        method: method.to_owned(),
        path,
        query,
        headers,
        framing,
        keep_alive,
    })
}

fn read_more<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> Result<usize, ReadRequestError> {
    let mut tmp = [0u8; 4096];
    loop {
        match reader.read(&mut tmp) {
            Ok(0) => return Err(ReadRequestError::Eof),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                return Ok(n);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ReadRequestError::Timeout);
            }
            Err(_) => return Err(ReadRequestError::Io),
        }
    }
}

fn read_http1_request<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
    remote_addr: Option<SocketAddr>,
) -> Result<(Request, bool), ReadRequestError> {
    let header_end = loop {
        if let Some(pos) = find_header_end(buf) {
            if pos + 4 > MAX_HEADER_BYTES {
                return Err(ReadRequestError::Protocol(
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    "header block exceeds 32 KiB limit",
                ));
            }
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(ReadRequestError::Protocol(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "header block exceeds 32 KiB limit",
            ));
        }
        read_more(reader, buf)?;
    };

    let head = parse_request_head(&buf[..header_end], max_body_bytes)
        .map_err(|(status, msg)| ReadRequestError::Protocol(status, msg))?;
    buf.drain(..header_end + 4);

    let body = match head.framing {
        BodyFraming::None => Vec::new(),
        BodyFraming::ContentLength(len) => {
            while buf.len() < len {
                read_more(reader, buf)?;
            }
            buf.drain(..len).collect()
        }
        BodyFraming::Chunked => read_chunked_body(reader, buf, max_body_bytes)?,
    };

    let req = Request {
        method: head.method,
        path: head.path,
        query: head.query,
        headers: head.headers,
        body,
        remote_addr,
    };

    Ok((req, head.keep_alive))
}

fn read_chunked_body<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, ReadRequestError> {
    let mut body = Vec::new();

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(buf) {
                if pos > MAX_CHUNK_LINE_BYTES {
                    return Err(ReadRequestError::Protocol(
                        StatusCode::BAD_REQUEST,
                        "chunk size line too long",
                    ));
                }
                break pos;
            }
            if buf.len() > MAX_CHUNK_LINE_BYTES {
                return Err(ReadRequestError::Protocol(
                    StatusCode::BAD_REQUEST,
                    "chunk size line too long",
                ));
            }
            read_more(reader, buf)?;
        };

        let line_str = std::str::from_utf8(&buf[..line_end]).map_err(|_| {
            ReadRequestError::Protocol(StatusCode::BAD_REQUEST, "invalid UTF-8 in chunk size")
        })?;
        let size_part = line_str
            .split_once(';')
            .map_or(line_str, |(sz, _)| sz)
            .trim_matches([' ', '\t']);

        if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ReadRequestError::Protocol(
                StatusCode::BAD_REQUEST,
                "invalid chunk size",
            ));
        }
        let chunk_size = usize::from_str_radix(size_part, 16).map_err(|_| {
            ReadRequestError::Protocol(StatusCode::BAD_REQUEST, "chunk size overflow")
        })?;
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            // Consume optional trailer headers up to the terminating empty CRLF line.
            let mut trailer_bytes = 0usize;
            let mut trailer_count = 0usize;
            loop {
                let trailer_end = loop {
                    if let Some(pos) = find_crlf(buf) {
                        break pos;
                    }
                    if trailer_bytes + buf.len() > MAX_HEADER_BYTES {
                        return Err(ReadRequestError::Protocol(
                            StatusCode::BAD_REQUEST,
                            "chunked trailers exceed limit",
                        ));
                    }
                    read_more(reader, buf)?;
                };

                if trailer_end == 0 {
                    buf.drain(..2);
                    break;
                }
                trailer_count += 1;
                trailer_bytes = trailer_bytes.saturating_add(trailer_end + 2);
                if trailer_count > MAX_HEADERS || trailer_bytes > MAX_HEADER_BYTES {
                    return Err(ReadRequestError::Protocol(
                        StatusCode::BAD_REQUEST,
                        "chunked trailers exceed limit",
                    ));
                }
                buf.drain(..trailer_end + 2);
            }
            break;
        }

        let new_len = body.len().checked_add(chunk_size).ok_or(
            ReadRequestError::Protocol(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
        )?;
        if new_len > max_body_bytes {
            return Err(ReadRequestError::Protocol(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload too large",
            ));
        }

        let needed = chunk_size.checked_add(2).ok_or(ReadRequestError::Protocol(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload too large",
        ))?;
        while buf.len() < needed {
            read_more(reader, buf)?;
        }

        if buf[chunk_size] != b'\r' || buf[chunk_size + 1] != b'\n' {
            return Err(ReadRequestError::Protocol(
                StatusCode::BAD_REQUEST,
                "missing CRLF after chunk payload",
            ));
        }

        body.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..needed);
    }

    Ok(body)
}

/// Serializes a [`Response`] into wire-format HTTP/1.1 bytes.
#[must_use]
pub fn serialize_response(resp: &Response, keep_alive: bool, is_head: bool) -> Vec<u8> {
    let status_code = resp.status.as_u16();
    let reason = resp.status.canonical_reason();
    let no_body_status = (100..200).contains(&status_code) || status_code == 204 || status_code == 304;

    let mut head = String::with_capacity(256);
    if reason.is_empty() {
        let _ = write!(head, "HTTP/1.1 {status_code}\r\n");
    } else {
        let _ = write!(head, "HTTP/1.1 {status_code} {reason}\r\n");
    }

    let mut has_content_length = false;
    for (name, value) in &resp.headers {
        if name.is_empty()
            || !name.bytes().all(is_http_token_byte)
            || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            continue;
        }
        if name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if no_body_status {
                continue;
            }
            has_content_length = true;
        }
        let _ = write!(head, "{name}: {value}\r\n");
    }

    if !no_body_status && !has_content_length {
        let _ = write!(head, "content-length: {}\r\n", resp.body.len());
    }

    if keep_alive {
        head.push_str("connection: keep-alive\r\n\r\n");
    } else {
        head.push_str("connection: close\r\n\r\n");
    }

    let mut out = head.into_bytes();
    if !is_head && !no_body_status {
        out.extend_from_slice(&resp.body);
    }
    out
}

#[cfg(unix)]
fn serialize_request(req: &Request) -> Result<Vec<u8>, String> {
    if req.method.is_empty() || !req.method.bytes().all(is_http_token_byte) {
        return Err("invalid HTTP request method".to_owned());
    }
    let raw_uri = req.uri();
    let uri = if raw_uri.is_empty() { "/" } else { &raw_uri };
    if uri
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("invalid HTTP request URI".to_owned());
    }

    let mut head = String::with_capacity(256);
    let _ = write!(head, "{} {uri} HTTP/1.1\r\n", req.method);

    let mut has_host = false;
    let mut has_connection = false;
    let mut has_content_length = false;

    for (name, value) in &req.headers {
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(format!("invalid HTTP header name: {name}"));
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!("invalid HTTP header value for {name}"));
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        let _ = write!(head, "{name}: {value}\r\n");
    }

    if !has_host {
        head.push_str("host: localhost\r\n");
    }
    if !has_connection {
        head.push_str("connection: close\r\n");
    }
    if !has_content_length && !req.body.is_empty() {
        let _ = write!(head, "content-length: {}\r\n", req.body.len());
    }
    head.push_str("\r\n");

    let mut out = head.into_bytes();
    out.extend_from_slice(&req.body);
    Ok(out)
}

#[cfg(unix)]
fn read_response<R: Read>(reader: &mut R, is_head: bool) -> Result<Response, String> {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            if pos + 4 > MAX_HEADER_BYTES {
                return Err("HTTP response header block exceeds 32 KiB limit".to_owned());
            }
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("HTTP response header block exceeds 32 KiB limit".to_owned());
        }
        read_more(reader, &mut buf)
            .map_err(|_| "failed reading HTTP response headers".to_owned())?;
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "invalid UTF-8 in HTTP response headers".to_owned())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;

    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts
        .next()
        .ok_or_else(|| "missing HTTP response version".to_owned())?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("unsupported HTTP response version: {version}"));
    }
    let code_str = status_parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_owned())?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid HTTP status code: {code_str}"));
    }
    let code = code_str
        .parse::<u16>()
        .map_err(|_| "failed parsing HTTP status code".to_owned())?;
    let status = StatusCode(code);

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err("too many HTTP response headers".to_owned());
        }
        let (raw_name, raw_value) = line
            .split_once(':')
            .ok_or_else(|| "malformed HTTP response header".to_owned())?;
        let name = raw_name.trim().to_ascii_lowercase();
        let value = raw_value.trim_matches([' ', '\t']).to_owned();

        if name == "content-length" {
            let parsed = parse_strict_content_length(&value)
                .ok_or_else(|| "invalid Content-Length in response".to_owned())?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err("conflicting Content-Length headers in response".to_owned());
                }
            } else {
                content_length = Some(parsed);
            }
        } else if name == "transfer-encoding" && header_has_token(&value, "chunked") {
            is_chunked = true;
        }
        headers.push((name, value));
    }

    if is_chunked && content_length.is_some() {
        return Err("response contains both Transfer-Encoding and Content-Length".to_owned());
    }

    buf.drain(..header_end + 4);

    let no_body = is_head || (100..200).contains(&code) || code == 204 || code == 304;
    let body = if no_body {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(reader, &mut buf, MAX_CLIENT_RESPONSE_BODY_BYTES)
            .map_err(|_| "failed reading chunked HTTP response body".to_owned())?
    } else if let Some(len) = content_length {
        if len > MAX_CLIENT_RESPONSE_BODY_BYTES {
            return Err("HTTP response body exceeds safety limit".to_owned());
        }
        while buf.len() < len {
            read_more(reader, &mut buf)
                .map_err(|_| "unexpected EOF reading HTTP response body".to_owned())?;
        }
        buf.drain(..len).collect()
    } else {
        loop {
            if buf.len() > MAX_CLIENT_RESPONSE_BODY_BYTES {
                return Err("HTTP response body exceeds safety limit".to_owned());
            }
            match read_more(reader, &mut buf) {
                Ok(_) => {}
                Err(ReadRequestError::Eof) => break,
                Err(_) => return Err("failed reading HTTP response body to EOF".to_owned()),
            }
        }
        buf
    };

    Ok(Response {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::TcpStream;

    use super::*;

    #[test]
    fn status_code_helpers_work() {
        assert_eq!(StatusCode::OK.as_u16(), 200);
        assert_eq!(StatusCode::OK.canonical_reason(), "OK");
        assert!(StatusCode::OK.is_success());
        assert!(StatusCode::NO_CONTENT.is_success());
        assert!(!StatusCode::FOUND.is_success());
        assert!(!StatusCode::BAD_REQUEST.is_success());
        assert_eq!(StatusCode::LOCKED.as_u16(), 423);
        assert_eq!(StatusCode::LOCKED.canonical_reason(), "Locked");
        assert_eq!(StatusCode::PAYLOAD_TOO_LARGE.as_u16(), 413);
        assert_eq!(StatusCode::TOO_MANY_REQUESTS.as_u16(), 429);
        assert_eq!(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.as_u16(), 431);
    }

    #[test]
    fn request_and_response_builders_work() {
        let req = Request::new("POST", "/mcp?session=abc&v=1")
            .with_header("X-Custom-Header", "val")
            .with_body(b"hello".to_vec());
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/mcp");
        assert_eq!(req.query.as_deref(), Some("session=abc&v=1"));
        assert_eq!(req.uri(), "/mcp?session=abc&v=1");
        assert_eq!(req.header("x-custom-header"), Some("val"));
        assert_eq!(req.header("X-CUSTOM-HEADER"), Some("val"));
        assert_eq!(req.body, b"hello");

        let json_resp = Response::json(StatusCode::OK, &serde_json::json!({"ok": true}))
            .with_header("X-Trace", "123");
        assert_eq!(json_resp.status(), StatusCode::OK);
        assert_eq!(json_resp.header("content-type"), Some("application/json"));
        assert_eq!(json_resp.header("x-trace"), Some("123"));
        assert_eq!(json_resp.body, br#"{"ok":true}"#);

        let redir = Response::redirect(StatusCode::SEE_OTHER, "/login");
        assert_eq!(redir.status(), StatusCode::SEE_OTHER);
        assert_eq!(redir.header("location"), Some("/login"));
    }

    #[test]
    fn parse_request_head_rejects_smuggling_and_malformed_headers() {
        // Simultaneous Transfer-Encoding + Content-Length -> 400 Bad Request
        let smuggle = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5";
        let err = parse_request_head(smuggle, 1024).err().expect("must reject");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // Duplicate conflicting Content-Length -> 400 Bad Request
        let dup_cl = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10";
        let err = parse_request_head(dup_cl, 1024).err().expect("must reject");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // Identical duplicate Content-Length is allowed by RFC 9112
        let same_cl = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5";
        let ok = parse_request_head(same_cl, 1024).expect("identical CL allowed");
        assert_eq!(ok.framing, BodyFraming::ContentLength(5));

        // Space before colon -> 400 Bad Request
        let bad_name = b"GET / HTTP/1.1\r\nHost : localhost";
        let err = parse_request_head(bad_name, 1024).err().expect("must reject");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // Exceeds max_body_bytes -> 413 Payload Too Large
        let too_big = b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2048";
        let err = parse_request_head(too_big, 1024).err().expect("must reject 413");
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);

        // Exceeds 128 headers -> 400 Bad Request
        let mut many = String::from("GET / HTTP/1.1");
        for i in 0..=MAX_HEADERS {
            let _ = write!(many, "\r\nX-H-{i}: v");
        }
        let err = parse_request_head(many.as_bytes(), 1024)
            .err()
            .expect("must reject > 128 headers");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn serialize_response_formats_wire_http1() {
        let resp = Response::text(StatusCode::OK, "hello world").with_header("X-Id", "42");
        let wire = serialize_response(&resp, true, false);
        let text = String::from_utf8(wire).expect("utf8");
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("content-type: text/plain; charset=utf-8\r\n"));
        assert!(text.contains("x-id: 42\r\n"));
        assert!(text.contains("content-length: 11\r\n"));
        assert!(text.contains("connection: keep-alive\r\n\r\nhello world"));

        // HEAD response omits body bytes while preserving content-length.
        let head_wire = serialize_response(&resp, false, true);
        let head_text = String::from_utf8(head_wire).expect("utf8");
        assert!(head_text.contains("content-length: 11\r\n"));
        assert!(head_text.ends_with("connection: close\r\n\r\n"));

        // 204 No Content omits body and content-length.
        let no_content = Response::empty(StatusCode::NO_CONTENT);
        let nc_wire = String::from_utf8(serialize_response(&no_content, true, false)).expect("utf8");
        assert!(nc_wire.starts_with("HTTP/1.1 204 No Content\r\n"));
        assert!(!nc_wire.contains("content-length:"));
    }

    #[test]
    fn server_handles_keep_alive_chunked_and_smuggling() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let shutdown = ShutdownSignal::new().expect("shutdown signal");
        let server_shutdown = shutdown.clone();

        let server = std::thread::spawn(move || {
            serve_http1(listener, 1024, server_shutdown, |req| {
                let body_str = String::from_utf8_lossy(&req.body).into_owned();
                Response::text(
                    StatusCode::OK,
                    format!("{}:{}:{}", req.method, req.uri(), body_str),
                )
            })
            .expect("serve_http1");
        });

        // 1. Keep-alive with two sequential requests (including chunked transfer encoding).
        let mut client = TcpStream::connect(addr).expect("connect");
        let req1 = b"POST /chunked?a=1 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        client.write_all(req1).expect("write req1");

        let mut resp1_buf = vec![0u8; 512];
        let n1 = client.read(&mut resp1_buf).expect("read resp1");
        let resp1 = String::from_utf8_lossy(&resp1_buf[..n1]);
        assert!(resp1.contains("HTTP/1.1 200 OK\r\n"), "resp1={resp1}");
        assert!(resp1.contains("connection: keep-alive\r\n"), "resp1={resp1}");
        assert!(resp1.ends_with("POST:/chunked?a=1:hello world"), "resp1={resp1}");

        // Second request on the same keep-alive connection with Connection: close.
        let req2 = b"GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        client.write_all(req2).expect("write req2");

        let mut resp2_buf = Vec::new();
        client.read_to_end(&mut resp2_buf).expect("read resp2");
        let resp2 = String::from_utf8_lossy(&resp2_buf);
        assert!(resp2.contains("HTTP/1.1 200 OK\r\n"), "resp2={resp2}");
        assert!(resp2.contains("connection: close\r\n"), "resp2={resp2}");
        assert!(resp2.ends_with("GET:/second:"), "resp2={resp2}");

        // 2. Request smuggling (TE + CL) -> 400 Bad Request.
        let mut smuggle_client = TcpStream::connect(addr).expect("connect smuggle");
        let smuggle_req = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n";
        smuggle_client.write_all(smuggle_req).expect("write smuggle");
        let mut smuggle_resp = Vec::new();
        smuggle_client.read_to_end(&mut smuggle_resp).expect("read smuggle");
        let smuggle_text = String::from_utf8_lossy(&smuggle_resp);
        assert!(
            smuggle_text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "smuggle_text={smuggle_text}"
        );

        // 3. Oversized chunked payload -> 413 Payload Too Large.
        let mut big_client = TcpStream::connect(addr).expect("connect big");
        let big_chunk = format!(
            "POST /big HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            1025,
            "a".repeat(1025)
        );
        big_client.write_all(big_chunk.as_bytes()).expect("write big");
        let mut big_resp = Vec::new();
        big_client.read_to_end(&mut big_resp).expect("read big");
        let big_text = String::from_utf8_lossy(&big_resp);
        assert!(
            big_text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "big_text={big_text}"
        );

        shutdown.trigger();
        server.join().expect("server join");
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_server_and_client_round_trip() {
        let dir = crate::util::TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("pc-test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind unix");
        let shutdown = ShutdownSignal::new().expect("shutdown signal");
        let server_shutdown = shutdown.clone();

        let server = std::thread::spawn(move || {
            serve_unix_http1(listener, 4096, server_shutdown, |req| {
                Response::json(
                    StatusCode::OK,
                    &serde_json::json!({
                        "method": req.method,
                        "uri": req.uri(),
                        "auth": req.header("authorization"),
                        "body": String::from_utf8_lossy(&req.body),
                    }),
                )
            })
            .expect("serve_unix_http1");
        });

        let req = Request::new("POST", "/v1/ping?ok=1")
            .with_header("Authorization", "Bearer tok")
            .with_body(b"ping-body".to_vec());
        let resp = send_http1_unix(&sock_path, &req).expect("send_http1_unix");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.header("content-type"), Some("application/json"));
        let val: serde_json::Value = serde_json::from_slice(&resp.body).expect("json body");
        assert_eq!(val["method"], "POST");
        assert_eq!(val["uri"], "/v1/ping?ok=1");
        assert_eq!(val["auth"], "Bearer tok");
        assert_eq!(val["body"], "ping-body");

        shutdown.trigger();
        server.join().expect("unix server join");
    }
}
