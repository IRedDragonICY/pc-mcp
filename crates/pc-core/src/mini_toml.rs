#![forbid(unsafe_code)]

//! Minimal zero-dependency TOML parser and serializer for `PcConfig`.
//!
//! Converts TOML into [`serde_json::Value`] so `PcConfig` can deserialize via
//! `serde_json::from_value`, preserving all `#[serde(default)]` and
//! `#[serde(alias = ...)]` attributes without pulling in the `toml` crate.

use std::fmt::Write as _;

use serde_json::{Map, Number, Value};

use crate::error::PcError;

/// Parses a TOML document into a [`serde_json::Value::Object`].
///
/// Supports `#` comments, bare and quoted keys, strings with standard TOML
/// escapes, literal `'...'` strings, booleans, integers, floats, single- and
/// multi-line arrays, inline tables, `[table]` headers, and `[[array_of_tables]]`
/// blocks (such as `[[workspaces]]`).
pub fn parse_to_value(input: &str) -> Result<Value, PcError> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = Parser::new(trimmed);
    parser.parse_document()
}

/// Serializes a [`serde_json::Value::Object`] into a clean TOML string.
///
/// `Null` fields are omitted (TOML has no null type). Arrays of objects are
/// emitted as `[[key]]` array-of-tables blocks.
pub fn to_toml_string(value: &Value) -> Result<String, PcError> {
    let Some(map) = value.as_object() else {
        return Err(PcError::Internal(
            "TOML serialization requires a JSON object at the root".to_owned(),
        ));
    };

    let mut out = String::new();
    write_table_body(map, &[], &mut out)?;
    Ok(out)
}

fn write_table_body(
    map: &Map<String, Value>,
    prefix: &[String],
    out: &mut String,
) -> Result<(), PcError> {
    let mut subtables: Vec<(&str, &Map<String, Value>)> = Vec::new();
    let mut array_tables: Vec<(&str, &Vec<Value>)> = Vec::new();

    for (k, v) in map {
        match v {
            Value::Null => {}
            Value::Object(obj) => subtables.push((k.as_str(), obj)),
            Value::Array(arr) if !arr.is_empty() && arr.iter().all(Value::is_object) => {
                array_tables.push((k.as_str(), arr));
            }
            _ => {
                write_key(k, out);
                out.push_str(" = ");
                write_inline_value(v, out)?;
                out.push('\n');
            }
        }
    }

    for (k, obj) in subtables {
        let mut path = prefix.to_vec();
        path.push(k.to_owned());
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push('[');
        write_key_path(&path, out);
        out.push_str("]\n");
        write_table_body(obj, &path, out)?;
    }

    for (k, arr) in array_tables {
        let mut path = prefix.to_vec();
        path.push(k.to_owned());
        for item in arr {
            let Some(obj) = item.as_object() else {
                return Err(PcError::Internal(format!(
                    "expected object element in array-of-tables '{k}'"
                )));
            };
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str("[[");
            write_key_path(&path, out);
            out.push_str("]]\n");
            write_table_body(obj, &path, out)?;
        }
    }

    Ok(())
}

fn is_bare_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn write_key(key: &str, out: &mut String) {
    if is_bare_key(key) {
        out.push_str(key);
    } else {
        write_escaped_string(key, out);
    }
}

fn write_key_path(path: &[String], out: &mut String) {
    for (i, seg) in path.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        write_key(seg, out);
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{007F}' => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_inline_value(v: &Value, out: &mut String) -> Result<(), PcError> {
    match v {
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => write_escaped_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, elem) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_inline_value(elem, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut first = true;
            for (k, val) in map {
                if val.is_null() {
                    continue;
                }
                if !first {
                    out.push_str(", ");
                }
                first = false;
                write_key(k, out);
                out.push_str(" = ");
                write_inline_value(val, out)?;
            }
            out.push('}');
        }
        Value::Null => {
            return Err(PcError::Internal(
                "cannot serialize null value in inline TOML position".to_owned(),
            ));
        }
    }
    Ok(())
}

enum SectionTarget {
    Root,
    Table(Vec<String>),
    ArrayTable(Vec<String>, usize),
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
        }
    }

    fn err(&self, msg: impl Into<String>) -> PcError {
        PcError::InvalidInput(format!("TOML parse error at line {}: {}", self.line, msg.into()))
    }

    fn peek_byte(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn peek_byte_at(&self, offset: usize) -> Option<u8> {
        self.src
            .as_bytes()
            .get(self.pos.saturating_add(offset))
            .copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.src.get(self.pos..)?.chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek_byte() {
            if b == b' ' || b == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_comment(&mut self) {
        if self.peek_byte() == Some(b'#') {
            while let Some(ch) = self.next_char() {
                if ch == '\n' {
                    break;
                }
            }
        }
    }

    fn skip_ws_and_newlines(&mut self) {
        loop {
            match self.peek_byte() {
                Some(b' ' | b'\t' | b'\r') => self.pos += 1,
                Some(b'\n') => {
                    self.pos += 1;
                    self.line += 1;
                }
                Some(b'#') => self.skip_comment(),
                _ => break,
            }
        }
    }

    fn expect_line_end(&mut self) -> Result<(), PcError> {
        self.skip_ws();
        match self.peek_byte() {
            None => Ok(()),
            Some(b'#') => {
                self.skip_comment();
                Ok(())
            }
            Some(b'\n') => {
                self.pos += 1;
                self.line += 1;
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek_byte() == Some(b'\n') {
                    self.pos += 1;
                    self.line += 1;
                }
                Ok(())
            }
            Some(other) => Err(self.err(format!(
                "unexpected trailing character '{}'",
                other as char
            ))),
        }
    }

    fn parse_document(&mut self) -> Result<Value, PcError> {
        let mut root = Map::new();
        let mut target = SectionTarget::Root;

        loop {
            self.skip_ws_and_newlines();
            let Some(b) = self.peek_byte() else {
                break;
            };

            if b == b'[' {
                if self.peek_byte_at(1) == Some(b'[') {
                    self.pos += 2;
                    let path = self.parse_key_path()?;
                    self.skip_ws();
                    if self.peek_byte() != Some(b']') || self.peek_byte_at(1) != Some(b']') {
                        return Err(self.err("expected ']]' to close array-of-tables header"));
                    }
                    self.pos += 2;
                    self.expect_line_end()?;
                    let idx = push_array_table(&mut root, &path, self.line)?;
                    target = SectionTarget::ArrayTable(path, idx);
                } else {
                    self.pos += 1;
                    let path = self.parse_key_path()?;
                    self.skip_ws();
                    if self.peek_byte() != Some(b']') {
                        return Err(self.err("expected ']' to close table header"));
                    }
                    self.pos += 1;
                    self.expect_line_end()?;
                    ensure_table(&mut root, &path, self.line)?;
                    target = SectionTarget::Table(path);
                }
            } else {
                let key_path = self.parse_key_path()?;
                self.skip_ws();
                if self.peek_byte() != Some(b'=') {
                    return Err(self.err("expected '=' after key"));
                }
                self.pos += 1;
                self.skip_ws();
                let val = self.parse_value()?;
                self.expect_line_end()?;
                let table = resolve_target_mut(&mut root, &target, self.line)?;
                insert_key_path(table, &key_path, val, self.line)?;
            }
        }

        Ok(Value::Object(root))
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, PcError> {
        let mut parts = Vec::new();
        loop {
            self.skip_ws();
            let part = self.parse_single_key()?;
            parts.push(part);
            self.skip_ws();
            if self.peek_byte() == Some(b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_single_key(&mut self) -> Result<String, PcError> {
        match self.peek_byte() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek_byte() {
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(self.err("expected key name"));
                }
                let slice = self
                    .src
                    .get(start..self.pos)
                    .ok_or_else(|| self.err("invalid UTF-8 boundary in key"))?;
                Ok(slice.to_owned())
            }
            None => Err(self.err("unexpected end of input while parsing key")),
        }
    }

    fn parse_value(&mut self) -> Result<Value, PcError> {
        self.skip_ws();
        match self.peek_byte() {
            Some(b'"') => Ok(Value::String(self.parse_basic_string()?)),
            Some(b'\'') => Ok(Value::String(self.parse_literal_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(_) => self.parse_bare_scalar(),
            None => Err(self.err("expected value before end of input")),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, PcError> {
        if self.peek_byte() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(ch) = self.next_char() {
            match ch {
                '"' => return Ok(out),
                '\n' | '\r' => {
                    return Err(self.err("unescaped newline inside basic string"));
                }
                '\\' => {
                    let esc = self
                        .next_char()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'u' => out.push(self.parse_unicode_escape(4)?),
                        'U' => out.push(self.parse_unicode_escape(8)?),
                        other => {
                            return Err(self.err(format!("unsupported escape sequence '\\{other}'")));
                        }
                    }
                }
                other => out.push(other),
            }
        }
        Err(self.err("unterminated basic string"))
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, PcError> {
        let mut hex = String::with_capacity(digits);
        for _ in 0..digits {
            let ch = self
                .next_char()
                .ok_or_else(|| self.err("truncated unicode escape"))?;
            if !ch.is_ascii_hexdigit() {
                return Err(self.err(format!("invalid hex digit '{ch}' in unicode escape")));
            }
            hex.push(ch);
        }
        let code = u32::from_str_radix(&hex, 16)
            .map_err(|_| self.err("invalid unicode scalar value"))?;
        char::from_u32(code).ok_or_else(|| self.err("invalid unicode code point"))
    }

    fn parse_literal_string(&mut self) -> Result<String, PcError> {
        if self.peek_byte() != Some(b'\'') {
            return Err(self.err("expected '\\''"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(ch) = self.next_char() {
            match ch {
                '\'' => return Ok(out),
                '\n' | '\r' => return Err(self.err("newline inside literal string")),
                other => out.push(other),
            }
        }
        Err(self.err("unterminated literal string"))
    }

    fn parse_array(&mut self) -> Result<Value, PcError> {
        if self.peek_byte() != Some(b'[') {
            return Err(self.err("expected '['"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_newlines();
            if self.peek_byte() == Some(b']') {
                self.pos += 1;
                return Ok(Value::Array(items));
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws_and_newlines();
            match self.peek_byte() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<Value, PcError> {
        if self.peek_byte() != Some(b'{') {
            return Err(self.err("expected '{'"));
        }
        self.pos += 1;
        let mut map = Map::new();
        loop {
            self.skip_ws();
            if self.peek_byte() == Some(b'}') {
                self.pos += 1;
                return Ok(Value::Object(map));
            }
            let key_path = self.parse_key_path()?;
            self.skip_ws();
            if self.peek_byte() != Some(b'=') {
                return Err(self.err("expected '=' in inline table"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            insert_key_path(&mut map, &key_path, val, self.line)?;
            self.skip_ws();
            match self.peek_byte() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in inline table")),
            }
        }
    }

    fn parse_bare_scalar(&mut self) -> Result<Value, PcError> {
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'#' | b',' | b']' | b'}') {
                break;
            }
            self.pos += 1;
        }
        let raw = self
            .src
            .get(start..self.pos)
            .ok_or_else(|| self.err("invalid UTF-8 boundary in value"))?;
        if raw.is_empty() {
            return Err(self.err("expected scalar value"));
        }

        if raw == "true" {
            return Ok(Value::Bool(true));
        }
        if raw == "false" {
            return Ok(Value::Bool(false));
        }

        let cleaned = raw.replace('_', "");
        if let Some(hex) = cleaned.strip_prefix("0x") {
            let n = u64::from_str_radix(hex, 16)
                .map_err(|_| self.err(format!("invalid hex integer '{raw}'")))?;
            return Ok(Value::Number(Number::from(n)));
        }
        if let Some(oct) = cleaned.strip_prefix("0o") {
            let n = u64::from_str_radix(oct, 8)
                .map_err(|_| self.err(format!("invalid octal integer '{raw}'")))?;
            return Ok(Value::Number(Number::from(n)));
        }
        if let Some(bin) = cleaned.strip_prefix("0b") {
            let n = u64::from_str_radix(bin, 2)
                .map_err(|_| self.err(format!("invalid binary integer '{raw}'")))?;
            return Ok(Value::Number(Number::from(n)));
        }

        if cleaned.contains('.') || cleaned.contains('e') || cleaned.contains('E') {
            let f: f64 = cleaned
                .parse()
                .map_err(|_| self.err(format!("invalid float value '{raw}'")))?;
            let num = Number::from_f64(f)
                .ok_or_else(|| self.err(format!("non-finite float value '{raw}'")))?;
            return Ok(Value::Number(num));
        }

        if let Ok(n) = cleaned.parse::<i64>() {
            return Ok(Value::Number(Number::from(n)));
        }
        if let Ok(n) = cleaned.parse::<u64>() {
            return Ok(Value::Number(Number::from(n)));
        }

        Err(self.err(format!("invalid value '{raw}'")))
    }
}

fn ensure_table(
    root: &mut Map<String, Value>,
    path: &[String],
    line: usize,
) -> Result<(), PcError> {
    let mut cur = root;
    for seg in path {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        cur = entry.as_object_mut().ok_or_else(|| {
            PcError::InvalidInput(format!(
                "TOML parse error at line {line}: '{seg}' conflicts with non-table value"
            ))
        })?;
    }
    Ok(())
}

fn push_array_table(
    root: &mut Map<String, Value>,
    path: &[String],
    line: usize,
) -> Result<usize, PcError> {
    let Some((leaf, parents)) = path.split_last() else {
        return Err(PcError::InvalidInput(format!(
            "TOML parse error at line {line}: empty array-of-tables header"
        )));
    };
    let mut cur = root;
    for seg in parents {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        cur = entry.as_object_mut().ok_or_else(|| {
            PcError::InvalidInput(format!(
                "TOML parse error at line {line}: '{seg}' conflicts with non-table value"
            ))
        })?;
    }
    let arr_entry = cur
        .entry(leaf.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = arr_entry.as_array_mut().ok_or_else(|| {
        PcError::InvalidInput(format!(
            "TOML parse error at line {line}: '{leaf}' conflicts with non-array value"
        ))
    })?;
    arr.push(Value::Object(Map::new()));
    Ok(arr.len().saturating_sub(1))
}

fn resolve_target_mut<'a>(
    root: &'a mut Map<String, Value>,
    target: &SectionTarget,
    line: usize,
) -> Result<&'a mut Map<String, Value>, PcError> {
    match target {
        SectionTarget::Root => Ok(root),
        SectionTarget::Table(path) => {
            let mut cur = root;
            for seg in path {
                cur = cur
                    .get_mut(seg)
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| {
                        PcError::InvalidInput(format!(
                            "TOML parse error at line {line}: missing table '{seg}'"
                        ))
                    })?;
            }
            Ok(cur)
        }
        SectionTarget::ArrayTable(path, idx) => {
            let Some((leaf, parents)) = path.split_last() else {
                return Ok(root);
            };
            let mut cur = root;
            for seg in parents {
                cur = cur
                    .get_mut(seg)
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| {
                        PcError::InvalidInput(format!(
                            "TOML parse error at line {line}: missing parent table '{seg}'"
                        ))
                    })?;
            }
            cur.get_mut(leaf)
                .and_then(Value::as_array_mut)
                .and_then(|arr| arr.get_mut(*idx))
                .and_then(Value::as_object_mut)
                .ok_or_else(|| {
                    PcError::InvalidInput(format!(
                        "TOML parse error at line {line}: missing array-of-tables entry '{leaf}'"
                    ))
                })
        }
    }
}

fn insert_key_path(
    table: &mut Map<String, Value>,
    key_path: &[String],
    val: Value,
    line: usize,
) -> Result<(), PcError> {
    let Some((leaf, parents)) = key_path.split_last() else {
        return Err(PcError::InvalidInput(format!(
            "TOML parse error at line {line}: empty key"
        )));
    };
    let mut cur = table;
    for seg in parents {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        cur = entry.as_object_mut().ok_or_else(|| {
            PcError::InvalidInput(format!(
                "TOML parse error at line {line}: dotted key '{seg}' conflicts with non-table"
            ))
        })?;
    }
    if cur.contains_key(leaf) {
        return Err(PcError::InvalidInput(format!(
            "TOML parse error at line {line}: duplicate key '{leaf}'"
        )));
    }
    cur.insert(leaf.clone(), val);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use super::*;
    use crate::config::PcConfig;
    use crate::policy::{ComputerScope, MountMode, SecurityProfile, WorkspaceMount};

    #[test]
    fn parses_empty_and_comment_only_documents() {
        let empty = parse_to_value("").expect("empty");
        assert_eq!(empty, Value::Object(Map::new()));

        let comments = parse_to_value("# header comment\n\n  # indented comment\n").expect("comments");
        assert_eq!(comments, Value::Object(Map::new()));
    }

    #[test]
    fn parses_full_pc_config_with_escapes_arrays_and_workspaces() {
        let input = r#"
# PC configuration
listen_mcp = "127.0.0.1:44001" # inline comment
listen_admin = '127.0.0.1:44002'
public_origin = "https://box.tailnet.ts.net"
profile = "ro"
computer_scope = "off"
computer_app_allowlist = ["firefox", "code"]
data_dir = "/tmp/pc\tdata"
exec_allowlist = [
    "git",
    "cargo", # trailing comma + comment
]
coalesce_text_blocks = true
omit_structured_content_for_web = false
idle_timeout_secs = 1_200
enable_desktop = true
enable_all_tools = false

[[workspaces]]
alias = "repo"
path = "/srv/repo"
mode = "rw"

[[workspaces]]
alias = "docs"
path = "/srv/docs"
mode = "read_only"
"#;

        let value = parse_to_value(input).expect("parse toml");
        let cfg: PcConfig = serde_json::from_value(value).expect("deserialize PcConfig");
        assert_eq!(cfg.listen_mcp, SocketAddr::from(([127, 0, 0, 1], 44001)));
        assert_eq!(cfg.listen_admin, SocketAddr::from(([127, 0, 0, 1], 44002)));
        assert_eq!(
            cfg.public_origin.as_deref(),
            Some("https://box.tailnet.ts.net")
        );
        assert_eq!(cfg.profile, SecurityProfile::ReadOnly);
        assert_eq!(cfg.computer_scope, ComputerScope::Disabled);
        assert_eq!(cfg.computer_app_allowlist, vec!["firefox", "code"]);
        assert_eq!(cfg.data_dir, PathBuf::from("/tmp/pc\tdata"));
        assert_eq!(cfg.exec_allowlist, vec!["git", "cargo"]);
        assert!(cfg.coalesce_text_blocks);
        assert!(!cfg.omit_structured_content_for_web);
        assert_eq!(cfg.idle_timeout_secs, 1200);
        assert!(cfg.enable_desktop);
        assert!(!cfg.enable_all_tools);
        assert_eq!(
            cfg.workspaces,
            vec![
                WorkspaceMount {
                    alias: "repo".to_owned(),
                    path: PathBuf::from("/srv/repo"),
                    mode: MountMode::ReadWrite,
                },
                WorkspaceMount {
                    alias: "docs".to_owned(),
                    path: PathBuf::from("/srv/docs"),
                    mode: MountMode::ReadOnly,
                },
            ]
        );
    }

    #[test]
    fn round_trips_pc_config_via_to_toml_string() {
        let original = PcConfig {
            listen_mcp: SocketAddr::from(([127, 0, 0, 1], 43871)),
            listen_admin: SocketAddr::from(([127, 0, 0, 1], 43872)),
            public_origin: Some("https://pc.example.com".to_owned()),
            profile: SecurityProfile::Elevated,
            computer_scope: ComputerScope::Act,
            computer_app_allowlist: vec!["code".to_owned()],
            workspaces: vec![WorkspaceMount {
                alias: "proj".to_owned(),
                path: PathBuf::from("/tmp/my \"quoted\" proj"),
                mode: MountMode::ReadWrite,
            }],
            data_dir: PathBuf::from("/tmp/pc-data"),
            exec_allowlist: vec!["*".to_owned()],
            coalesce_text_blocks: true,
            omit_structured_content_for_web: true,
            idle_timeout_secs: 0,
            enable_desktop: false,
            enable_all_tools: true,
        };

        let val = serde_json::to_value(&original).expect("to_value");
        let rendered = to_toml_string(&val).expect("to_toml_string");
        let reparsed_val = parse_to_value(&rendered).expect("reparse");
        let reparsed: PcConfig = serde_json::from_value(reparsed_val).expect("from_value");
        assert_eq!(reparsed, original);
    }

    #[test]
    fn rejects_malformed_toml() {
        assert!(parse_to_value("key = \"unterminated").is_err());
        assert!(parse_to_value("missing_equals").is_err());
        assert!(parse_to_value("bad_escape = \"\\q\"").is_err());
        assert!(parse_to_value("[[workspaces]").is_err());
        assert!(parse_to_value("a = 1\na = 2\n").is_err());
    }
}
