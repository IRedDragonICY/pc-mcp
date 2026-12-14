#![forbid(unsafe_code)]

//! Secret path deny-list and fast anchor-gated output secret redactor.
//!
//! [`SecretGuard`] blocks reads, writes, listings, and searches from touching sensitive
//! credential files, browser profiles, or PC's own state/config directories, while
//! permitting safe templates such as `.env.example` and `.env.sample`.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use pc_core::PcError;
use regex_lite::Regex;

/// Directory or path segments that are always blocked (matched case-insensitively).
const BLOCKED_COMPONENTS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".mozilla",
    "google-chrome",
    "chromium",
    "bravesoftware",
    "microsoft-edge",
    "vivaldi",
    "opera",
];

/// Exact filenames that are always blocked (matched case-insensitively).
const BLOCKED_FILENAMES: &[&str] = &[
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".htpasswd",
    "master.key",
    "credentials.json",
    "cookies",
    "login data",
    "local state",
    "key4.db",
    "cert9.db",
    "logins.json",
];

/// File extensions that are always blocked (matched case-insensitively).
const BLOCKED_EXTENSIONS: &[&str] = &["pem", "key", "p12", "pfx", "jks", "keystore"];

/// Filename prefixes that are always blocked (matched case-insensitively).
const BLOCKED_PREFIXES: &[&str] = &[
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "service-account",
];

/// `.env.*` template filenames explicitly permitted outside blocked directories.
const ALLOWED_ENV_TEMPLATES: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
];

/// Guards workspace operations against reading/writing secret files and redacts secrets in outputs.
#[derive(Debug, Clone)]
pub struct SecretGuard {
    blocked_roots: Vec<PathBuf>,
}

impl Default for SecretGuard {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SecretGuard {
    /// Creates a new `SecretGuard`, blocking the default deny-list plus `$XDG_CONFIG_HOME/pc`
    /// (or `$HOME/.config/pc`) and the optional PC `data_dir`.
    #[must_use]
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let mut blocked_roots = Vec::new();

        if let Some(dir) = data_dir {
            push_root(&mut blocked_roots, dir);
        }

        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            push_root(&mut blocked_roots, PathBuf::from(xdg).join("pc"));
        } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            push_root(
                &mut blocked_roots,
                PathBuf::from(home).join(".config").join("pc"),
            );
        }

        Self { blocked_roots }
    }

    /// Returns `true` if `path` (either workspace-relative or absolute) is denied.
    #[must_use]
    pub fn is_denied(&self, path: &Path) -> bool {
        let abs = if path.is_absolute() { Some(path) } else { None };
        self.is_path_blocked(path, abs)
    }

    /// Returns `true` if the path (relative and/or canonical host path) is denied.
    #[must_use]
    pub fn is_path_blocked(&self, rel_path: &Path, abs_path: Option<&Path>) -> bool {
        if let Some(abs) = abs_path {
            if self
                .blocked_roots
                .iter()
                .any(|root| abs.starts_with(root))
            {
                return true;
            }
        }

        let segments: Vec<String> = rel_path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
                _ => None,
            })
            .collect();

        if segments.is_empty() {
            return false;
        }

        // 1. Blocked directory/component segments anywhere in the path.
        for seg in &segments {
            if BLOCKED_COMPONENTS.contains(&seg.as_str()) {
                return true;
            }
        }

        // 2. Multi-segment sensitive paths (e.g. `.git/config`, `.git/credentials`, Firefox profiles).
        for pair in segments.windows(2) {
            let (a, b) = (pair[0].as_str(), pair[1].as_str());
            if a == ".git" && (b == "config" || b == "credentials") {
                return true;
            }
            if (a == "firefox" && b == "profiles") || (a == ".config" && b == "pc") {
                return true;
            }
        }

        // 3. Leaf filename checks.
        let Some(file_name) = segments.last().map(String::as_str) else {
            return false;
        };

        // Allow explicit safe `.env` templates (e.g. `.env.example`, `.env.sample`).
        if ALLOWED_ENV_TEMPLATES.contains(&file_name) {
            return false;
        }

        if file_name == ".env" || file_name.starts_with(".env.") {
            return true;
        }

        if BLOCKED_FILENAMES.contains(&file_name) {
            return true;
        }

        if BLOCKED_PREFIXES.iter().any(|p| file_name.starts_with(p)) {
            return true;
        }

        if let Some((_, ext)) = file_name.rsplit_once('.') {
            if BLOCKED_EXTENSIONS.contains(&ext) {
                return true;
            }
        }

        false
    }

    /// Checks a path against the deny-list, returning `PcError::Forbidden` if blocked.
    pub fn check_path(&self, rel_path: &Path, abs_path: Option<&Path>) -> Result<(), PcError> {
        if self.is_path_blocked(rel_path, abs_path) {
            return Err(PcError::Forbidden(format!(
                "access denied by SecretGuard: {}",
                rel_path.display()
            )));
        }
        Ok(())
    }

    /// Convenience wrapper checking only a workspace-relative path.
    pub fn check_rel_path(&self, rel_path: &Path) -> Result<(), PcError> {
        self.check_path(rel_path, None)
    }

    /// Redacts secrets from `input` using fast literal anchor gating before invoking regexes.
    ///
    /// Returns `(redacted_text, redaction_count)`.
    #[must_use]
    pub fn redact_text(&self, input: &str) -> (String, usize) {
        if input.is_empty() {
            return (String::new(), 0);
        }

        let rules = redaction_rules();
        let mut current: Cow<'_, str> = Cow::Borrowed(input);
        let mut total_hits: usize = 0;

        // Compute lowercase copy lazily only when needed for case-insensitive anchor checks.
        let mut lower_cache: Option<String> = None;

        for rule in rules {
            let has_anchor = if rule.case_insensitive_anchors {
                let lower = lower_cache.get_or_insert_with(|| current.to_ascii_lowercase());
                rule.anchors.iter().any(|a| lower.contains(a))
            } else {
                rule.anchors.iter().any(|a| current.contains(a))
            };

            if !has_anchor {
                continue;
            }

            let mut hits = 0usize;
            let replaced =
                rule.regex
                    .replace_all(current.as_ref(), |caps: &regex_lite::Captures<'_>| {
                        match rule.kind {
                            RuleKind::Full(label) => {
                                hits += 1;
                                label.to_string()
                            }
                            RuleKind::Bearer => {
                                hits += 1;
                                let scheme = caps.get(1).map_or("Bearer", |m| m.as_str());
                                format!("{scheme} [REDACTED]")
                            }
                            RuleKind::UrlCreds => {
                                hits += 1;
                                let proto = caps.get(1).map_or("", |m| m.as_str());
                                let user = caps.get(2).map_or("", |m| m.as_str());
                                format!("{proto}://{user}:[REDACTED]@")
                            }
                            RuleKind::Assignment => {
                                let prefix = caps.get(1).map_or("", |m| m.as_str());
                                let val = caps.get(2).map_or("", |m| m.as_str());
                                let suffix = caps.get(3).map_or("", |m| m.as_str());
                                if is_safe_placeholder(val) {
                                    caps.get(0)
                                        .map_or_else(String::new, |m| m.as_str().to_string())
                                } else {
                                    hits += 1;
                                    format!("{prefix}[REDACTED]{suffix}")
                                }
                            }
                        }
                    });

            if hits > 0 {
                total_hits += hits;
                current = Cow::Owned(replaced.into_owned());
                lower_cache = None;
            }
        }

        (current.into_owned(), total_hits)
    }

    /// Convenience wrapper returning only the redacted text.
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        self.redact_text(input).0
    }
}

fn push_root(roots: &mut Vec<PathBuf>, path: PathBuf) {
    if let Ok(canon) = std::fs::canonicalize(&path) {
        if !roots.contains(&canon) {
            roots.push(canon);
        }
    }
    if !roots.contains(&path) {
        roots.push(path);
    }
}

fn is_safe_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    val.starts_with("[REDACTED")
        || val.starts_with('<')
        || val.starts_with('$')
        || val.starts_with("${")
        || matches!(
            lower.as_str(),
            "changeme"
                | "change_me"
                | "example"
                | "your_api_key"
                | "your_secret"
                | "placeholder"
                | "redacted"
                | "xxxxxxxx"
        )
}

#[derive(Clone, Copy)]
enum RuleKind {
    Full(&'static str),
    Bearer,
    UrlCreds,
    Assignment,
}

struct RedactionRule {
    anchors: &'static [&'static str],
    case_insensitive_anchors: bool,
    regex: Regex,
    kind: RuleKind,
}

fn redaction_rules() -> &'static [RedactionRule] {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&[&str], bool, &str, RuleKind)] = &[
            (
                &["PRIVATE KEY"],
                false,
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                RuleKind::Full("[REDACTED:PRIVATE_KEY]"),
            ),
            (
                &["AKIA", "ASIA", "AIDA", "AROA"],
                false,
                r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b",
                RuleKind::Full("[REDACTED:AWS_KEY]"),
            ),
            (
                &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
                false,
                r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
                RuleKind::Full("[REDACTED:GITHUB_TOKEN]"),
            ),
            (
                &["AIza"],
                false,
                r"\bAIza[0-9A-Za-z\-_]{35}\b",
                RuleKind::Full("[REDACTED:GOOGLE_API_KEY]"),
            ),
            (
                &["sk-", "pk_live_", "rk_live_"],
                false,
                r"\b(?:sk-(?:proj-|ant-api\d+-|live-|test-)?[A-Za-z0-9\-_]{20,}|(?:pk|rk)_live_[A-Za-z0-9]{20,})\b",
                RuleKind::Full("[REDACTED:API_KEY]"),
            ),
            (
                &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
                false,
                r"\bxox[bpars]-[0-9A-Za-z\-]{10,}\b",
                RuleKind::Full("[REDACTED:SLACK_TOKEN]"),
            ),
            (
                &["eyJ"],
                false,
                r"\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b",
                RuleKind::Full("[REDACTED:JWT]"),
            ),
            (
                &["bearer ", "basic "],
                true,
                r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{16,}=*",
                RuleKind::Bearer,
            ),
            (
                &["://"],
                false,
                r"(?i)\b(https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://([^:/@\s]+):([^@\s]{4,})@",
                RuleKind::UrlCreds,
            ),
            (
                &[
                    "password",
                    "passwd",
                    "secret",
                    "api_key",
                    "apikey",
                    "access_key",
                    "auth_token",
                    "refresh_token",
                    "private_key",
                ],
                true,
                r#"(?i)(\b(?:password|passwd|secret|secret_key|api_key|apikey|access_key|auth_token|refresh_token|private_key|client_secret|aws_secret_access_key)\b\s*[:=]\s*["']?)([A-Za-z0-9/+_\-.~=!@#$%^&*]{8,})(["']?)"#,
                RuleKind::Assignment,
            ),
        ];

        specs
            .iter()
            .filter_map(|(anchors, ci, pattern, kind)| {
                Regex::new(pattern).ok().map(|regex| RedactionRule {
                    anchors,
                    case_insensitive_anchors: *ci,
                    regex,
                    kind: *kind,
                })
            })
            .collect()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn blocks_sensitive_paths_and_allows_env_templates() {
        let data_dir = PathBuf::from("/tmp/pc_test_data_dir");
        let guard = SecretGuard::new(Some(data_dir.clone()));

        assert!(guard.is_denied(Path::new(".env")));
        assert!(guard.is_denied(Path::new("sub/.env.local")));
        assert!(guard.is_denied(Path::new(".env.production")));
        assert!(guard.is_denied(Path::new(".ssh/config")));
        assert!(guard.is_denied(Path::new(".aws/credentials")));
        assert!(guard.is_denied(Path::new(".gnupg/secring.gpg")));
        assert!(guard.is_denied(Path::new(".kube/config")));
        assert!(guard.is_denied(Path::new(".docker/config.json")));
        assert!(guard.is_denied(Path::new(".git/config")));
        assert!(guard.is_denied(Path::new("certs/server.pem")));
        assert!(guard.is_denied(Path::new("tls/private.key")));
        assert!(guard.is_denied(Path::new("keys/id_rsa")));
        assert!(guard.is_denied(Path::new("keys/id_ed25519.pub")));
        assert!(guard.is_denied(Path::new(".mozilla/firefox/default/key4.db")));
        assert!(guard.is_denied(Path::new(".config/google-chrome/Default/Cookies")));
        assert!(guard.is_denied(&data_dir.join("state.db")));

        assert!(!guard.is_denied(Path::new(".env.example")));
        assert!(!guard.is_denied(Path::new("sub/.env.sample")));
        assert!(!guard.is_denied(Path::new("src/main.rs")));
        assert!(!guard.is_denied(Path::new("README.md")));

        // `.env.example` inside `.ssh` is still blocked
        assert!(guard.is_denied(Path::new(".ssh/.env.example")));
    }

    #[test]
    fn redacts_secrets_and_leaves_clean_code_untouched() {
        assert_eq!(redaction_rules().len(), 10);

        let guard = SecretGuard::default();

        let clean = "fn main() { println!(\"hello world\"); }";
        let (out, count) = guard.redact_text(clean);
        assert_eq!(out, clean);
        assert_eq!(count, 0);

        let aws = "aws_id = AKIAIOSFODNN7EXAMPLE";
        let (out, count) = guard.redact_text(aws);
        assert!(out.contains("[REDACTED:AWS_KEY]"));
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(count, 1);

        let gh = "token=ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
        let (out, count) = guard.redact_text(gh);
        assert!(out.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(count >= 1);

        let db_url = "DATABASE_URL=postgres://admin:supersecret99@db.internal:5432/app";
        let (out, count) = guard.redact_text(db_url);
        assert_eq!(
            out,
            "DATABASE_URL=postgres://admin:[REDACTED]@db.internal:5432/app"
        );
        assert_eq!(count, 1);

        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let (out, count) = guard.redact_text(pem);
        assert_eq!(out, "[REDACTED:PRIVATE_KEY]");
        assert_eq!(count, 1);
    }
}
