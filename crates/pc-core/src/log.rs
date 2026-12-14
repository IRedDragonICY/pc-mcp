//! Zero-dependency lightweight structured stderr logger replacing `tracing`.

use std::fmt;
use std::io::Write as _;
use std::sync::OnceLock;

/// Logging verbosity threshold, ordered from most severe (`Error`) to most verbose (`Debug`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }

    fn parse(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        let token = lower
            .rsplit(',')
            .next()
            .unwrap_or(&lower)
            .rsplit('=')
            .next()
            .unwrap_or(&lower)
            .trim();
        match token {
            "error" => Self::Error,
            "warn" | "warning" => Self::Warn,
            "info" => Self::Info,
            "debug" | "trace" => Self::Debug,
            _ => Self::Info,
        }
    }
}

static MAX_LEVEL: OnceLock<LogLevel> = OnceLock::new();

fn configured_level() -> LogLevel {
    *MAX_LEVEL.get_or_init(|| {
        std::env::var("PC_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var("RUST_LOG").ok().filter(|v| !v.trim().is_empty()))
            .map_or(LogLevel::Info, |raw| LogLevel::parse(&raw))
    })
}

/// Returns `true` if `level` is enabled under the active `PC_LOG` / `RUST_LOG` threshold.
#[must_use]
pub fn enabled(level: LogLevel) -> bool {
    (level as u8) <= (configured_level() as u8)
}

/// Emits a compact `[HH:MM:SS LEVEL target] msg\n` log line to stderr if `level` is enabled.
pub fn emit(level: LogLevel, target: &str, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let secs_of_day = crate::util::utc_now_unix_secs().rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(
        stderr,
        "[{hour:02}:{minute:02}:{second:02} {} {target}] {args}",
        level.as_str()
    );
}

/// Logs an error-level message to stderr.
#[macro_export]
macro_rules! pc_error {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Error) {
            $crate::log::emit(
                $crate::log::LogLevel::Error,
                module_path!(),
                format_args!($($arg)*),
            );
        }
    };
}

/// Logs a warning-level message to stderr.
#[macro_export]
macro_rules! pc_warn {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Warn) {
            $crate::log::emit(
                $crate::log::LogLevel::Warn,
                module_path!(),
                format_args!($($arg)*),
            );
        }
    };
}

/// Logs an info-level message to stderr.
#[macro_export]
macro_rules! pc_info {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Info) {
            $crate::log::emit(
                $crate::log::LogLevel::Info,
                module_path!(),
                format_args!($($arg)*),
            );
        }
    };
}

/// Logs a debug-level message to stderr.
#[macro_export]
macro_rules! pc_debug {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::LogLevel::Debug) {
            $crate::log::emit(
                $crate::log::LogLevel::Debug,
                module_path!(),
                format_args!($($arg)*),
            );
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_log_levels_case_insensitively() {
        assert_eq!(LogLevel::parse("ERROR"), LogLevel::Error);
        assert_eq!(LogLevel::parse("warn"), LogLevel::Warn);
        assert_eq!(LogLevel::parse("warning"), LogLevel::Warn);
        assert_eq!(LogLevel::parse("info"), LogLevel::Info);
        assert_eq!(LogLevel::parse("debug"), LogLevel::Debug);
        assert_eq!(LogLevel::parse("trace"), LogLevel::Debug);
        assert_eq!(LogLevel::parse("pc_core=debug"), LogLevel::Debug);
        assert_eq!(LogLevel::parse("info,pc_mcp=warn"), LogLevel::Warn);
        assert_eq!(LogLevel::parse("unknown"), LogLevel::Info);
    }
}
