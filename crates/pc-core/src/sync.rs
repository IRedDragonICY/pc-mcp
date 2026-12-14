//! Bare-metal shutdown coordination backed by `AtomicBool` and `pc_metal::epoll_rt::EventFd`.

use std::fmt;
use std::io;
#[allow(unused_imports)]
use std::os::unix::io::{AsRawFd as _, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pc_metal::epoll_rt::EventFd;

struct ShutdownInner {
    triggered: AtomicBool,
    event_fd: Option<EventFd>,
}

/// Cloneable shutdown signal integrating an atomic flag with a Linux `eventfd`
/// so epoll loops wake immediately on graceful shutdown or `SIGINT`/`SIGTERM`.
#[derive(Clone)]
pub struct ShutdownSignal {
    inner: Arc<ShutdownInner>,
}

impl fmt::Debug for ShutdownSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShutdownSignal")
            .field("triggered", &self.is_triggered())
            .field("raw_fd", &self.as_raw_fd())
            .finish()
    }
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new_unwrapped()
    }
}

impl ShutdownSignal {
    /// Creates a new `ShutdownSignal` backed by a fresh Linux `eventfd`.
    pub fn new() -> io::Result<Self> {
        let event_fd = EventFd::new()?;
        Ok(Self {
            inner: Arc::new(ShutdownInner {
                triggered: AtomicBool::new(false),
                event_fd: Some(event_fd),
            }),
        })
    }

    /// Creates a new `ShutdownSignal`, falling back to atomic-only signaling if `eventfd` creation fails.
    #[must_use]
    pub fn new_unwrapped() -> Self {
        Self {
            inner: Arc::new(ShutdownInner {
                triggered: AtomicBool::new(false),
                event_fd: EventFd::new().ok(),
            }),
        }
    }

    /// Signals shutdown to all waiters and wakes any `epoll_wait` watching [`Self::as_raw_fd`].
    pub fn trigger(&self) {
        self.inner.triggered.store(true, Ordering::Release);
        if let Some(ref efd) = self.inner.event_fd {
            let _ = efd.signal();
        }
    }

    /// Returns `true` once [`Self::trigger`] has been called.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.inner.triggered.load(Ordering::Acquire)
    }

    /// Returns the underlying `eventfd` file descriptor for epoll registration, or `-1` if unavailable.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.inner
            .event_fd
            .as_ref()
            .map_or(-1, |efd| efd.as_raw_fd())
    }

    /// Installs process-wide `SIGINT`/`SIGTERM` handlers that wake this shutdown signal's `eventfd`.
    pub fn install_ctrlc_handler(&self) -> io::Result<()> {
        let fd = self.as_raw_fd();
        if fd < 0 {
            return Err(io::Error::other("shutdown eventfd is unavailable"));
        }
        pc_metal::epoll_rt::install_shutdown_signal_handler(fd)
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_signal_transitions_cleanly() {
        let sig = ShutdownSignal::new().expect("create shutdown signal");
        let clone = sig.clone();
        assert!(!sig.is_triggered());
        assert!(!clone.is_triggered());
        assert!(sig.as_raw_fd() >= 0);

        sig.trigger();
        assert!(sig.is_triggered());
        assert!(clone.is_triggered());
    }
}
