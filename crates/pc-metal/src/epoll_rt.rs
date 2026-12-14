#![allow(unsafe_code)]

//! Bare-metal Linux `epoll`, `eventfd`, `poll`, and async-signal-safe shutdown
//! primitives with RAII file-descriptor management.

use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};

/// Global wake-up `eventfd` written from the async-signal-safe shutdown handler.
static SHUTDOWN_WAKE_FD: AtomicI32 = AtomicI32::new(-1);

/// Async-signal-safe `SIGINT`/`SIGTERM` handler.
///
/// Only performs a relaxed atomic load and a single `libc::write` of an 8-byte
/// `u64` counter increment to the registered `eventfd`.
extern "C" fn shutdown_signal_handler(_sig: libc::c_int) {
    let fd = SHUTDOWN_WAKE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let val: u64 = 1;
        // SAFETY: `libc::write` is async-signal-safe (POSIX signal-safety(7)).
        // `val` is a valid 8-byte stack value; any error (e.g. EAGAIN) is ignored.
        unsafe {
            let _ = libc::write(
                fd,
                (&val as *const u64).cast::<libc::c_void>(),
                core::mem::size_of::<u64>(),
            );
        }
    }
}

/// Installs an async-signal-safe `SIGINT` and `SIGTERM` handler that writes
/// `1u64` to `wake_fd` (typically an [`EventFd`] registered with an
/// [`EpollReactor`]) so the reactor wakes immediately on shutdown signals.
pub fn install_shutdown_signal_handler(wake_fd: RawFd) -> io::Result<()> {
    SHUTDOWN_WAKE_FD.store(wake_fd, Ordering::Release);

    // SAFETY: Zero-initialized `libc::sigaction` is valid prior to populating
    // `sa_sigaction`, `sa_flags`, and `sa_mask`.
    let mut sa: libc::sigaction = unsafe { core::mem::zeroed() };
    sa.sa_sigaction = shutdown_signal_handler as *const () as usize;
    sa.sa_flags = libc::SA_RESTART;
    // SAFETY: `sa.sa_mask` is a valid writable `sigset_t`.
    unsafe {
        libc::sigemptyset(&mut sa.sa_mask);
    }

    for sig in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: `sa` points to a valid `libc::sigaction` with an async-signal-safe
        // `extern "C"` handler function.
        let ret = unsafe { libc::sigaction(sig, &sa, core::ptr::null_mut()) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

/// RAII wrapper over a Linux non-blocking, close-on-exec `eventfd`.
#[derive(Debug)]
pub struct EventFd {
    fd: RawFd,
}

impl EventFd {
    /// Creates a new `eventfd` initialized to `0` with `EFD_NONBLOCK | EFD_CLOEXEC`.
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `eventfd` with `EFD_NONBLOCK | EFD_CLOEXEC` is a standard Linux syscall.
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "EventFd requires Linux",
            ))
        }
    }

    /// Increments the eventfd counter by `1`, waking any waiters.
    pub fn signal(&self) -> io::Result<()> {
        let val: u64 = 1;
        loop {
            // SAFETY: `self.fd` is an open eventfd and `val` is a valid 8-byte buffer.
            let ret = unsafe {
                libc::write(
                    self.fd,
                    (&val as *const u64).cast::<libc::c_void>(),
                    core::mem::size_of::<u64>(),
                )
            };
            if ret < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    // Counter is already saturated and readable.
                    return Ok(());
                }
                return Err(err);
            }
            if ret as usize != core::mem::size_of::<u64>() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write to eventfd",
                ));
            }
            return Ok(());
        }
    }

    /// Drains the accumulated counter from the eventfd without blocking.
    ///
    /// Returns `Ok(0)` if the counter is currently zero (`EAGAIN`/`EWOULDBLOCK`).
    pub fn drain(&self) -> io::Result<u64> {
        let mut val: u64 = 0;
        loop {
            // SAFETY: `self.fd` is an open non-blocking eventfd and `val` is a valid 8-byte buffer.
            let ret = unsafe {
                libc::read(
                    self.fd,
                    (&mut val as *mut u64).cast::<libc::c_void>(),
                    core::mem::size_of::<u64>(),
                )
            };
            if ret < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(0);
                }
                return Err(err);
            }
            if ret as usize != core::mem::size_of::<u64>() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short read from eventfd",
                ));
            }
            return Ok(val);
        }
    }

    /// Returns the underlying raw file descriptor.
    #[inline]
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by this `EventFd` and closed once.
            unsafe {
                let _ = libc::close(self.fd);
            }
        }
    }
}

/// A single readiness notification returned by [`EpollReactor::wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpollEvent {
    pub token: u64,
    pub events: u32,
}

/// RAII wrapper over a Linux `epoll` instance created with `EPOLL_CLOEXEC`.
#[derive(Debug)]
pub struct EpollReactor {
    fd: RawFd,
}

impl EpollReactor {
    /// Readiness flag indicating the descriptor is readable (`EPOLLIN`).
    #[cfg(target_os = "linux")]
    pub const READABLE: u32 = libc::EPOLLIN as u32;
    /// Readiness flag indicating the descriptor is readable.
    #[cfg(not(target_os = "linux"))]
    pub const READABLE: u32 = 0x001;

    /// Readiness flag indicating the descriptor is writable (`EPOLLOUT`).
    #[cfg(target_os = "linux")]
    pub const WRITABLE: u32 = libc::EPOLLOUT as u32;
    /// Readiness flag indicating the descriptor is writable.
    #[cfg(not(target_os = "linux"))]
    pub const WRITABLE: u32 = 0x004;

    /// Creates a new `epoll` reactor with `EPOLL_CLOEXEC`.
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `epoll_create1(EPOLL_CLOEXEC)` is a standard Linux syscall.
            let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "EpollReactor requires Linux",
            ))
        }
    }

    /// Registers `fd` with the reactor using `token` and `events` mask.
    pub fn add(&self, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let mut ev = libc::epoll_event { events, u64: token };
            // SAFETY: `self.fd` is an open epoll fd and `ev` is a valid `epoll_event`.
            let ret = unsafe { libc::epoll_ctl(self.fd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (fd, token, events);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "EpollReactor requires Linux",
            ))
        }
    }

    /// Unregisters `fd` from the reactor.
    pub fn del(&self, fd: RawFd) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `self.fd` is an open epoll fd; Linux >= 2.6.9 allows NULL for `EPOLL_CTL_DEL`.
            let ret =
                unsafe { libc::epoll_ctl(self.fd, libc::EPOLL_CTL_DEL, fd, core::ptr::null_mut()) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = fd;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "EpollReactor requires Linux",
            ))
        }
    }

    /// Waits up to `timeout_ms` milliseconds for readiness events, retrying
    /// transparently on `EINTR`.
    ///
    /// Clears `out`, populates it with ready [`EpollEvent`]s, and returns the
    /// number of events received.
    pub fn wait(&self, out: &mut Vec<EpollEvent>, timeout_ms: i32) -> io::Result<usize> {
        out.clear();
        #[cfg(target_os = "linux")]
        {
            let mut raw = [libc::epoll_event { events: 0, u64: 0 }; 64];
            let n = loop {
                // SAFETY: `self.fd` is an open epoll fd and `raw` has space for 64 events.
                let ret = unsafe {
                    libc::epoll_wait(
                        self.fd,
                        raw.as_mut_ptr(),
                        raw.len() as libc::c_int,
                        timeout_ms,
                    )
                };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                break ret as usize;
            };

            out.reserve(n);
            for ev in &raw[..n] {
                // Copy fields by value because `libc::epoll_event` is packed on x86_64.
                let token = ev.u64;
                let events = ev.events;
                out.push(EpollEvent { token, events });
            }
            Ok(n)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = timeout_ms;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "EpollReactor requires Linux",
            ))
        }
    }
}

impl Drop for EpollReactor {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by this `EpollReactor` and closed once.
            unsafe {
                let _ = libc::close(self.fd);
            }
        }
    }
}

/// Sets or clears `O_NONBLOCK` on `fd` via `fcntl(F_GETFL)` / `fcntl(F_SETFL)`.
pub fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    // SAFETY: `fcntl(fd, F_GETFL)` reads status flags without mutating memory.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let new_flags = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    // SAFETY: `fcntl(fd, F_SETFL, new_flags)` updates only the descriptor status flags.
    let ret = unsafe { libc::fcntl(fd, libc::F_SETFL, new_flags) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Polls up to two optional file descriptors for readability or hangup/error
/// (`POLLIN | POLLHUP | POLLERR`) with a millisecond timeout, retrying on `EINTR`.
///
/// Returns `(fd1_ready_or_hup, fd2_ready_or_hup)`.
pub fn poll_two_fds(
    fd1: Option<RawFd>,
    fd2: Option<RawFd>,
    timeout_ms: i32,
) -> io::Result<(bool, bool)> {
    if fd1.is_none() && fd2.is_none() {
        return Ok((false, false));
    }

    let mut pfds = [
        libc::pollfd {
            fd: fd1.unwrap_or(-1),
            events: if fd1.is_some() { libc::POLLIN } else { 0 },
            revents: 0,
        },
        libc::pollfd {
            fd: fd2.unwrap_or(-1),
            events: if fd2.is_some() { libc::POLLIN } else { 0 },
            revents: 0,
        },
    ];

    loop {
        // SAFETY: `pfds` is a valid 2-element `libc::pollfd` array.
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ret == 0 {
            return Ok((false, false));
        }
        const READY_MASK: libc::c_short = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
        let r1 = fd1.is_some() && (pfds[0].revents & READY_MASK) != 0;
        let r2 = fd2.is_some() && (pfds[1].revents & READY_MASK) != 0;
        return Ok((r1, r2));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    struct PipeGuard {
        read_fd: RawFd,
        write_fd: RawFd,
    }

    impl PipeGuard {
        fn new() -> io::Result<Self> {
            let mut fds = [-1 as RawFd; 2];
            // SAFETY: `fds` is a valid 2-element `c_int` array.
            let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                read_fd: fds[0],
                write_fd: fds[1],
            })
        }

        fn write_byte(&self, b: u8) -> io::Result<()> {
            // SAFETY: `self.write_fd` is an open pipe write end.
            let ret = unsafe { libc::write(self.write_fd, (&b as *const u8).cast(), 1) };
            if ret != 1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn close_write(&mut self) {
            if self.write_fd >= 0 {
                // SAFETY: Closing owned write fd once.
                unsafe {
                    let _ = libc::close(self.write_fd);
                }
                self.write_fd = -1;
            }
        }
    }

    impl Drop for PipeGuard {
        fn drop(&mut self) {
            if self.read_fd >= 0 {
                // SAFETY: Closing owned read fd once.
                unsafe {
                    let _ = libc::close(self.read_fd);
                }
            }
            self.close_write();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn eventfd_signal_and_drain_roundtrip() {
        let efd = EventFd::new().unwrap();
        assert!(efd.as_raw_fd() >= 0);
        assert!(format!("{efd:?}").contains("EventFd"));

        // Empty non-blocking drain returns 0.
        assert_eq!(efd.drain().unwrap(), 0);

        efd.signal().unwrap();
        efd.signal().unwrap();
        assert_eq!(efd.drain().unwrap(), 2);
        assert_eq!(efd.drain().unwrap(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn epoll_reactor_wakes_on_eventfd() {
        let reactor = EpollReactor::new().unwrap();
        let efd = EventFd::new().unwrap();
        assert!(format!("{reactor:?}").contains("EpollReactor"));

        const TOKEN: u64 = 0xDEAD_BEEF;
        reactor
            .add(efd.as_raw_fd(), TOKEN, EpollReactor::READABLE)
            .unwrap();

        let mut events = Vec::new();
        assert_eq!(reactor.wait(&mut events, 0).unwrap(), 0);
        assert!(events.is_empty());

        efd.signal().unwrap();
        let count = reactor.wait(&mut events, 100).unwrap();
        assert_eq!(count, 1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].token, TOKEN);
        assert_ne!(events[0].events & EpollReactor::READABLE, 0);

        assert_eq!(efd.drain().unwrap(), 1);
        assert_eq!(reactor.wait(&mut events, 0).unwrap(), 0);

        reactor.del(efd.as_raw_fd()).unwrap();
    }

    #[test]
    fn poll_two_fds_on_pipes() {
        let mut p1 = PipeGuard::new().unwrap();
        let p2 = PipeGuard::new().unwrap();

        set_nonblocking(p1.read_fd, true).unwrap();
        set_nonblocking(p2.read_fd, true).unwrap();

        // Both None returns (false, false) immediately.
        assert_eq!(poll_two_fds(None, None, 10).unwrap(), (false, false));

        // Neither pipe has data yet -> timeout returns (false, false).
        assert_eq!(
            poll_two_fds(Some(p1.read_fd), Some(p2.read_fd), 5).unwrap(),
            (false, false)
        );

        // Write to pipe 1 only.
        p1.write_byte(b'A').unwrap();
        assert_eq!(
            poll_two_fds(Some(p1.read_fd), Some(p2.read_fd), 50).unwrap(),
            (true, false)
        );

        // Write to pipe 2 as well.
        p2.write_byte(b'B').unwrap();
        assert_eq!(
            poll_two_fds(Some(p1.read_fd), Some(p2.read_fd), 50).unwrap(),
            (true, true)
        );

        // Drain pipe 1, then close its write end to verify POLLHUP detection.
        let mut byte = 0u8;
        // SAFETY: `p1.read_fd` has 1 byte ready.
        let n = unsafe { libc::read(p1.read_fd, (&mut byte as *mut u8).cast(), 1) };
        assert_eq!(n, 1);
        assert_eq!(byte, b'A');

        p1.close_write();
        assert_eq!(poll_two_fds(Some(p1.read_fd), None, 50).unwrap(), (true, false));
    }
}
