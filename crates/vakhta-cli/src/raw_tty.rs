use std::io::{self, IsTerminal};
use std::mem::MaybeUninit;

/// Escape byte (`Ctrl-]`, ASCII GS) that detaches an interactive raw PTY session.
pub const DETACH_BYTE: u8 = 0x1d;

/// RAII guard that places `stdin` into raw terminal mode and restores the saved
/// `termios` attributes on drop.
///
/// When `stdin` is not a TTY (for example, piped input in scripts or tests),
/// `enter` succeeds as a no-op so non-interactive invocations remain safe.
pub struct RawTerminalGuard {
    orig: Option<libc::termios>,
}

impl RawTerminalGuard {
    /// Switch `stdin` into raw mode when attached to an interactive terminal.
    pub fn enter() -> io::Result<Self> {
        if !io::stdin().is_terminal() {
            return Ok(Self { orig: None });
        }

        let mut orig = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `orig.as_mut_ptr()` points to valid writable storage for `libc::termios`.
        let rc = unsafe { libc::tcgetattr(libc::STDIN_FILENO, orig.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tcgetattr` succeeded and initialized `orig`.
        let orig = unsafe { orig.assume_init() };

        let mut raw = orig;
        // SAFETY: `raw` is an initialized `libc::termios` struct.
        unsafe {
            libc::cfmakeraw(&raw mut raw);
        }

        // SAFETY: `raw` points to a valid `libc::termios` struct.
        let rc = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw const raw) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { orig: Some(orig) })
    }

    /// Return `true` when `stdin` is actively in raw terminal mode.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.orig.is_some()
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(ref orig) = self.orig {
            // SAFETY: `orig` holds the saved `libc::termios` attributes from `tcgetattr`.
            let _ = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, orig) };
        }
    }
}

/// Query the current `(rows, cols)` dimensions of `stdout` via `TIOCGWINSZ`.
///
/// Returns `None` when `stdout` is not a TTY or reports zero dimensions.
#[must_use]
pub fn terminal_size() -> Option<(u16, u16)> {
    let mut ws = MaybeUninit::<libc::winsize>::zeroed();
    // SAFETY: `TIOCGWINSZ` writes a `libc::winsize` struct to the supplied pointer.
    let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, ws.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `ws` was zero-initialized and populated by `ioctl`.
    let ws = unsafe { ws.assume_init() };
    if ws.ws_row > 0 && ws.ws_col > 0 {
        Some((ws.ws_row, ws.ws_col))
    } else {
        None
    }
}

/// Split an input buffer at the first `Ctrl-]` (`0x1d`) detach byte.
///
/// Returns `(prefix_to_flush, detached)`. Any bytes after the first `0x1d` are discarded.
#[must_use]
pub fn split_at_detach(bytes: &[u8]) -> (&[u8], bool) {
    match bytes.iter().position(|&b| b == DETACH_BYTE) {
        Some(idx) => (&bytes[..idx], true),
        None => (bytes, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_at_detach_passes_normal_bytes_through() {
        let (prefix, detached) = split_at_detach(b"ls -la\r");
        assert_eq!(prefix, b"ls -la\r");
        assert!(!detached);
    }

    #[test]
    fn split_at_detach_detects_bare_escape_byte() {
        let (prefix, detached) = split_at_detach(&[DETACH_BYTE]);
        assert!(prefix.is_empty());
        assert!(detached);
    }

    #[test]
    fn split_at_detach_preserves_prefix_before_escape() {
        let input = b"echo ok\r\x1dtrailing";
        let (prefix, detached) = split_at_detach(input);
        assert_eq!(prefix, b"echo ok\r");
        assert!(detached);
    }

    #[test]
    fn split_at_detach_stops_at_first_escape_byte() {
        let input = b"ab\x1dcd\x1def";
        let (prefix, detached) = split_at_detach(input);
        assert_eq!(prefix, b"ab");
        assert!(detached);
    }

    #[test]
    fn split_at_detach_handles_empty_slice() {
        let (prefix, detached) = split_at_detach(&[]);
        assert!(prefix.is_empty());
        assert!(!detached);
    }
}
