use std::io::{self, Write as _};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use tokio::sync::mpsc;

const STDIN_FD: RawFd = libc::STDIN_FILENO;
const STDOUT_FD: RawFd = libc::STDOUT_FILENO;

static SAVED_TERMIOS: OnceLock<Mutex<Option<libc::termios>>> = OnceLock::new();
static ATEXIT_REGISTERED: AtomicBool = AtomicBool::new(false);

extern "C" fn restore_terminal_atexit() {
    restore_saved_termios();
}

fn saved_termios_slot() -> &'static Mutex<Option<libc::termios>> {
    SAVED_TERMIOS.get_or_init(|| Mutex::new(None))
}

fn restore_saved_termios() {
    if let Ok(mut guard) = saved_termios_slot().lock() {
        if let Some(orig) = guard.take() {
            // SAFETY: STDIN_FD is standard input and `orig` was captured from tcgetattr.
            unsafe {
                let _ = libc::tcsetattr(STDIN_FD, libc::TCSANOW, &orig);
            }
            let _ = io::stdout().write_all(b"\x1b[?2004l\x1b[0m\x1b[?25h");
            let _ = io::stdout().flush();
        }
    }
}

/// RAII guard that switches stdin into raw mode and enables bracketed paste,
/// restoring original termios on drop or process exit.
pub struct RawTerminalGuard {
    active: bool,
}

impl RawTerminalGuard {
    pub fn enter() -> io::Result<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `orig` is a valid mutable pointer to `libc::termios`.
        if unsafe { libc::tcgetattr(STDIN_FD, &mut orig) } != 0 {
            return Err(io::Error::last_os_error());
        }

        if let Ok(mut guard) = saved_termios_slot().lock() {
            *guard = Some(orig);
        }
        if !ATEXIT_REGISTERED.swap(true, Ordering::SeqCst) {
            // SAFETY: `restore_terminal_atexit` is an `extern "C"` function with no args.
            unsafe {
                libc::atexit(restore_terminal_atexit);
            }
        }

        let mut raw = orig;
        // Keep OPOST so `\r\n` and normal output formatting work cleanly, while
        // disabling canonical mode, echo, and signal generation so Ctrl-C/D are
        // handled deterministically by the editor loop.
        raw.c_iflag &= !(libc::ICRNL | libc::IXON | libc::BRKINT | libc::INPCK | libc::ISTRIP);
        raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
        raw.c_cflag |= libc::CS8;
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;

        // SAFETY: `raw` is a valid termios struct derived from `orig`.
        if unsafe { libc::tcsetattr(STDIN_FD, libc::TCSANOW, &raw) } != 0 {
            let err = io::Error::last_os_error();
            restore_saved_termios();
            return Err(err);
        }

        let mut out = io::stdout();
        let _ = out.write_all(b"\x1b[?2004h");
        let _ = out.flush();

        Ok(Self { active: true })
    }

    /// Temporarily restore cooked terminal settings while running a child shell command,
    /// returning a re-entry closure via `resume`.
    pub fn suspend(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(guard) = saved_termios_slot().lock() {
            if let Some(orig) = *guard {
                // SAFETY: `orig` was obtained from `tcgetattr`.
                unsafe {
                    let _ = libc::tcsetattr(STDIN_FD, libc::TCSANOW, &orig);
                }
                let _ = io::stdout().write_all(b"\x1b[?2004l\x1b[0m\x1b[?25h");
                let _ = io::stdout().flush();
            }
        }
        self.active = false;
    }

    pub fn resume(&mut self) -> io::Result<()> {
        if self.active {
            return Ok(());
        }
        let next = Self::enter()?;
        std::mem::forget(next);
        self.active = true;
        Ok(())
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        restore_saved_termios();
        self.active = false;
    }
}

/// Returns `(cols, rows)` from `TIOCGWINSZ`, falling back to `(80, 24)`.
#[must_use]
pub fn terminal_size() -> (usize, usize) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `ws` is a valid pointer to `libc::winsize`.
    if unsafe { libc::ioctl(STDOUT_FD, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0 {
        let cols = usize::from(ws.ws_col).max(40);
        let rows = usize::from(ws.ws_row).max(12);
        return (cols, rows);
    }
    (80, 24)
}

/// Strips ANSI CSI/OSC escape sequences and C0/C1 control characters from untrusted
/// strings (such as cwd paths or remote model IDs) before painting to the terminal.
#[must_use]
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Approximate terminal cell width for a Unicode scalar value.
#[must_use]
pub fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_control() || cp == 0 {
        return 0;
    }
    // Combining marks and zero-width joiners.
    if (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0xFE00..=0xFE0F).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
        || cp == 0x200B
        || cp == 0x200C
        || cp == 0x200D
        || cp == 0xFEFF
    {
        return 0;
    }
    // Wide East Asian & emoji ranges.
    if (0x1100..=0x115F).contains(&cp)
        || (0x2329..=0x232A).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE19).contains(&cp)
        || (0xFE30..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x1F300..=0x1FAFF).contains(&cp)
        || (0x20000..=0x3FFFD).contains(&cp)
    {
        return 2;
    }
    1
}

#[must_use]
pub fn display_width(text: &str) -> usize {
    text.chars().map(char_display_width).sum()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyEvent {
    Char(char),
    Paste(String),
    Enter,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    CtrlA,
    CtrlC,
    CtrlD,
    CtrlE,
    CtrlK,
    CtrlL,
    CtrlU,
    CtrlW,
    Tab,
    Eof,
}

/// Incremental byte stream decoder for POSIX raw terminal input, supporting
/// UTF-8 sequences, ANSI cursor/edit keys, and bracketed paste (`\x1b[200~`..`\x1b[201~`).
#[derive(Debug, Default)]
pub struct InputDecoder {
    buf: Vec<u8>,
    in_paste: bool,
    paste_buf: String,
}

impl InputDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<KeyEvent> {
        self.buf.extend_from_slice(bytes);
        let mut events = Vec::new();
        loop {
            if self.buf.is_empty() {
                break;
            }
            if self.in_paste {
                if let Some(pos) = find_subslice(&self.buf, b"\x1b[201~") {
                    let chunk = &self.buf[..pos];
                    self.paste_buf.push_str(&String::from_utf8_lossy(chunk));
                    self.buf.drain(..pos + 6);
                    self.in_paste = false;
                    let pasted = std::mem::take(&mut self.paste_buf);
                    if !pasted.is_empty() {
                        events.push(KeyEvent::Paste(pasted));
                    }
                    continue;
                }
                // Keep up to 5 trailing bytes in case `\x1b[201~` is split across reads.
                if self.buf.len() > 5 {
                    let flush_len = self.buf.len() - 5;
                    // Avoid splitting a multi-byte UTF-8 char at the boundary.
                    let safe_len = utf8_prefix_len(&self.buf[..flush_len]);
                    if safe_len > 0 {
                        self.paste_buf
                            .push_str(&String::from_utf8_lossy(&self.buf[..safe_len]));
                        self.buf.drain(..safe_len);
                    }
                }
                break;
            }

            let b = self.buf[0];
            match b {
                b'\r' | b'\n' => {
                    self.buf.drain(..1);
                    // Swallow trailing `\n` in `\r\n`.
                    if b == b'\r' && self.buf.first() == Some(&b'\n') {
                        self.buf.drain(..1);
                    }
                    events.push(KeyEvent::Enter);
                }
                0x7f | 0x08 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::Backspace);
                }
                0x01 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlA);
                }
                0x03 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlC);
                }
                0x04 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlD);
                }
                0x05 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlE);
                }
                0x09 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::Tab);
                }
                0x0b => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlK);
                }
                0x0c => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlL);
                }
                0x15 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlU);
                }
                0x17 => {
                    self.buf.drain(..1);
                    events.push(KeyEvent::CtrlW);
                }
                0x1b => {
                    if self.buf.len() == 1 {
                        // Wait briefly for the rest of an escape sequence; a standalone Esc
                        // without follow-up bytes stays buffered until the next read or flush.
                        break;
                    }
                    if self.buf[1] == b'[' {
                        if self.buf.starts_with(b"\x1b[200~") {
                            self.buf.drain(..6);
                            self.in_paste = true;
                            self.paste_buf.clear();
                            continue;
                        }
                        if let Some(end_idx) = self.buf[2..]
                            .iter()
                            .position(|&c| (0x40..=0x7e).contains(&c))
                            .map(|p| p + 2)
                        {
                            let seq = self.buf[..=end_idx].to_vec();
                            self.buf.drain(..=end_idx);
                            if let Some(ev) = decode_csi(&seq) {
                                events.push(ev);
                            }
                            continue;
                        }
                        if self.buf.len() > 16 {
                            self.buf.drain(..1);
                            continue;
                        }
                        break;
                    } else if self.buf[1] == b'O' {
                        if self.buf.len() < 3 {
                            break;
                        }
                        let third = self.buf[2];
                        self.buf.drain(..3);
                        match third {
                            b'H' => events.push(KeyEvent::Home),
                            b'F' => events.push(KeyEvent::End),
                            b'A' => events.push(KeyEvent::Up),
                            b'B' => events.push(KeyEvent::Down),
                            b'C' => events.push(KeyEvent::Right),
                            b'D' => events.push(KeyEvent::Left),
                            _ => {}
                        }
                    } else {
                        // Consume unknown Esc + 1 byte (e.g. Alt+key).
                        self.buf.drain(..2);
                    }
                }
                b if b < 0x20 => {
                    self.buf.drain(..1);
                }
                _ => {
                    let expected = utf8_char_width(b);
                    if self.buf.len() < expected {
                        break;
                    }
                    match std::str::from_utf8(&self.buf[..expected]) {
                        Ok(s) => {
                            if let Some(ch) = s.chars().next() {
                                events.push(KeyEvent::Char(ch));
                            }
                            self.buf.drain(..expected);
                        }
                        Err(_) => {
                            self.buf.drain(..1);
                        }
                    }
                }
            }
        }
        events
    }
}

fn decode_csi(seq: &[u8]) -> Option<KeyEvent> {
    match seq {
        b"\x1b[A" => Some(KeyEvent::Up),
        b"\x1b[B" => Some(KeyEvent::Down),
        b"\x1b[C" => Some(KeyEvent::Right),
        b"\x1b[D" => Some(KeyEvent::Left),
        b"\x1b[H" | b"\x1b[1~" | b"\x1b[7~" => Some(KeyEvent::Home),
        b"\x1b[F" | b"\x1b[4~" | b"\x1b[8~" => Some(KeyEvent::End),
        b"\x1b[3~" => Some(KeyEvent::Delete),
        _ => None,
    }
}

fn utf8_char_width(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else if (first & 0xF8) == 0xF0 {
        4
    } else {
        1
    }
}

fn utf8_prefix_len(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(err) => err.valid_up_to(),
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Spawns a lightweight background thread reading stdin via `libc::read` and
/// decoding terminal events into an async channel. Can be paused cleanly when
/// running interactive child shell commands (`!cmd`).
pub fn spawn_stdin_reader(paused: std::sync::Arc<AtomicBool>) -> mpsc::UnboundedReceiver<KeyEvent> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let mut decoder = InputDecoder::default();
        let mut buf = [0u8; 256];
        loop {
            if paused.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(15));
                continue;
            }
            let mut pfd = libc::pollfd {
                fd: STDIN_FD,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` points to a single valid `libc::pollfd`.
            let ready = unsafe { libc::poll(&mut pfd, 1, 40) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                let _ = tx.send(KeyEvent::Eof);
                break;
            }
            if ready == 0 {
                continue;
            }
            if paused.load(Ordering::SeqCst) {
                continue;
            }
            if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLIN) == 0
            {
                let _ = tx.send(KeyEvent::Eof);
                break;
            }
            // SAFETY: `buf` is a valid writable buffer of length `buf.len()`.
            let n = unsafe { libc::read(STDIN_FD, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                let _ = tx.send(KeyEvent::Eof);
                break;
            }
            let events = decoder.push(&buf[..(n as usize)]);
            for ev in events {
                if tx.send(ev).is_err() {
                    return;
                }
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_csi_osc_and_controls() {
        let dirty = "/root/\x1b[31mred\x1b[0m/\x1b]0;title\x07ok\x01\n";
        assert_eq!(sanitize_terminal_text(dirty), "/root/red/ok");
    }

    #[test]
    fn decoder_handles_utf8_arrows_and_bracketed_paste() {
        let mut dec = InputDecoder::default();
        let events = dec.push(b"hi\x1b[D\x1b[C\x1b[200~hello\nworld\x1b[201~\r");
        assert_eq!(
            events,
            vec![
                KeyEvent::Char('h'),
                KeyEvent::Char('i'),
                KeyEvent::Left,
                KeyEvent::Right,
                KeyEvent::Paste("hello\nworld".to_string()),
                KeyEvent::Enter,
            ]
        );
    }

    #[test]
    fn decoder_handles_split_utf8_and_paste_markers() {
        let mut dec = InputDecoder::default();
        assert!(dec.push(&[0xCF]).is_empty());
        assert_eq!(dec.push(&[0x80]), vec![KeyEvent::Char('π')]);

        assert!(dec.push(b"\x1b[200~abc\x1b[20").is_empty());
        assert_eq!(dec.push(b"1~"), vec![KeyEvent::Paste("abc".to_string())]);
    }

    #[test]
    fn display_width_handles_wide_and_combining() {
        assert_eq!(display_width("abc"), 3);
        assert_eq!(display_width("π"), 1);
        assert_eq!(display_width("📁"), 2);
        assert_eq!(display_width("e\u{0301}"), 1);
    }
}
