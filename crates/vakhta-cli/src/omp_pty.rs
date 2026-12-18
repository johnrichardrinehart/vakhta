//! Local Unix-socket PTY holder and attacher for pre-warmed `omp` instances
//! inside build-time `unkernel` VM snapshots.
//!
//! At snapshot build time, `vakhta _omp-hold` allocates a Linux PTY, spawns the
//! unmodified upstream `omp` binary on it, buffers its rendered screen output,
//! and listens on a Unix domain socket (default `/run/vakhta-warm/omp.sock`).
//! At browser tab runtime, `/opt/vakhta/bin/omp` invokes `vakhta _omp-attach`,
//! which enters raw terminal mode, replays the rendered banner, syncs window
//! size (`TIOCSWINSZ` + `SIGWINCH`), bridges stdin/stdout with zero daemon CPU
//! overhead, and exits with `omp`'s exact exit code when `omp` terminates.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, watch};

use crate::raw_tty::{RawTerminalGuard, terminal_size};

const TAG_DATA: u8 = 1;
const TAG_RESIZE: u8 = 2;
const TAG_EXIT: u8 = 4;

/// Maximum buffered PTY output retained for replay on attach (128 KiB).
const MAX_REPLAY_BYTES: usize = 128 * 1024;
/// Maximum single frame payload accepted over the local Unix socket (1 MiB).
const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Tracks child terminal keyboard/paste modes across PTY output so an attaching
/// client restores active Kitty keyboard flags, modifyOtherKeys, and bracketed
/// paste even if startup output scrolled past `MAX_REPLAY_BYTES`.
#[derive(Debug, Default)]
struct TerminalModes {
    kitty_stack: Vec<u8>,
    modify_other_keys: u8,
    bracketed_paste: bool,
    parse_state: ModeParseState,
    csi_buf: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ModeParseState {
    #[default]
    Text,
    Esc,
    Csi,
}

impl TerminalModes {
    fn current_kitty_flags(&self) -> u8 {
        self.kitty_stack.last().copied().unwrap_or(0)
    }

    /// Feed raw PTY output bytes from the child process. Returns any terminal
    /// probe replies (Kitty `CSI ? u`, DA1 `CSI c`) that should be answered
    /// when no interactive client is attached yet.
    fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut replies = Vec::new();
        for &b in bytes {
            match self.parse_state {
                ModeParseState::Text => {
                    if b == 0x1b {
                        self.parse_state = ModeParseState::Esc;
                    }
                }
                ModeParseState::Esc => {
                    if b == b'[' {
                        self.parse_state = ModeParseState::Csi;
                        self.csi_buf.clear();
                    } else {
                        self.parse_state = ModeParseState::Text;
                    }
                }
                ModeParseState::Csi => {
                    if (0x40..=0x7e).contains(&b) {
                        self.handle_csi(b, &mut replies);
                        self.csi_buf.clear();
                        self.parse_state = ModeParseState::Text;
                    } else if self.csi_buf.len() < 64 {
                        self.csi_buf.push(b);
                    } else {
                        self.csi_buf.clear();
                        self.parse_state = ModeParseState::Text;
                    }
                }
            }
        }
        replies
    }

    fn handle_csi(&mut self, cmd: u8, replies: &mut Vec<u8>) {
        let raw = std::str::from_utf8(&self.csi_buf).unwrap_or("");
        if let Some(rest) = raw.strip_prefix('?') {
            if cmd == b'u' && rest.is_empty() {
                let flags = self.current_kitty_flags();
                replies.extend_from_slice(format!("\x1b[?{flags}u").as_bytes());
            } else if cmd == b'h' || cmd == b'l' {
                let enable = cmd == b'h';
                for part in rest.split(';') {
                    if part == "2004" {
                        self.bracketed_paste = enable;
                    }
                }
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix('>') {
            if cmd == b'u' {
                let flags = rest.parse::<u8>().unwrap_or(0) & 0x1f;
                if self.kitty_stack.len() >= 16 {
                    self.kitty_stack.remove(0);
                }
                self.kitty_stack.push(flags);
            } else if cmd == b'm' {
                let mut parts = rest.split(';');
                if parts.next() == Some("4") {
                    self.modify_other_keys = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                }
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix('<') {
            if cmd == b'u' {
                let count = rest.parse::<usize>().unwrap_or(1).max(1);
                for _ in 0..count {
                    if self.kitty_stack.pop().is_none() {
                        break;
                    }
                }
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix('=') {
            if cmd == b'u' {
                let mut parts = rest.split(';');
                let flags = parts.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0) & 0x1f;
                let mode = parts.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(1);
                if self.kitty_stack.is_empty() {
                    self.kitty_stack.push(0);
                }
                if let Some(top) = self.kitty_stack.last_mut() {
                    match mode {
                        1 => *top = flags,
                        2 => *top |= flags,
                        3 => *top &= !flags,
                        _ => {}
                    }
                }
            }
            return;
        }
        if cmd == b'c' && (raw.is_empty() || raw == "0") {
            replies.extend_from_slice(b"\x1b[?62;22c");
        }
    }

    fn restore_sequence(&self) -> Vec<u8> {
        let mut seq = Vec::new();
        let kitty = self.current_kitty_flags();
        if kitty > 0 {
            seq.extend_from_slice(format!("\x1b[>{kitty}u").as_bytes());
        } else if self.modify_other_keys > 0 {
            seq.extend_from_slice(format!("\x1b[>4;{}m", self.modify_other_keys).as_bytes());
        }
        if self.bracketed_paste {
            seq.extend_from_slice(b"\x1b[?2004h");
        }
        seq
    }
}

struct PtyPair {
    master: OwnedFd,
    slave: OwnedFd,
}

fn set_winsize(fd: RawFd, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `TIOCSWINSZ` reads a valid `libc::winsize` struct for a PTY fd.
    unsafe {
        let _ = libc::ioctl(fd, libc::TIOCSWINSZ, &ws);
    }
}

/// Allocate a Linux PTY master/slave pair directly via `/dev/ptmx` so both
/// glibc and static musl targets work without `libutil`.
fn open_pty_pair(cols: u16, rows: u16) -> io::Result<PtyPair> {
    // SAFETY: `posix_openpt` returns a new PTY master fd or -1.
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `master_raw` is a newly opened owned file descriptor.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    let mut unlock: libc::c_int = 0;
    // SAFETY: `TIOCSPTLCK` unlocks the slave PTY associated with `master`.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &mut unlock) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut pty_num: libc::c_uint = 0;
    // SAFETY: `TIOCGPTN` populates `pty_num` with the slave PTY index.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut pty_num) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let slave_path = format!("/dev/pts/{pty_num}\0");
    // SAFETY: `slave_path` is NUL-terminated and points to the newly allocated slave PTY.
    let slave_raw = unsafe {
        libc::open(
            slave_path.as_ptr().cast::<libc::c_char>(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `slave_raw` is a newly opened owned file descriptor.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    set_winsize(master.as_raw_fd(), cols, rows);
    Ok(PtyPair { master, slave })
}

fn spawn_on_pty(command: &[String], cols: u16, rows: u16) -> io::Result<(Child, OwnedFd)> {
    let (program, args) = command.split_first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "_omp-hold requires a command to spawn",
        )
    })?;

    let pty = open_pty_pair(cols, rows)?;
    let slave_fd = pty.slave.as_raw_fd();

    let stdin_fd = dup_cloexec_off(slave_fd)?;
    let stdout_fd = dup_cloexec_off(slave_fd)?;
    let stderr_fd = dup_cloexec_off(slave_fd)?;

    let mut cmd = Command::new(program);
    cmd.args(args);
    // SAFETY: `stdin_fd`, `stdout_fd`, and `stderr_fd` are valid owned fds.
    cmd.stdin(unsafe { Stdio::from_raw_fd(stdin_fd) });
    cmd.stdout(unsafe { Stdio::from_raw_fd(stdout_fd) });
    cmd.stderr(unsafe { Stdio::from_raw_fd(stderr_fd) });

    // SAFETY: `pre_exec` runs only async-signal-safe `setsid` and `ioctl(TIOCSCTTY)`.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn()?;
    drop(pty.slave);
    Ok((child, pty.master))
}

fn dup_cloexec_off(fd: RawFd) -> io::Result<RawFd> {
    // SAFETY: `dup` duplicates a valid open file descriptor without O_CLOEXEC.
    let duped = unsafe { libc::dup(fd) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(duped)
}

async fn write_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    tag: u8,
    payload: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds limit"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some((tag, payload)))
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: `data.as_ptr()` is valid for `data.len()` bytes.
        let n = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// Host a child command on a Linux PTY and expose it over a local Unix socket.
pub async fn run_hold(
    socket_path: &Path,
    pid_file: Option<&Path>,
    cols: u16,
    rows: u16,
    command: &[String],
) -> io::Result<i32> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(socket_path);

    let (mut child, master_fd) = spawn_on_pty(command, cols, rows)?;
    let child_pid = child.id() as libc::pid_t;

    if let Some(pid_path) = pid_file {
        if let Some(parent) = pid_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(pid_path, format!("{child_pid}\n"))?;
    }

    let listener = UnixListener::bind(socket_path)?;
    let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600));

    let master_raw = master_fd.as_raw_fd();
    let replay = Arc::new(Mutex::new(VecDeque::<u8>::with_capacity(64 * 1024)));
    let modes = Arc::new(Mutex::new(TerminalModes::default()));
    let client_attached = Arc::new(AtomicBool::new(false));
    let (out_tx, _) = broadcast::channel::<Vec<u8>>(256);
    let (exit_tx, mut exit_rx) = watch::channel::<Option<i32>>(None);

    // Blocking reader thread drains the PTY master continuously so the child
    // never stalls on a full PTY buffer while detached (e.g. during build-time warmup).
    let replay_reader = Arc::clone(&replay);
    let modes_reader = Arc::clone(&modes);
    let attached_reader = Arc::clone(&client_attached);
    let out_tx_reader = out_tx.clone();
    let master_reader_fd = dup_cloexec_off(master_raw)?;
    let master_reply_fd = dup_cloexec_off(master_raw)?;
    std::thread::Builder::new()
        .name("omp-pty-reader".to_string())
        .spawn(move || {
            // SAFETY: `master_reader_fd` and `master_reply_fd` are valid owned duplicates of the PTY master.
            let mut file = unsafe { fs::File::from_raw_fd(master_reader_fd) };
            let _reply_owner = unsafe { OwnedFd::from_raw_fd(master_reply_fd) };
            let mut buf = [0u8; 8192];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        let detached_replies = modes_reader
                            .lock()
                            .map(|mut guard| guard.feed(&chunk))
                            .unwrap_or_default();
                        if !detached_replies.is_empty() && !attached_reader.load(Ordering::Acquire)
                        {
                            let _ = write_all_fd(master_reply_fd, &detached_replies);
                        }
                        if let Ok(mut guard) = replay_reader.lock() {
                            if chunk.len() >= MAX_REPLAY_BYTES {
                                guard.clear();
                                guard.extend(&chunk[chunk.len() - MAX_REPLAY_BYTES..]);
                            } else {
                                let overflow =
                                    (guard.len() + chunk.len()).saturating_sub(MAX_REPLAY_BYTES);
                                if overflow > 0 {
                                    guard.drain(..overflow);
                                }
                                guard.extend(&chunk);
                            }
                        }
                        let _ = out_tx_reader.send(chunk);
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })?;

    // Wait for child termination on a dedicated OS thread.
    let exit_tx_wait = exit_tx.clone();
    std::thread::Builder::new()
        .name("omp-pty-waiter".to_string())
        .spawn(move || {
            let code = match child.wait() {
                Ok(status) => status.code().unwrap_or(1),
                Err(_) => 1,
            };
            let _ = exit_tx_wait.send(Some(code));
        })?;

    let mut current_size = (cols, rows);
    let final_code = loop {
        tokio::select! {
            changed = exit_rx.changed() => {
                if changed.is_err() {
                    break 1;
                }
                if let Some(code) = *exit_rx.borrow() {
                    break code;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                client_attached.store(true, Ordering::Release);
                let pty_ctx = HolderPtyCtx {
                    master_raw,
                    child_pid,
                    replay: &replay,
                    modes: &modes,
                    out_tx: &out_tx,
                };
                handle_client(stream, &pty_ctx, &mut current_size, &mut exit_rx).await;
                client_attached.store(false, Ordering::Release);
                if let Some(code) = *exit_rx.borrow() {
                    break code;
                }
            }
        }
    };

    drop(master_fd);
    let _ = fs::remove_file(socket_path);
    if let Some(pid_path) = pid_file {
        let _ = fs::remove_file(pid_path);
    }
    Ok(final_code)
}

struct HolderPtyCtx<'a> {
    master_raw: RawFd,
    child_pid: libc::pid_t,
    replay: &'a Arc<Mutex<VecDeque<u8>>>,
    modes: &'a Arc<Mutex<TerminalModes>>,
    out_tx: &'a broadcast::Sender<Vec<u8>>,
}

async fn handle_client(
    stream: UnixStream,
    pty: &HolderPtyCtx<'_>,
    current_size: &mut (u16, u16),
    exit_rx: &mut watch::Receiver<Option<i32>>,
) {
    // Subscribe BEFORE snapshotting the replay buffer so no output is lost in the gap.
    let mut sub = pty.out_tx.subscribe();
    let mode_restore = pty
        .modes
        .lock()
        .map(|m| m.restore_sequence())
        .unwrap_or_default();
    let initial_replay: Vec<u8> = pty
        .replay
        .lock()
        .map(|buf| buf.iter().copied().collect())
        .unwrap_or_default();

    let (mut rd, mut wr) = stream.into_split();

    let mut boot_payload = Vec::with_capacity(mode_restore.len() + initial_replay.len());
    boot_payload.extend_from_slice(&mode_restore);
    boot_payload.extend_from_slice(&initial_replay);

    if !boot_payload.is_empty() && write_frame(&mut wr, TAG_DATA, &boot_payload).await.is_err() {
        return;
    }

    // Read framed client messages in a dedicated task so `read_frame` (which
    // uses non-cancel-safe `read_exact`) is never cancelled mid-frame by
    // concurrent PTY output in `tokio::select!`.
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<(u8, Vec<u8>)>(256);
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(frame)) = read_frame(&mut rd).await {
            if in_tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            changed = exit_rx.changed() => {
                if changed.is_ok() {
                    let exit_code = *exit_rx.borrow();
                    if let Some(code) = exit_code {
                        // Drain any final PTY output already queued before reporting EXIT.
                        while let Ok(chunk) = sub.try_recv() {
                            if write_frame(&mut wr, TAG_DATA, &chunk).await.is_err() {
                                reader_task.abort();
                                return;
                            }
                        }
                        let _ = write_frame(&mut wr, TAG_EXIT, &code.to_be_bytes()).await;
                        reader_task.abort();
                        return;
                    }
                } else {
                    reader_task.abort();
                    return;
                }
            }
            recv = sub.recv() => {
                match recv {
                    Ok(mut chunk) => {
                        while chunk.len() < 64 * 1024 {
                            match sub.try_recv() {
                                Ok(more) => chunk.extend_from_slice(&more),
                                Err(_) => break,
                            }
                        }
                        if write_frame(&mut wr, TAG_DATA, &chunk).await.is_err() {
                            reader_task.abort();
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => {
                        reader_task.abort();
                        return;
                    }
                }
            }
            frame = in_rx.recv() => {
                match frame {
                    Some((TAG_DATA, mut bytes)) => {
                        let mut pending_resize = None;
                        while let Ok(next) = in_rx.try_recv() {
                            match next {
                                (TAG_DATA, more) => bytes.extend_from_slice(&more),
                                (TAG_RESIZE, rbytes) if rbytes.len() == 4 => {
                                    pending_resize = Some(rbytes);
                                }
                                _ => {}
                            }
                        }
                        if !bytes.is_empty() && write_all_fd(pty.master_raw, &bytes).is_err() {
                            reader_task.abort();
                            return;
                        }
                        if let Some(rbytes) = pending_resize {
                            let cols = u16::from_be_bytes([rbytes[0], rbytes[1]]).max(1);
                            let rows = u16::from_be_bytes([rbytes[2], rbytes[3]]).max(1);
                            if (cols, rows) != *current_size {
                                *current_size = (cols, rows);
                                set_winsize(pty.master_raw, cols, rows);
                            }
                            // SAFETY: `child_pid` is a valid session leader spawned by this holder.
                            unsafe {
                                let _ = libc::kill(-pty.child_pid, libc::SIGWINCH);
                            }
                        }
                    }
                    Some((TAG_RESIZE, bytes)) if bytes.len() == 4 => {
                        let cols = u16::from_be_bytes([bytes[0], bytes[1]]).max(1);
                        let rows = u16::from_be_bytes([bytes[2], bytes[3]]).max(1);
                        if (cols, rows) != *current_size {
                            *current_size = (cols, rows);
                            set_winsize(pty.master_raw, cols, rows);
                        }
                        // Always deliver SIGWINCH on attach/resize so the TUI repaints
                        // with current status bar state and terminal dimensions.
                        // SAFETY: `child_pid` is a valid session leader spawned by this holder.
                        unsafe {
                            let _ = libc::kill(-pty.child_pid, libc::SIGWINCH);
                        }
                    }
                    Some(_) => {}
                    None => {
                        reader_task.abort();
                        return;
                    }
                }
            }
        }
    }
}

/// Attach the current interactive terminal to a pre-warmed `_omp-hold` Unix socket.
pub async fn run_attach(socket_path: &Path) -> io::Result<i32> {
    let stream = UnixStream::connect(socket_path).await?;
    let _raw_guard = RawTerminalGuard::enter()?;

    let (mut rd, mut wr) = stream.into_split();

    if let Some((rows, cols)) = terminal_size() {
        let mut payload = [0u8; 4];
        payload[0..2].copy_from_slice(&cols.to_be_bytes());
        payload[2..4].copy_from_slice(&rows.to_be_bytes());
        write_frame(&mut wr, TAG_RESIZE, &payload).await?;
    }

    let mut sigwinch =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok();

    // Read stdin on a dedicated blocking thread so closing stdin or exiting
    // never blocks the tokio runtime when the child exits first.
    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    std::thread::Builder::new()
        .name("omp-attach-stdin".to_string())
        .spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stdin_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })?;

    // Read framed server output in a dedicated task so `read_frame` (which
    // uses non-cancel-safe `read_exact`) is never cancelled mid-frame by
    // incoming stdin keystrokes or SIGWINCH in `tokio::select!`.
    let (srv_tx, mut srv_rx) = tokio::sync::mpsc::channel::<(u8, Vec<u8>)>(256);
    let srv_reader_task = tokio::spawn(async move {
        while let Ok(Some(frame)) = read_frame(&mut rd).await {
            if srv_tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    let mut stdout = io::stdout();
    // Clear screen cleanly before replaying the pre-warmed omp banner.
    let _ = stdout.write_all(b"\x1b[2J\x1b[H");
    let _ = stdout.flush();
    let exit_code = loop {
        tokio::select! {
            frame = srv_rx.recv() => {
                match frame {
                    Some((TAG_DATA, bytes)) => {
                        if !bytes.is_empty() {
                            let _ = stdout.write_all(&bytes);
                            let _ = stdout.flush();
                        }
                    }
                    Some((TAG_EXIT, bytes)) if bytes.len() == 4 => {
                        break i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    }
                    Some(_) => {}
                    None => break 0,
                }
            }
            maybe_bytes = stdin_rx.recv() => {
                match maybe_bytes {
                    Some(mut bytes) => {
                        while let Ok(more) = stdin_rx.try_recv() {
                            bytes.extend_from_slice(&more);
                        }
                        if write_frame(&mut wr, TAG_DATA, &bytes).await.is_err() {
                            break 0;
                        }
                    }
                    None => break 0,
                }
            }
            _ = async {
                if let Some(ref mut sig) = sigwinch {
                    sig.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if let Some((rows, cols)) = terminal_size() {
                    let mut payload = [0u8; 4];
                    payload[0..2].copy_from_slice(&cols.to_be_bytes());
                    payload[2..4].copy_from_slice(&rows.to_be_bytes());
                    let _ = write_frame(&mut wr, TAG_RESIZE, &payload).await;
                }
            }
        }
    };
    srv_reader_task.abort();

    // Restore default keyboard/paste modes and cursor visibility before returning to bash.
    let _ = stdout.write_all(b"\x1b[<u\x1b[>4;0m\x1b[?2004l\x1b[?25h");
    let _ = stdout.flush();
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn hold_and_client_roundtrip_replays_and_propagates_exit_code() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("omp.sock");
        let pid_file = dir.path().join("omp.pid");

        let sock_srv = sock.clone();
        let pid_srv = pid_file.clone();
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf 'BANNER_READY\\n'; read line; printf 'ECHO:%s\\n' \"$line\"; exit 7"
                .to_string(),
        ];

        let holder = tokio::spawn(async move {
            run_hold(&sock_srv, Some(&pid_srv), 100, 30, &cmd)
                .await
                .expect("run_hold")
        });

        // Wait for the socket to be created and initial banner to be buffered.
        for _ in 0..50 {
            if sock.exists() && pid_file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(sock.exists(), "holder socket must exist");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let stream = UnixStream::connect(&sock).await.expect("connect");
        let (mut rd, mut wr) = stream.into_split();

        // Send a resize frame, then type input to the child.
        let mut sz = [0u8; 4];
        sz[0..2].copy_from_slice(&120u16.to_be_bytes());
        sz[2..4].copy_from_slice(&36u16.to_be_bytes());
        write_frame(&mut wr, TAG_RESIZE, &sz).await.expect("resize");
        write_frame(&mut wr, TAG_DATA, b"hello-pty\n")
            .await
            .expect("send input");

        let mut collected = Vec::new();
        let mut exit_code = None;
        while let Some((tag, payload)) = read_frame(&mut rd).await.expect("read_frame") {
            match tag {
                TAG_DATA => collected.extend_from_slice(&payload),
                TAG_EXIT if payload.len() == 4 => {
                    exit_code = Some(i32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]));
                    break;
                }
                _ => {}
            }
        }

        let text = String::from_utf8_lossy(&collected);
        assert!(text.contains("BANNER_READY"), "missing banner in: {text:?}");
        assert!(
            text.contains("ECHO:hello-pty"),
            "missing echoed line in: {text:?}"
        );
        assert_eq!(exit_code, Some(7));

        let holder_exit = holder.await.expect("holder join");
        assert_eq!(holder_exit, 7);
        assert!(!sock.exists(), "socket must be cleaned up after child exit");
    }

    #[tokio::test]
    async fn bidirectional_burst_preserves_every_byte_without_framing_desync() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("omp-burst.sock");

        let sock_srv = sock.clone();
        // Continuously echo incoming lines while also emitting background
        // output so `handle_client` sees overlapping PTY output and client
        // input frames simultaneously.
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "stty raw -echo; while IFS= read -r line; do printf 'ACK:%s\\n' \"$line\"; [ \"$line\" = \"DONE\" ] && break; done; exit 0".to_string(),
        ];

        let holder = tokio::spawn(async move {
            run_hold(&sock_srv, None, 100, 30, &cmd)
                .await
                .expect("run_hold")
        });

        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(sock.exists(), "holder socket must exist");

        let stream = UnixStream::connect(&sock).await.expect("connect");
        let (mut rd, mut wr) = stream.into_split();

        let reader = tokio::spawn(async move {
            let mut collected = Vec::new();
            while let Ok(Some((tag, payload))) = read_frame(&mut rd).await {
                match tag {
                    TAG_DATA => collected.extend_from_slice(&payload),
                    TAG_EXIT => break,
                    _ => {}
                }
            }
            String::from_utf8_lossy(&collected).into_owned()
        });

        // Blast 200 single-byte framed bursts concurrently while replies arrive.
        for i in 0..40 {
            let msg = format!("msg-{i:03}\n");
            for b in msg.as_bytes() {
                write_frame(&mut wr, TAG_DATA, &[*b])
                    .await
                    .expect("write byte");
            }
        }
        write_frame(&mut wr, TAG_DATA, b"DONE\n")
            .await
            .expect("write done");

        let output = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("reader timed out (framing desync!)")
            .expect("reader join");

        for i in 0..40 {
            let expected = format!("ACK:msg-{i:03}");
            assert!(
                output.contains(&expected),
                "missing {expected} in output (len={})",
                output.len()
            );
        }
        assert!(output.contains("ACK:DONE"));
        assert_eq!(holder.await.expect("holder join"), 0);
    }

    #[test]
    fn terminal_modes_answers_probes_and_restores_kitty_and_paste() {
        let mut modes = TerminalModes::default();
        // Split Kitty query + DA1 sentinel across chunks.
        assert!(modes.feed(b"\x1b[?").is_empty());
        assert_eq!(modes.feed(b"u\x1b[c"), b"\x1b[?0u\x1b[?62;22c");

        // Child enables Kitty flags 5 + bracketed paste.
        assert!(modes.feed(b"\x1b[>5u\x1b[?2004h").is_empty());
        assert_eq!(modes.current_kitty_flags(), 5);
        assert!(modes.bracketed_paste);
        assert_eq!(modes.restore_sequence(), b"\x1b[>5u\x1b[?2004h");

        // Second Kitty query reports current stack top (5).
        assert_eq!(modes.feed(b"\x1b[?u"), b"\x1b[?5u");

        // Child pops Kitty and disables bracketed paste.
        assert!(modes.feed(b"\x1b[<u\x1b[?2004l").is_empty());
        assert_eq!(modes.current_kitty_flags(), 0);
        assert!(!modes.bracketed_paste);
        assert!(modes.restore_sequence().is_empty());

        // modifyOtherKeys fallback restores when Kitty is inactive.
        assert!(modes.feed(b"\x1b[>4;2m").is_empty());
        assert_eq!(modes.restore_sequence(), b"\x1b[>4;2m");
        assert!(modes.feed(b"\x1b[>4;0m").is_empty());
        assert!(modes.restore_sequence().is_empty());
    }
}
