use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const DEFAULT_ROWS: u16 = 24;
const DEFAULT_COLS: u16 = 80;
const MAX_READ_BYTES: usize = 65_536;
const MAX_POLL_TIMEOUT_MS: i32 = 5_000;

struct SessionPty {
    master_fd: RwLock<RawFd>,
    read_lock: Mutex<()>,
    write_lock: Mutex<()>,
    child_pid: libc::pid_t,
    exited_code: Mutex<Option<i32>>,
}

impl SessionPty {
    fn poll_exit(&self) -> Option<i32> {
        let mut exited = self.exited_code.lock().ok()?;
        if let Some(code) = *exited {
            return Some(code);
        }
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
        if rc == self.child_pid {
            let code = decode_wait_status(status);
            *exited = Some(code);
            return Some(code);
        }
        None
    }

    fn close_and_reap(&self) -> i32 {
        // Close master_fd immediately if no concurrent read/write/resize holds it.
        if let Ok(mut fd_guard) = self.master_fd.try_write() {
            if *fd_guard >= 0 {
                unsafe {
                    libc::close(*fd_guard);
                }
                *fd_guard = -1;
            }
        }
        let code = if let Some(code) = self.poll_exit() {
            code
        } else {
            unsafe {
                libc::kill(self.child_pid, libc::SIGHUP);
                libc::kill(self.child_pid, libc::SIGTERM);
            }
            let mut reaped = None;
            for _ in 0..20 {
                if let Some(code) = self.poll_exit() {
                    reaped = Some(code);
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if let Some(code) = reaped {
                code
            } else {
                unsafe {
                    libc::kill(self.child_pid, libc::SIGKILL);
                }
                let mut exited = self
                    .exited_code
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(code) = *exited {
                    code
                } else {
                    let mut status: libc::c_int = 0;
                    let rc = unsafe { libc::waitpid(self.child_pid, &mut status, 0) };
                    let code = if rc == self.child_pid {
                        decode_wait_status(status)
                    } else {
                        -1
                    };
                    *exited = Some(code);
                    code
                }
            }
        };
        // Once the child has exited, any active poll() on master_fd wakes with POLLHUP,
        // so this write lock completes promptly and closes master_fd without fd-reuse races.
        if let Ok(mut fd_guard) = self.master_fd.write() {
            if *fd_guard >= 0 {
                unsafe {
                    libc::close(*fd_guard);
                }
                *fd_guard = -1;
            }
        }
        code
    }
}

impl Drop for SessionPty {
    fn drop(&mut self) {
        let _ = self.close_and_reap();
    }
}

fn decode_wait_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn resolve_executable(program: &str) -> Result<PathBuf, String> {
    if program.is_empty() {
        return Err("empty executable path".into());
    }
    if program.contains('/') {
        let candidate = PathBuf::from(program);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
        return Err(format!("executable not found: {program}"));
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(program);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    Err(format!("executable not found in PATH: {program}"))
}

fn open_master_and_slave_path() -> Result<(RawFd, CString), String> {
    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("posix_openpt failed: {err}"));
    }
    if unsafe { libc::grantpt(master_fd) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(format!("grantpt failed: {err}"));
    }
    if unsafe { libc::unlockpt(master_fd) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(format!("unlockpt failed: {err}"));
    }
    let mut buf = [0u8; 256];
    let rc = unsafe {
        libc::ptsname_r(
            master_fd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if rc != 0 {
        unsafe { libc::close(master_fd) };
        return Err(format!("ptsname_r failed with errno {rc}"));
    }
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr().cast::<libc::c_char>()) }.to_owned();
    Ok((master_fd, cstr))
}

fn set_winsize(fd: RawFd, rows: u16, cols: u16) -> Result<(), String> {
    let ws = libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("TIOCSWINSZ failed: {err}"));
    }
    Ok(())
}

fn spawn_session_pty(
    argv: &[String],
    rows: u16,
    cols: u16,
    env_removals: &[&str],
    extra_envs: &[(String, String)],
) -> Result<SessionPty, String> {
    let program = argv
        .first()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("/bin/sh");
    let exe_path = resolve_executable(program)?;
    let exe_cstr = CString::new(exe_path.as_os_str().as_bytes())
        .map_err(|_| "executable path contains interior NUL".to_string())?;

    let mut argv_cstrs = Vec::with_capacity(argv.len().max(1));
    if argv.is_empty() {
        argv_cstrs.push(exe_cstr.clone());
    } else {
        for arg in argv {
            argv_cstrs.push(
                CString::new(arg.as_bytes())
                    .map_err(|_| "argv entry contains interior NUL".to_string())?,
            );
        }
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_cstrs.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    // Build child environment BEFORE fork() so child executes zero heap allocations.
    let mut env_map: BTreeMap<String, String> = std::env::vars().collect();
    env_map
        .entry("TERM".to_string())
        .or_insert_with(|| "xterm-256color".to_string());
    for removed in env_removals {
        env_map.remove(*removed);
    }
    for (k, v) in extra_envs {
        env_map.insert(k.clone(), v.clone());
    }
    let mut env_cstrs = Vec::with_capacity(env_map.len());
    for (k, v) in &env_map {
        if let Ok(entry) = CString::new(format!("{k}={v}")) {
            env_cstrs.push(entry);
        }
    }
    let mut env_ptrs: Vec<*const libc::c_char> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let (master_fd, slave_path) = open_master_and_slave_path()?;
    let _ = set_winsize(master_fd, rows, cols);

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(format!("fork failed: {err}"));
    }

    if pid == 0 {
        // Child process: async-signal-safe syscalls only.
        unsafe {
            libc::setsid();
            let slave_fd = libc::open(slave_path.as_ptr(), libc::O_RDWR);
            if slave_fd < 0 {
                libc::_exit(126);
            }
            let _ = libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
            libc::dup2(slave_fd, libc::STDIN_FILENO);
            libc::dup2(slave_fd, libc::STDOUT_FILENO);
            libc::dup2(slave_fd, libc::STDERR_FILENO);
            if slave_fd > libc::STDERR_FILENO {
                libc::close(slave_fd);
            }
            if master_fd > libc::STDERR_FILENO {
                libc::close(master_fd);
            }
            libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            libc::_exit(127);
        }
    }

    // Parent: set master_fd non-blocking so pty_read can poll/drain without hanging.
    let flags = unsafe { libc::fcntl(master_fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    Ok(SessionPty {
        master_fd: RwLock::new(master_fd),
        read_lock: Mutex::new(()),
        write_lock: Mutex::new(()),
        child_pid: pid,
        exited_code: Mutex::new(None),
    })
}

/// Multi-session PTY manager hosted directly inside `vakhta-runner`.
///
/// Keyed by `session_id` so one runner can multiplex many concurrent interactive PTY sessions
/// on the same host, with every PTY receiving the runner's loopback LLM shim environment.
#[derive(Default)]
pub struct PtyManager {
    sessions: Mutex<HashMap<String, Arc<SessionPty>>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl PtyManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    pub fn active_session_ids(&self) -> Vec<String> {
        self.sessions
            .lock()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Execute one control-plane `pty_op` synchronously (called from `spawn_blocking`).
    pub fn handle_op(
        &self,
        session_id: &str,
        request: &Value,
        env_removals: &[&str],
        extra_envs: &[(String, String)],
    ) -> Value {
        let op = request["op"].as_str().unwrap_or("");
        match op {
            "ping" => json!({ "ok": true, "op": "ping", "engine": "vakhta-runner" }),
            "pty_open" => {
                let argv: Vec<String> = request
                    .get("argv")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .unwrap_or_else(|| vec!["/bin/sh".to_string()]);
                let rows = request["rows"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(DEFAULT_ROWS);
                let cols = request["cols"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(DEFAULT_COLS);
                let pty_id = self
                    .next_id
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match spawn_session_pty(&argv, rows, cols, env_removals, extra_envs) {
                    Ok(pty) => {
                        let pid = pty.child_pid;
                        if let Ok(mut map) = self.sessions.lock() {
                            map.insert(session_id.to_string(), Arc::new(pty));
                        }
                        json!({
                            "ok": true,
                            "op": "pty_open",
                            "pid": pid,
                            "pty_id": pty_id,
                            "session_id": session_id,
                        })
                    }
                    Err(err) => json!({ "ok": false, "op": "pty_open", "error": err }),
                }
            }
            "pty_read" => {
                let Some(handle) = self
                    .sessions
                    .lock()
                    .ok()
                    .and_then(|g| g.get(session_id).cloned())
                else {
                    return json!({
                        "ok": false,
                        "op": "pty_read",
                        "error": format!("no open PTY for session '{session_id}'"),
                    });
                };
                let timeout_ms = request["timeout_ms"]
                    .as_u64()
                    .unwrap_or(200)
                    .min(MAX_POLL_TIMEOUT_MS as u64) as i32;

                let _read_guard = match handle.read_lock.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return json!({ "ok": false, "op": "pty_read", "error": "pty read mutex poisoned" });
                    }
                };
                let fd_guard = match handle.master_fd.read() {
                    Ok(g) => g,
                    Err(_) => {
                        return json!({ "ok": false, "op": "pty_read", "error": "pty fd lock poisoned" });
                    }
                };
                let master_fd = *fd_guard;
                if master_fd < 0 {
                    let exit_code = handle.poll_exit();
                    return json!({
                        "ok": true,
                        "op": "pty_read",
                        "data": "",
                        "eof": true,
                        "exited": true,
                        "exit_code": exit_code,
                    });
                }

                let mut collected = Vec::new();
                let mut pfd = libc::pollfd {
                    fd: master_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                let mut eof = false;

                if poll_rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                    let mut tmp = [0u8; 4096];
                    while collected.len() < MAX_READ_BYTES {
                        let n = unsafe {
                            libc::read(
                                master_fd,
                                tmp.as_mut_ptr().cast::<libc::c_void>(),
                                tmp.len().min(MAX_READ_BYTES - collected.len()),
                            )
                        };
                        if n > 0 {
                            collected.extend_from_slice(&tmp[..n as usize]);
                        } else if n == 0 {
                            eof = true;
                            break;
                        } else {
                            let err = std::io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::EAGAIN)
                                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                            {
                                break;
                            }
                            if err.raw_os_error() == Some(libc::EIO) {
                                eof = true;
                                break;
                            }
                            break;
                        }
                    }
                }
                drop(fd_guard);

                let mut exit_code = handle.poll_exit();
                if eof && exit_code.is_none() {
                    // On Linux, child exit closes slave fds (causing POLLHUP/EIO) slightly
                    // before waitpid(WNOHANG) observes the zombie.
                    for _ in 0..10 {
                        std::thread::sleep(Duration::from_millis(5));
                        exit_code = handle.poll_exit();
                        if exit_code.is_some() {
                            break;
                        }
                    }
                }
                let exited = eof || exit_code.is_some();
                if exit_code.is_some() && collected.is_empty() {
                    eof = true;
                }
                let text = String::from_utf8_lossy(&collected).into_owned();
                json!({
                    "ok": true,
                    "op": "pty_read",
                    "data": text,
                    "eof": eof,
                    "exited": exited,
                    "exit_code": exit_code,
                })
            }
            "pty_write" => {
                let Some(handle) = self
                    .sessions
                    .lock()
                    .ok()
                    .and_then(|g| g.get(session_id).cloned())
                else {
                    return json!({
                        "ok": false,
                        "op": "pty_write",
                        "error": format!("no open PTY for session '{session_id}'"),
                    });
                };
                let data = request["data"].as_str().unwrap_or("");
                let bytes = data.as_bytes();
                let _write_guard = match handle.write_lock.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return json!({ "ok": false, "op": "pty_write", "error": "pty write mutex poisoned" });
                    }
                };
                let fd_guard = match handle.master_fd.read() {
                    Ok(g) => g,
                    Err(_) => {
                        return json!({ "ok": false, "op": "pty_write", "error": "pty fd lock poisoned" });
                    }
                };
                let master_fd = *fd_guard;
                if master_fd < 0 {
                    return json!({ "ok": false, "op": "pty_write", "error": "pty closed" });
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut written = 0usize;
                while written < bytes.len() {
                    let n = unsafe {
                        libc::write(
                            master_fd,
                            bytes[written..].as_ptr().cast::<libc::c_void>(),
                            bytes.len() - written,
                        )
                    };
                    if n > 0 {
                        written += n as usize;
                    } else {
                        let err = std::io::Error::last_os_error();
                        let raw = err.raw_os_error();
                        if raw == Some(libc::EINTR) {
                            continue;
                        }
                        if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            if remaining.is_zero() {
                                return json!({
                                    "ok": false,
                                    "op": "pty_write",
                                    "error": format!("pty write timed out: {err}"),
                                    "written": written,
                                });
                            }
                            let wait_ms = remaining.as_millis().min(200) as i32;
                            let mut pfd = libc::pollfd {
                                fd: master_fd,
                                events: libc::POLLOUT,
                                revents: 0,
                            };
                            let prc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                            if prc < 0 {
                                let perr = std::io::Error::last_os_error();
                                if perr.raw_os_error() == Some(libc::EINTR) {
                                    continue;
                                }
                                return json!({
                                    "ok": false,
                                    "op": "pty_write",
                                    "error": format!("pty write poll failed: {perr}"),
                                    "written": written,
                                });
                            }
                            if prc > 0
                                && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL))
                                    != 0
                            {
                                return json!({
                                    "ok": false,
                                    "op": "pty_write",
                                    "error": "pty closed during write",
                                    "written": written,
                                });
                            }
                            continue;
                        }
                        return json!({
                            "ok": false,
                            "op": "pty_write",
                            "error": format!("pty write failed: {err}"),
                            "written": written,
                        });
                    }
                }
                json!({ "ok": true, "op": "pty_write", "written": written })
            }
            "pty_resize" => {
                let Some(handle) = self
                    .sessions
                    .lock()
                    .ok()
                    .and_then(|g| g.get(session_id).cloned())
                else {
                    return json!({
                        "ok": false,
                        "op": "pty_resize",
                        "error": format!("no open PTY for session '{session_id}'"),
                    });
                };
                let rows = request["rows"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(DEFAULT_ROWS);
                let cols = request["cols"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(DEFAULT_COLS);
                let fd_guard = match handle.master_fd.read() {
                    Ok(g) => g,
                    Err(_) => {
                        return json!({ "ok": false, "op": "pty_resize", "error": "pty fd lock poisoned" });
                    }
                };
                if *fd_guard < 0 {
                    return json!({ "ok": false, "op": "pty_resize", "error": "pty closed" });
                }
                match set_winsize(*fd_guard, rows, cols) {
                    Ok(()) => json!({ "ok": true, "op": "pty_resize", "rows": rows, "cols": cols }),
                    Err(err) => json!({ "ok": false, "op": "pty_resize", "error": err }),
                }
            }
            "pty_close" => {
                let removed = self
                    .sessions
                    .lock()
                    .ok()
                    .and_then(|mut g| g.remove(session_id));
                match removed {
                    Some(handle) => {
                        let code = handle.close_and_reap();
                        json!({ "ok": true, "op": "pty_close", "exit_code": code })
                    }
                    None => json!({ "ok": true, "op": "pty_close", "exit_code": 0 }),
                }
            }
            other => json!({ "ok": false, "error": format!("unsupported pty op '{other}'") }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_manager_multiplexes_two_concurrent_sessions_and_injects_env() {
        let mgr = PtyManager::new();
        let open_a = mgr.handle_op(
            "sess-a",
            &json!({ "op": "pty_open", "argv": ["/bin/sh", "-c", "echo A:$VAKHTA_TEST_ENV; read line; echo GOT:$line"], "rows": 24, "cols": 80 }),
            &[],
            &[("VAKHTA_TEST_ENV".to_string(), "alpha-1".to_string())],
        );
        if open_a["ok"] != json!(true)
            && open_a["error"]
                .as_str()
                .is_some_and(|e| e.contains("posix_openpt"))
        {
            // Sandboxed build environments without /dev/ptmx skip live PTY assertions.
            return;
        }
        assert_eq!(open_a["ok"], json!(true), "open_a failed: {open_a}");

        let open_b = mgr.handle_op(
            "sess-b",
            &json!({ "op": "pty_open", "argv": ["/bin/sh", "-c", "echo B:$VAKHTA_TEST_ENV"], "rows": 30, "cols": 100 }),
            &[],
            &[("VAKHTA_TEST_ENV".to_string(), "beta-2".to_string())],
        );
        assert_eq!(open_b["ok"], json!(true), "open_b failed: {open_b}");
        assert_ne!(open_a["pty_id"], open_b["pty_id"]);

        let resize = mgr.handle_op(
            "sess-a",
            &json!({ "op": "pty_resize", "rows": 40, "cols": 120 }),
            &[],
            &[],
        );
        assert_eq!(resize["ok"], json!(true));
        assert_eq!(resize["rows"], json!(40));
        assert_eq!(resize["cols"], json!(120));

        let mut out_a = String::new();
        for _ in 0..10 {
            let r = mgr.handle_op(
                "sess-a",
                &json!({ "op": "pty_read", "timeout_ms": 150 }),
                &[],
                &[],
            );
            out_a.push_str(r["data"].as_str().unwrap_or(""));
            if out_a.contains("A:alpha-1") {
                break;
            }
        }
        assert!(
            out_a.contains("A:alpha-1"),
            "expected A:alpha-1, got {out_a:?}"
        );

        let w = mgr.handle_op(
            "sess-a",
            &json!({ "op": "pty_write", "data": "hello\n" }),
            &[],
            &[],
        );
        assert_eq!(w["ok"], json!(true));
        assert_eq!(w["written"], json!(6));

        for _ in 0..10 {
            let r = mgr.handle_op(
                "sess-a",
                &json!({ "op": "pty_read", "timeout_ms": 150 }),
                &[],
                &[],
            );
            out_a.push_str(r["data"].as_str().unwrap_or(""));
            if out_a.contains("GOT:hello") {
                break;
            }
        }
        assert!(
            out_a.contains("GOT:hello"),
            "expected GOT:hello, got {out_a:?}"
        );

        let mut out_b = String::new();
        for _ in 0..10 {
            let r = mgr.handle_op(
                "sess-b",
                &json!({ "op": "pty_read", "timeout_ms": 150 }),
                &[],
                &[],
            );
            out_b.push_str(r["data"].as_str().unwrap_or(""));
            if out_b.contains("B:beta-2") {
                break;
            }
        }
        assert!(
            out_b.contains("B:beta-2"),
            "expected B:beta-2, got {out_b:?}"
        );

        let close_a = mgr.handle_op("sess-a", &json!({ "op": "pty_close" }), &[], &[]);
        let close_b = mgr.handle_op("sess-b", &json!({ "op": "pty_close" }), &[], &[]);
        assert_eq!(close_a["ok"], json!(true));
        assert_eq!(close_b["ok"], json!(true));
    }

    #[test]
    fn pty_read_reports_natural_child_exit_code() {
        let mgr = PtyManager::new();
        let opened = mgr.handle_op(
            "sess-exit-7",
            &json!({ "op": "pty_open", "argv": ["/bin/sh", "-c", "exit 7"], "rows": 24, "cols": 80 }),
            &[],
            &[],
        );
        if opened["ok"] != json!(true)
            && opened["error"]
                .as_str()
                .is_some_and(|e| e.contains("posix_openpt"))
        {
            return;
        }
        assert_eq!(opened["ok"], json!(true), "open failed: {opened}");

        let mut last = Value::Null;
        for _ in 0..20 {
            last = mgr.handle_op(
                "sess-exit-7",
                &json!({ "op": "pty_read", "timeout_ms": 200 }),
                &[],
                &[],
            );
            if last["eof"] == json!(true) {
                break;
            }
        }
        assert_eq!(last["ok"], json!(true), "unexpected read: {last}");
        assert_eq!(last["eof"], json!(true), "expected eof=true: {last}");
        assert_eq!(last["exited"], json!(true), "expected exited=true: {last}");
        assert_eq!(
            last["exit_code"],
            json!(7),
            "expected exit_code=Some(7): {last}"
        );

        let _ = mgr.handle_op("sess-exit-7", &json!({ "op": "pty_close" }), &[], &[]);
    }

    #[test]
    fn pty_write_completes_immediately_while_pty_read_polls() {
        let mgr = Arc::new(PtyManager::new());
        let opened = mgr.handle_op(
            "sess-concurrent",
            &json!({ "op": "pty_open", "argv": ["/bin/sh", "-c", "read line; echo GOT:$line"], "rows": 24, "cols": 80 }),
            &[],
            &[],
        );
        if opened["ok"] != json!(true)
            && opened["error"]
                .as_str()
                .is_some_and(|e| e.contains("posix_openpt"))
        {
            return;
        }
        assert_eq!(opened["ok"], json!(true), "open failed: {opened}");

        // Start a blocking pty_read with a 2000ms poll timeout in a background thread.
        let mgr_reader = Arc::clone(&mgr);
        let reader_thread = std::thread::spawn(move || {
            mgr_reader.handle_op(
                "sess-concurrent",
                &json!({ "op": "pty_read", "timeout_ms": 2000 }),
                &[],
                &[],
            )
        });

        // Give the reader thread time to enter libc::poll().
        std::thread::sleep(Duration::from_millis(60));

        let start = Instant::now();
        let written = mgr.handle_op(
            "sess-concurrent",
            &json!({ "op": "pty_write", "data": "ping\n" }),
            &[],
            &[],
        );
        let elapsed = start.elapsed();
        assert_eq!(written["ok"], json!(true), "write failed: {written}");
        assert_eq!(written["written"], json!(5));
        assert!(
            elapsed < Duration::from_millis(200),
            "pty_write blocked for {elapsed:?} while pty_read was polling"
        );

        let first_read = reader_thread.join().expect("reader thread");
        let mut combined = first_read["data"].as_str().unwrap_or("").to_string();
        for _ in 0..10 {
            if combined.contains("GOT:ping") {
                break;
            }
            let r = mgr.handle_op(
                "sess-concurrent",
                &json!({ "op": "pty_read", "timeout_ms": 150 }),
                &[],
                &[],
            );
            combined.push_str(r["data"].as_str().unwrap_or(""));
        }
        assert!(
            combined.contains("GOT:ping"),
            "expected GOT:ping after concurrent write, got {combined:?}"
        );

        let _ = mgr.handle_op("sess-concurrent", &json!({ "op": "pty_close" }), &[], &[]);
    }
}
