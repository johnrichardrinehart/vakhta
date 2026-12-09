use std::collections::{BTreeMap, VecDeque};
use std::ffi::{CStr, CString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use vakhta_client::VakhtaClient;
use vakhta_core::now_ms;

const DEFAULT_COLS: u16 = 100;
const DEFAULT_ROWS: u16 = 30;
const MAX_SCROLLBACK_BYTES: usize = 32 * 1024;

/// Configuration for launching isolated in-VM sandboxed tabnet shells (`vakhta` on `PATH`).
#[derive(Debug, Clone)]
pub struct ShellSandboxConfig {
    pub shell_bin: PathBuf,
    pub shell_path: String,
    pub work_root: PathBuf,
    pub control_plane_url: String,
    pub tls_ca: Option<PathBuf>,
}

/// Grant + ephemeral mTLS credentials returned by `vakhtad` `POST /v1/tab-requests/{id}/credentials`.
#[derive(Debug, Clone, Deserialize)]
pub struct ShellGrantCredentials {
    pub request: ShellGrantView,
    pub spiffe_id: String,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub client_key_pem: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ShellGrantView {
    pub request_id: String,
    pub requester_name: String,
    pub sas_code: String,
    pub granted_permissions: Vec<String>,
    #[serde(default)]
    pub partial_grant_warning: Option<String>,
    #[serde(default)]
    pub granted_session_ids: Option<Vec<String>>,
    #[serde(default)]
    pub grant_expires_at_ms: Option<u64>,
    #[serde(default)]
    pub reconnect_grace_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ShellClientMsg {
    Input { data: String },
    Resize { cols: u16, rows: u16 },
    Ping,
}

struct PtyProcess {
    master_fd: RawFd,
    child_pid: libc::pid_t,
}

impl PtyProcess {
    fn write_all(&self, data: &[u8]) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < data.len() {
            let written = unsafe {
                libc::write(
                    self.master_fd,
                    data[offset..].as_ptr().cast(),
                    data.len() - offset,
                )
            };
            if written < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("PTY write failed: {err}"));
            }
            #[allow(clippy::cast_sign_loss)]
            {
                offset += written as usize;
            }
        }
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) {
        let ws = libc::winsize {
            ws_row: rows.clamp(4, 200),
            ws_col: cols.clamp(20, 400),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            let _ = libc::ioctl(self.master_fd, libc::TIOCSWINSZ, &ws);
        }
    }

    fn kill_and_close(&mut self) {
        if self.master_fd >= 0 {
            unsafe {
                libc::close(self.master_fd);
            }
            self.master_fd = -1;
        }
        if self.child_pid > 0 {
            unsafe {
                // Gracefully signal the session process group so interactive drivers (e.g. omp)
                // can flush checkpoints and release driver leases before SIGKILL.
                let _ = libc::kill(-self.child_pid, libc::SIGHUP);
                let _ = libc::kill(-self.child_pid, libc::SIGTERM);
                let mut status: libc::c_int = 0;
                let mut exited = false;
                for _ in 0..60 {
                    let res = libc::waitpid(self.child_pid, &mut status, libc::WNOHANG);
                    if res != 0 {
                        exited = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                if !exited {
                    let _ = libc::kill(-self.child_pid, libc::SIGKILL);
                    let _ = libc::kill(self.child_pid, libc::SIGKILL);
                    let _ = libc::waitpid(self.child_pid, &mut status, libc::WNOHANG);
                }
            }
            self.child_pid = -1;
        }
    }
}

impl Drop for PtyProcess {
    fn drop(&mut self) {
        self.kill_and_close();
    }
}

/// Live sandboxed PTY session attached to an approved ephemeral tab grant.
pub struct ManagedTabShell {
    pub request_id: String,
    pub grant_token: String,
    pub expires_at_ms: u64,
    pub reconnect_grace_secs: u64,
    sandbox_dir: PathBuf,
    pty: Mutex<Option<PtyProcess>>,
    output_tx: broadcast::Sender<Vec<u8>>,
    scrollback: Mutex<VecDeque<u8>>,
    closed: AtomicBool,
    active_conn_gen: AtomicU64,
}

impl ManagedTabShell {
    pub fn subscribe(&self) -> (Vec<u8>, broadcast::Receiver<Vec<u8>>, u64) {
        let gen_id = self.active_conn_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let rx = self.output_tx.subscribe();
        let history: Vec<u8> = self
            .scrollback
            .lock()
            .expect("scrollback poisoned")
            .iter()
            .copied()
            .collect();
        (history, rx, gen_id)
    }

    pub fn current_conn_gen(&self) -> u64 {
        self.active_conn_gen.load(Ordering::SeqCst)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn write_input(&self, data: &[u8]) -> Result<(), String> {
        let guard = self.pty.lock().expect("pty lock poisoned");
        let Some(ref proc) = *guard else {
            return Err("shell process already terminated".to_string());
        };
        proc.write_all(data)
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let guard = self.pty.lock().expect("pty lock poisoned");
        if let Some(ref proc) = *guard {
            proc.resize(cols, rows);
        }
    }

    fn append_scrollback(&self, bytes: &[u8]) {
        let mut sb = self.scrollback.lock().expect("scrollback poisoned");
        for &b in bytes {
            if sb.len() >= MAX_SCROLLBACK_BYTES {
                sb.pop_front();
            }
            sb.push_back(b);
        }
    }

    pub fn terminate(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(mut proc) = self.pty.lock().expect("pty lock poisoned").take() {
            proc.kill_and_close();
        }
        let _ = fs::remove_dir_all(&self.sandbox_dir);
    }
}

/// Manages all active in-VM sandboxed tabnet shell PTYs.
pub struct TabShellManager {
    config: ShellSandboxConfig,
    sessions: Mutex<BTreeMap<String, Arc<ManagedTabShell>>>,
}

impl TabShellManager {
    #[must_use]
    pub fn new(config: ShellSandboxConfig) -> Self {
        Self {
            config,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Spawn a new sandboxed shell PTY or reattach to an existing one still within grace/TTL.
    pub fn get_or_spawn(
        self: &Arc<Self>,
        creds: &ShellGrantCredentials,
        grant_token: &str,
        cols: u16,
        rows: u16,
        upstream: Option<VakhtaClient>,
    ) -> Result<Arc<ManagedTabShell>, String> {
        let req_id = &creds.request.request_id;
        {
            let mut guard = self.sessions.lock().expect("shell sessions poisoned");
            if let Some(existing) = guard.get(req_id) {
                if !existing.is_closed()
                    && existing.grant_token == grant_token
                    && now_ms() < existing.expires_at_ms
                {
                    existing.resize(cols, rows);
                    return Ok(Arc::clone(existing));
                }
                existing.terminate();
                guard.remove(req_id);
            }
        }

        let sandbox_dir = self.config.work_root.join(sanitize_id(req_id));
        let home_dir = sandbox_dir.join("home");
        let pki_dir = sandbox_dir.join("pki");
        fs::create_dir_all(&home_dir).map_err(|e| format!("create sandbox home: {e}"))?;
        fs::create_dir_all(&pki_dir).map_err(|e| format!("create sandbox pki: {e}"))?;
        let _ = fs::set_permissions(&sandbox_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&pki_dir, fs::Permissions::from_mode(0o700));

        let mut env_pairs: Vec<(String, String)> = vec![
            ("PATH".to_string(), self.config.shell_path.clone()),
            ("HOME".to_string(), home_dir.display().to_string()),
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("PS1".to_string(), "vakhta[tabnet]$ ".to_string()),
            ("NOSYSBASHRC".to_string(), "1".to_string()),
            (
                "VAKHTA_SERVER_URL".to_string(),
                self.config.control_plane_url.clone(),
            ),
            ("VAKHTA_TAB_GRANT_ID".to_string(), req_id.clone()),
            ("VAKHTA_AUTO_SESSION".to_string(), "1".to_string()),
        ];

        if let Some(ref ca_path) = self.config.tls_ca {
            env_pairs.push(("VAKHTA_TLS_CA".to_string(), ca_path.display().to_string()));
        }
        if let (Some(cert_pem), Some(key_pem)) = (&creds.client_cert_pem, &creds.client_key_pem) {
            let cert_path = pki_dir.join("client.pem");
            let key_path = pki_dir.join("client.key");
            fs::write(&cert_path, cert_pem).map_err(|e| format!("write ephemeral cert: {e}"))?;
            fs::write(&key_path, key_pem).map_err(|e| format!("write ephemeral key: {e}"))?;
            let _ = fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o600));
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
            env_pairs.push((
                "VAKHTA_TLS_CERT".to_string(),
                cert_path.display().to_string(),
            ));
            env_pairs.push(("VAKHTA_TLS_KEY".to_string(), key_path.display().to_string()));
        } else {
            env_pairs.push(("VAKHTA_SPIFFE_ID".to_string(), creds.spiffe_id.clone()));
        }

        let has_omp = self
            .config
            .shell_path
            .split(':')
            .any(|dir| !dir.is_empty() && Path::new(dir).join("omp").is_file());

        if has_omp {
            let omp_agent_dir = home_dir.join(".omp").join("agent");
            if fs::create_dir_all(&omp_agent_dir).is_ok() {
                let config_path = omp_agent_dir.join("config.yml");
                if !config_path.exists() {
                    let config_body = concat!(
                        "setupVersion: 99\n",
                        "startup:\n",
                        "  setupWizard: false\n",
                        "  checkUpdate: false\n",
                        "  changelogMode: never\n",
                        "enabledModels:\n",
                        "  - \"vakhta/*\"\n",
                    );
                    let _ = fs::write(&config_path, config_body);
                }
            }
        }

        let (master_fd, child_pid) = spawn_sandbox_pty(
            &self.config.shell_bin,
            &home_dir,
            &env_pairs,
            cols.max(20),
            rows.max(4),
        )?;

        let expires_at_ms = creds
            .request
            .grant_expires_at_ms
            .unwrap_or_else(|| now_ms().saturating_add(15 * 60 * 1000));
        let (output_tx, _) = broadcast::channel(256);
        let shell = Arc::new(ManagedTabShell {
            request_id: req_id.clone(),
            grant_token: grant_token.to_string(),
            expires_at_ms,
            reconnect_grace_secs: creds.request.reconnect_grace_secs,
            sandbox_dir,
            pty: Mutex::new(Some(PtyProcess {
                master_fd,
                child_pid,
            })),
            output_tx,
            scrollback: Mutex::new(VecDeque::with_capacity(4096)),
            closed: AtomicBool::new(false),
            active_conn_gen: AtomicU64::new(0),
        });

        let motd = build_shell_motd(&creds.request, &creds.spiffe_id, has_omp);
        shell.append_scrollback(motd.as_bytes());

        self.sessions
            .lock()
            .expect("shell sessions poisoned")
            .insert(req_id.clone(), Arc::clone(&shell));

        // Spawn dedicated blocking reader thread draining master_fd into broadcast + scrollback.
        let reader_shell = Arc::clone(&shell);
        let manager_for_reader = Arc::clone(self);
        let reader_req_id = req_id.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                if reader_shell.is_closed() {
                    break;
                }
                let n = unsafe { libc::read(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    #[allow(clippy::cast_sign_loss)]
                    let chunk = buf[..n as usize].to_vec();
                    reader_shell.append_scrollback(&chunk);
                    let _ = reader_shell.output_tx.send(chunk);
                } else if n == 0 {
                    break;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
            }
            reader_shell.terminate();
            manager_for_reader.remove(&reader_req_id);
        });

        // Hard TTL + revocation watchdog task.
        let watchdog_shell = Arc::clone(&shell);
        let manager_for_watchdog = Arc::clone(self);
        let watchdog_req_id = req_id.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                if watchdog_shell.is_closed() {
                    break;
                }
                if now_ms() >= watchdog_shell.expires_at_ms {
                    let msg = b"\r\n\x1b[33m[vakhta tabnet] ephemeral grant TTL expired; closing shell.\x1b[0m\r\n";
                    let _ = watchdog_shell.output_tx.send(msg.to_vec());
                    watchdog_shell.terminate();
                    manager_for_watchdog.remove(&watchdog_req_id);
                    break;
                }
                if let Some(ref client) = upstream {
                    if let Ok(resp) = client
                        .http()
                        .get(client.url(&format!("/v1/tab-requests/{watchdog_req_id}")))
                        .send()
                        .await
                    {
                        if let Ok(val) = resp.json::<serde_json::Value>().await {
                            let st = val["request"]["status"].as_str().unwrap_or("");
                            if st != "approved" {
                                let msg = format!(
                                    "\r\n\x1b[31m[vakhta tabnet] grant {st}; terminating shell.\x1b[0m\r\n"
                                );
                                let _ = watchdog_shell.output_tx.send(msg.into_bytes());
                                watchdog_shell.terminate();
                                manager_for_watchdog.remove(&watchdog_req_id);
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(shell)
    }

    /// Schedule delayed cleanup after an unexpected WebSocket drop unless the tab reconnects.
    pub fn schedule_grace_teardown(
        self: &Arc<Self>,
        shell: Arc<ManagedTabShell>,
        dropped_conn_gen: u64,
        upstream: Option<VakhtaClient>,
    ) {
        let grace_secs = shell.reconnect_grace_secs;
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            if grace_secs > 0 {
                tokio::time::sleep(Duration::from_secs(grace_secs)).await;
            }
            if shell.is_closed() || shell.current_conn_gen() != dropped_conn_gen {
                return;
            }
            shell.terminate();
            manager.remove(&shell.request_id);
            if let Some(client) = upstream {
                let _ = client
                    .http()
                    .post(client.url(&format!("/v1/tab-requests/{}/revoke", shell.request_id)))
                    .header("x-tab-grant-token", &shell.grant_token)
                    .json(&serde_json::json!({ "reason": "reconnect grace expired" }))
                    .send()
                    .await;
            }
        });
    }

    /// Immediately terminate a sandboxed shell by request ID.
    pub fn terminate_request(&self, request_id: &str) {
        if let Some(shell) = self
            .sessions
            .lock()
            .expect("shell sessions poisoned")
            .remove(request_id)
        {
            shell.terminate();
        }
    }

    fn remove(&self, request_id: &str) {
        let _ = self
            .sessions
            .lock()
            .expect("shell sessions poisoned")
            .remove(request_id);
    }
}

fn sanitize_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn build_shell_motd(view: &ShellGrantView, spiffe_id: &str, has_omp: bool) -> String {
    let scope = view
        .granted_session_ids
        .as_ref()
        .map_or_else(|| "all approver sessions".to_string(), |ids| ids.join(", "));
    let perms = view.granted_permissions.join(", ");
    let mut out = format!(
        "\x1b[1;36mvakhta tabnet sandbox shell\x1b[0m  grant={}  sas={}\r\n\
         \x1b[2mprincipal:\x1b[0m {spiffe_id}\r\n\
         \x1b[2mscope:\x1b[0m     {scope}  (reconnect grace: {}s)\r\n\
         \x1b[2mgrants:\x1b[0m    {perms}\r\n",
        view.request_id, view.sas_code, view.reconnect_grace_secs
    );
    if let Some(ref warn) = view.partial_grant_warning {
        out.push_str(&format!("\x1b[1;33mWARNING: {warn}\x1b[0m\r\n"));
    }
    let omp_prefix = if has_omp { "omp | " } else { "" };
    if view
        .granted_permissions
        .iter()
        .any(|p| p == "session:steer")
    {
        out.push_str(&format!(
            "\x1b[2mTry: {omp_prefix}vakhta sessions | vakhta steer <id> \"<prompt>\" | vakhta attach <id>\x1b[0m\r\n\r\n"
        ));
    } else {
        out.push_str(&format!(
            "\x1b[2mTry: {omp_prefix}vakhta sessions | vakhta runners | vakhta attach --read-only <id>\x1b[0m\r\n\r\n"
        ));
    }
    out
}

fn spawn_sandbox_pty(
    shell_bin: &Path,
    cwd: &Path,
    env_pairs: &[(String, String)],
    cols: u16,
    rows: u16,
) -> Result<(RawFd, libc::pid_t), String> {
    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_fd < 0 {
        return Err(format!(
            "posix_openpt failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::grantpt(master_fd) } != 0 || unsafe { libc::unlockpt(master_fd) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(format!("grantpt/unlockpt failed: {err}"));
    }
    let slave_ptr = unsafe { libc::ptsname(master_fd) };
    if slave_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(format!("ptsname failed: {err}"));
    }
    let slave_path = unsafe { CStr::from_ptr(slave_ptr) }.to_owned();

    let ws = libc::winsize {
        ws_row: rows.clamp(4, 200),
        ws_col: cols.clamp(20, 400),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
    }

    let c_shell = CString::new(shell_bin.as_os_str().as_bytes())
        .map_err(|_| "invalid shell path".to_string())?;
    let c_cwd =
        CString::new(cwd.as_os_str().as_bytes()).map_err(|_| "invalid cwd path".to_string())?;
    let is_bash = shell_bin
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "bash");
    let c_norc = CString::new("--norc").expect("norc");
    let c_noprofile = CString::new("--noprofile").expect("noprofile");
    let c_argv: Vec<*const libc::c_char> = if is_bash {
        vec![
            c_shell.as_ptr(),
            c_norc.as_ptr(),
            c_noprofile.as_ptr(),
            std::ptr::null(),
        ]
    } else {
        vec![c_shell.as_ptr(), std::ptr::null()]
    };
    let c_envs: Vec<CString> = env_pairs
        .iter()
        .filter_map(|(k, v)| CString::new(format!("{k}={v}")).ok())
        .collect();
    let mut c_envp: Vec<*const libc::c_char> = c_envs.iter().map(|s| s.as_ptr()).collect();
    c_envp.push(std::ptr::null());

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(format!("fork failed: {err}"));
    }
    if pid == 0 {
        unsafe {
            libc::close(master_fd);
            let _ = libc::setsid();
            let slave_fd = libc::open(slave_path.as_ptr(), libc::O_RDWR);
            if slave_fd < 0 {
                libc::_exit(126);
            }
            let _ = libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
            let _ = libc::dup2(slave_fd, 0);
            let _ = libc::dup2(slave_fd, 1);
            let _ = libc::dup2(slave_fd, 2);
            if slave_fd > 2 {
                libc::close(slave_fd);
            }
            let _ = libc::chdir(c_cwd.as_ptr());
            libc::execve(c_shell.as_ptr(), c_argv.as_ptr(), c_envp.as_ptr());
            libc::_exit(127);
        }
    }

    Ok((master_fd, pid))
}

#[must_use]
pub fn default_shell_cols() -> u16 {
    DEFAULT_COLS
}

#[must_use]
pub fn default_shell_rows() -> u16 {
    DEFAULT_ROWS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sandboxed_shell_spawns_runs_command_and_cleans_up_on_terminate() {
        let root = std::env::temp_dir().join(format!("vakhta-shell-test-{}", now_ms()));
        let cfg = ShellSandboxConfig {
            shell_bin: PathBuf::from("/bin/sh"),
            shell_path: std::env::var("PATH").unwrap_or_else(|_| "/bin:/usr/bin".to_string()),
            work_root: root.clone(),
            control_plane_url: "http://127.0.0.1:8443".to_string(),
            tls_ca: None,
        };
        let mgr = Arc::new(TabShellManager::new(cfg));
        let creds = ShellGrantCredentials {
            request: ShellGrantView {
                request_id: "tab-000099".to_string(),
                requester_name: "Tester".to_string(),
                sas_code: "K7M-9P2".to_string(),
                granted_permissions: vec!["session:list".to_string()],
                partial_grant_warning: Some(
                    "Partial grant: withheld session:terminate".to_string(),
                ),
                granted_session_ids: None,
                grant_expires_at_ms: Some(now_ms().saturating_add(60_000)),
                reconnect_grace_secs: 30,
            },
            spiffe_id: "spiffe://vakhta.internal/guest/tab-000099".to_string(),
            client_cert_pem: None,
            client_key_pem: None,
        };

        let shell = mgr
            .get_or_spawn(&creds, "tok-secret", 80, 24, None)
            .expect("spawn shell");
        let (history, mut rx, _gen) = shell.subscribe();
        let motd = String::from_utf8_lossy(&history);
        assert!(motd.contains("vakhta tabnet sandbox shell"));
        assert!(motd.contains("WARNING: Partial grant"));

        shell
            .write_input(b"echo SANDBOX_OK_$VAKHTA_TAB_GRANT_ID\n")
            .expect("write cmd");

        let mut seen = String::new();
        for _ in 0..20 {
            if let Ok(Ok(chunk)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
            {
                seen.push_str(&String::from_utf8_lossy(&chunk));
                if seen.contains("SANDBOX_OK_tab-000099") {
                    break;
                }
            }
        }
        assert!(
            seen.contains("SANDBOX_OK_tab-000099"),
            "expected shell output, got: {seen}"
        );

        let sandbox_dir = root.join("tab-000099");
        assert!(sandbox_dir.exists());
        mgr.terminate_request("tab-000099");
        assert!(
            !sandbox_dir.exists(),
            "sandbox dir must be wiped on terminate"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
