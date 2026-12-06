use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Args;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::Semaphore;
use vakhta_core::session::DeltaKind;

use crate::{CliError, VakhtaClient, get_raw_bytes_with_headers, send_json_request_with_headers};

const DEFAULT_DRIVER_SOCK: &str = "/run/vakhta/driver.sock";
const DRIVER_OP_TIMEOUT: Duration = Duration::from_secs(35);
const MAX_SUMMARY_CHARS: usize = 240;

#[derive(Debug, Args)]
pub(crate) struct RunnerArgs {
    /// Runner host identifier (defaults to /etc/hostname or HOSTNAME).
    #[arg(long)]
    pub(crate) host_id: Option<String>,

    /// Path to the local vakhta-driver Unix domain socket (default: /run/vakhta/driver.sock).
    #[arg(long, env = "VAKHTA_DRIVER_SOCK")]
    pub(crate) driver_sock: Option<PathBuf>,

    /// Agent command executed for steering turns.
    #[arg(long, env = "VAKHTA_AGENT_CMD", default_value = "psi")]
    pub(crate) agent_cmd: String,

    /// Optional model name passed to psi via --model.
    #[arg(long, env = "VAKHTA_AGENT_MODEL")]
    pub(crate) model: Option<String>,

    /// Optional thinking level passed to psi via --thinking.
    #[arg(long, env = "VAKHTA_AGENT_THINKING")]
    pub(crate) thinking: Option<String>,

    /// Directory where per-session JSONL checkpoints are stored (RAM tmpfs on edge hosts).
    #[arg(
        long,
        env = "VAKHTA_SESSION_DIR",
        default_value = "/run/vakhta/sessions"
    )]
    pub(crate) session_dir: PathBuf,

    /// Runner lease TTL in seconds.
    #[arg(long, default_value_t = 15)]
    pub(crate) lease_ttl_secs: u64,

    /// Maximum concurrent steering turns executed on this runner.
    #[arg(long, default_value_t = 4)]
    pub(crate) max_concurrency: usize,

    /// Long-poll timeout in milliseconds for POST /v1/runners/poll.
    #[arg(long, default_value_t = 10_000)]
    pub(crate) poll_timeout_ms: u64,

    /// Process at most one work item and exit.
    #[arg(long)]
    pub(crate) once: bool,
}

#[derive(Clone)]
struct RunnerConfig {
    host_id: String,
    driver_sock: PathBuf,
    agent_cmd: String,
    model: Option<String>,
    thinking: Option<String>,
    session_dir: PathBuf,
    lease_ttl_ms: u64,
    max_concurrency: usize,
    capabilities: Vec<String>,
}

struct ActiveSessionGuard {
    active: Arc<Mutex<BTreeSet<String>>>,
    session_id: String,
}

impl ActiveSessionGuard {
    fn acquire(active: Arc<Mutex<BTreeSet<String>>>, session_id: String) -> Self {
        if let Ok(mut guard) = active.lock() {
            guard.insert(session_id.clone());
        }
        Self { active, session_id }
    }
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            guard.remove(&self.session_id);
        }
    }
}

pub(crate) fn resolve_host_id(explicit: Option<String>) -> String {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(raw) = std::env::var("HOSTNAME") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown-host".to_string()
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

pub(crate) fn command_is_available(cmd: &str) -> bool {
    let Some(program) = cmd.split_whitespace().next() else {
        return false;
    };
    if program.contains('/') {
        return is_executable_file(Path::new(program));
    }
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| is_executable_file(&dir.join(program)))
}

pub(crate) fn detect_capabilities(driver_sock: &Path, agent_cmd: &str) -> Vec<String> {
    let mut caps = Vec::new();
    if driver_sock.exists() {
        caps.push("pty".to_string());
    }
    if command_is_available(agent_cmd) {
        caps.push("psi".to_string());
    }
    caps.push("shell".to_string());
    caps
}

pub(crate) fn is_psi_command(agent_cmd: &str) -> bool {
    let trimmed = agent_cmd.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return false;
    }
    matches!(
        Path::new(trimmed).file_name().and_then(|n| n.to_str()),
        Some("psi" | "psi-tui")
    )
}

pub(crate) fn session_jsonl_path(session_dir: &Path, session_id: &str) -> PathBuf {
    let safe_id: String = session_id
        .chars()
        .map(|ch| match ch {
            '/' | '\\' | '\0' => '_',
            _ => ch,
        })
        .collect();
    let safe_id = safe_id.trim_matches('.');
    let stem = if safe_id.is_empty() {
        "session"
    } else {
        safe_id
    };
    session_dir.join(format!("{stem}.jsonl"))
}

pub(crate) fn summarize_output(stdout: &str, stderr: &str, exit_code: i32) -> String {
    let primary = if stdout.lines().any(|l| !l.trim().is_empty()) {
        stdout
    } else {
        stderr
    };
    let mut parts = Vec::new();
    let mut total_chars = 0usize;
    for line in primary.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !parts.is_empty() {
            total_chars += 3;
        }
        parts.push(trimmed);
        total_chars += trimmed.chars().count();
        if total_chars > MAX_SUMMARY_CHARS {
            break;
        }
    }
    let joined = parts.join(" | ");
    if joined.is_empty() {
        return format!("agent exited with status {exit_code}");
    }
    if joined.chars().count() <= MAX_SUMMARY_CHARS {
        joined
    } else {
        let truncated: String = joined.chars().take(MAX_SUMMARY_CHARS - 3).collect();
        format!("{truncated}...")
    }
}

pub(crate) fn combine_artifact_text(stdout: &str, stderr: &str) -> Option<String> {
    let has_stdout = !stdout.trim().is_empty();
    let has_stderr = !stderr.trim().is_empty();
    match (has_stdout, has_stderr) {
        (false, false) => None,
        (true, false) => Some(stdout.to_string()),
        (false, true) => Some(stderr.to_string()),
        (true, true) => Some(format!("{stdout}\n--- stderr ---\n{stderr}")),
    }
}

async fn forward_driver_op(sock_path: &Path, request: &Value) -> Value {
    let result: Result<Value, String> = tokio::time::timeout(DRIVER_OP_TIMEOUT, async move {
        let stream = UnixStream::connect(sock_path)
            .await
            .map_err(|err| format!("connect {}: {err}", sock_path.display()))?;
        let (read_half, mut write_half) = stream.into_split();

        let mut payload =
            serde_json::to_string(request).map_err(|err| format!("serialize request: {err}"))?;
        payload.push('\n');
        write_half
            .write_all(payload.as_bytes())
            .await
            .map_err(|err| format!("write driver socket: {err}"))?;
        write_half
            .flush()
            .await
            .map_err(|err| format!("flush driver socket: {err}"))?;

        let mut reader = BufReader::new(read_half);
        let mut resp_line = String::new();
        let bytes = reader
            .read_line(&mut resp_line)
            .await
            .map_err(|err| format!("read driver socket: {err}"))?;
        if bytes == 0 {
            return Err("vakhta-driver returned EOF without a response".to_string());
        }
        serde_json::from_str::<Value>(&resp_line)
            .map_err(|err| format!("decode driver JSON reply: {err}"))
    })
    .await
    .map_err(|_| "vakhta-driver request timed out".to_string())
    .and_then(|inner| inner);

    match result {
        Ok(val) => val,
        Err(err) => json!({ "ok": false, "error": err }),
    }
}

async fn register_runner(
    client: &VakhtaClient,
    cfg: &RunnerConfig,
    auth_headers: &[(&'static str, String)],
) -> Result<(), CliError> {
    let _ = send_json_request_with_headers(
        client,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": cfg.host_id,
            "capabilities": cfg.capabilities,
            "lease_ttl_ms": cfg.lease_ttl_ms,
            "max_concurrency": cfg.max_concurrency,
        })),
        auth_headers,
    )
    .await?;
    Ok(())
}

async fn handle_pty_op(
    client: VakhtaClient,
    driver_sock: PathBuf,
    auth_headers: Vec<(&'static str, String)>,
    work: Value,
) -> Result<(), CliError> {
    let Some(op_id) = work["op_id"].as_str() else {
        return Err(CliError::InvalidArg(
            "pty_op work item missing op_id".into(),
        ));
    };
    let request = &work["request"];
    let reply = forward_driver_op(&driver_sock, request).await;
    let _ = send_json_request_with_headers(
        &client,
        Method::POST,
        &format!("/v1/runners/pty-result/{op_id}"),
        Some(reply),
        &auth_headers,
    )
    .await?;
    Ok(())
}

async fn handle_steer(
    client: VakhtaClient,
    cfg: RunnerConfig,
    auth_headers: Vec<(&'static str, String)>,
    active: Arc<Mutex<BTreeSet<String>>>,
    work: Value,
) -> Result<(), CliError> {
    let Some(session_id) = work["session_id"].as_str().map(ToString::to_string) else {
        return Err(CliError::InvalidArg(
            "steer work item missing session_id".into(),
        ));
    };
    let epoch = work["epoch"].as_u64().unwrap_or(1);
    let request_id = work["request_id"].as_str().unwrap_or("").to_string();
    let prompt = work["prompt"].as_str().unwrap_or("").to_string();
    let checkpoint_cas_digest = work
        .get("checkpoint_cas_digest")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string);

    let _active_guard = ActiveSessionGuard::acquire(active, session_id.clone());

    tokio::fs::create_dir_all(&cfg.session_dir).await?;
    let jsonl_path = session_jsonl_path(&cfg.session_dir, &session_id);

    if let Some(ref digest) = checkpoint_cas_digest {
        if !jsonl_path.exists() {
            match get_raw_bytes_with_headers(&client, &format!("/v1/cas/{digest}"), &auth_headers)
                .await
            {
                Ok(bytes) => {
                    tokio::fs::write(&jsonl_path, &bytes).await?;
                }
                Err(err) => {
                    eprintln!(
                        "vakhta-runner: failed to hydrate checkpoint {digest} for {session_id}: {err}"
                    );
                }
            }
        }
    }

    let mut cmd = if is_psi_command(&cfg.agent_cmd) {
        let mut c = Command::new(&cfg.agent_cmd);
        c.arg(format!("--agent={prompt}"))
            .arg(format!("--session={}", jsonl_path.display()));
        if let Some(ref model) = cfg.model {
            c.arg(format!("--model={model}"));
        }
        if let Some(ref thinking) = cfg.thinking {
            c.arg(format!("--thinking={thinking}"));
        }
        c
    } else {
        let mut c = Command::new("/bin/sh");
        c.arg("-c")
            .arg(&cfg.agent_cmd)
            .env("VAKHTA_PROMPT", &prompt)
            .env("VAKHTA_SESSION_ID", &session_id)
            .env("VAKHTA_SESSION_FILE", &jsonl_path);
        c
    };

    let (stdout_str, stderr_str, exit_code) = match cmd.output().await {
        Ok(output) => (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.code().unwrap_or(-1),
        ),
        Err(err) => (
            String::new(),
            format!("failed to spawn agent command '{}': {err}", cfg.agent_cmd),
            -1,
        ),
    };

    let summary = summarize_output(&stdout_str, &stderr_str, exit_code);
    let artifact_text = combine_artifact_text(&stdout_str, &stderr_str);
    let checkpoint_text = match tokio::fs::read_to_string(&jsonl_path).await {
        Ok(text) if !text.is_empty() => Some(text),
        _ => None,
    };

    let _ = send_json_request_with_headers(
        &client,
        Method::POST,
        &format!("/v1/sessions/{session_id}/deltas"),
        Some(json!({
            "epoch": epoch,
            "kind": DeltaKind::TurnDigest,
            "summary": summary,
            "artifact_text": artifact_text,
            "checkpoint_text": checkpoint_text,
            "payload": {
                "host_id": cfg.host_id,
                "request_id": request_id,
                "exit_code": exit_code,
                "agent_cmd": cfg.agent_cmd,
            },
        })),
        &auth_headers,
    )
    .await?;

    Ok(())
}

pub(crate) async fn run_runner(
    client: &VakhtaClient,
    args: RunnerArgs,
    auth_headers: &[(&'static str, String)],
) -> Result<(), CliError> {
    let host_id = resolve_host_id(args.host_id);
    let driver_sock = args
        .driver_sock
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DRIVER_SOCK));
    let capabilities = detect_capabilities(&driver_sock, &args.agent_cmd);
    let lease_ttl_secs = args.lease_ttl_secs.max(3);
    let max_concurrency = args.max_concurrency.max(1);

    let cfg = RunnerConfig {
        host_id,
        driver_sock,
        agent_cmd: args.agent_cmd,
        model: args.model,
        thinking: args.thinking,
        session_dir: args.session_dir,
        lease_ttl_ms: lease_ttl_secs.saturating_mul(1_000),
        max_concurrency,
        capabilities,
    };

    register_runner(client, &cfg, auth_headers).await?;
    eprintln!(
        "vakhta-runner: registered host_id={} capabilities={:?} max_concurrency={}",
        cfg.host_id, cfg.capabilities, cfg.max_concurrency
    );

    let active_sessions: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let heartbeat_interval = Duration::from_secs((lease_ttl_secs / 3).max(1));

    let hb_client = client.clone();
    let hb_host_id = cfg.host_id.clone();
    let hb_headers = auth_headers.to_vec();
    let hb_active = Arc::clone(&active_sessions);
    let heartbeat_task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(heartbeat_interval).await;
            let sessions: Vec<String> = hb_active
                .lock()
                .map(|guard| guard.iter().cloned().collect())
                .unwrap_or_default();
            if let Err(err) = send_json_request_with_headers(
                &hb_client,
                Method::POST,
                "/v1/runners/heartbeat",
                Some(json!({
                    "host_id": hb_host_id,
                    "active_sessions": sessions,
                })),
                &hb_headers,
            )
            .await
            {
                eprintln!("vakhta-runner: heartbeat failed: {err}");
            }
        }
    });

    let steer_semaphore = Arc::new(Semaphore::new(cfg.max_concurrency));
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let loop_result: Result<(), CliError> = loop {
        let poll_future = send_json_request_with_headers(
            client,
            Method::POST,
            "/v1/runners/poll",
            Some(json!({
                "host_id": cfg.host_id,
                "timeout_ms": args.poll_timeout_ms,
            })),
            auth_headers,
        );

        let poll_resp = tokio::select! {
            res = poll_future => res,
            _ = tokio::signal::ctrl_c() => {
                eprintln!("vakhta-runner: received SIGINT, shutting down");
                break Ok(());
            }
            _ = async {
                if let Some(ref mut sig) = sigterm {
                    sig.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                eprintln!("vakhta-runner: received SIGTERM, shutting down");
                break Ok(());
            }
        };

        let resp = match poll_resp {
            Ok(val) => val,
            Err(CliError::Server { status: 404, .. }) => {
                if args.once {
                    break Err(CliError::Server {
                        status: 404,
                        body: "runner lease not found".to_string(),
                    });
                }
                eprintln!("vakhta-runner: lease expired on control plane, re-registering");
                if let Err(reg_err) = register_runner(client, &cfg, auth_headers).await {
                    eprintln!("vakhta-runner: re-registration failed: {reg_err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
            Err(err) => {
                if args.once {
                    break Err(err);
                }
                eprintln!("vakhta-runner: poll failed: {err}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };

        let Some(work) = resp.get("work").filter(|w| !w.is_null()).cloned() else {
            continue;
        };

        let kind = work["kind"].as_str().unwrap_or("");
        match kind {
            "pty_op" => {
                if args.once {
                    break handle_pty_op(
                        client.clone(),
                        cfg.driver_sock.clone(),
                        auth_headers.to_vec(),
                        work,
                    )
                    .await;
                }
                let task_client = client.clone();
                let task_sock = cfg.driver_sock.clone();
                let task_headers = auth_headers.to_vec();
                tokio::spawn(async move {
                    if let Err(err) =
                        handle_pty_op(task_client, task_sock, task_headers, work).await
                    {
                        eprintln!("vakhta-runner: pty_op failed: {err}");
                    }
                });
            }
            "steer" => {
                if args.once {
                    break handle_steer(
                        client.clone(),
                        cfg.clone(),
                        auth_headers.to_vec(),
                        Arc::clone(&active_sessions),
                        work,
                    )
                    .await;
                }
                let Ok(permit) = Arc::clone(&steer_semaphore).acquire_owned().await else {
                    break Ok(());
                };
                let task_client = client.clone();
                let task_cfg = cfg.clone();
                let task_headers = auth_headers.to_vec();
                let task_active = Arc::clone(&active_sessions);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) =
                        handle_steer(task_client, task_cfg, task_headers, task_active, work).await
                    {
                        eprintln!("vakhta-runner: steer failed: {err}");
                    }
                });
            }
            other => {
                eprintln!("vakhta-runner: ignoring unknown work kind '{other}'");
                if args.once {
                    break Ok(());
                }
            }
        }
    };

    heartbeat_task.abort();
    loop_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_psi_and_shell_agent_commands() {
        assert!(is_psi_command("psi"));
        assert!(is_psi_command("psi-tui"));
        assert!(is_psi_command("/usr/local/bin/psi"));
        assert!(is_psi_command("/nix/store/abc-psi/bin/psi-tui"));
        assert!(!is_psi_command("echo hello"));
        assert!(!is_psi_command("/bin/sh -c true"));
        assert!(!is_psi_command(""));
    }

    #[test]
    fn builds_safe_session_jsonl_paths() {
        let dir = Path::new("/run/vakhta/sessions");
        assert_eq!(
            session_jsonl_path(dir, "sess-001"),
            PathBuf::from("/run/vakhta/sessions/sess-001.jsonl")
        );
        assert_eq!(
            session_jsonl_path(dir, "../escape/sess"),
            PathBuf::from("/run/vakhta/sessions/_escape_sess.jsonl")
        );
    }

    #[test]
    fn summarizes_and_truncates_agent_output() {
        assert_eq!(
            summarize_output("\n  line one \n\n  line two\n", "", 0),
            "line one | line two"
        );
        assert_eq!(
            summarize_output("", "stderr error line\n", 1),
            "stderr error line"
        );
        assert_eq!(summarize_output("", "", 2), "agent exited with status 2");

        let long = "x".repeat(300);
        let summary = summarize_output(&long, "", 0);
        assert_eq!(summary.chars().count(), MAX_SUMMARY_CHARS);
        assert!(summary.ends_with("..."));
    }

    #[test]
    fn detects_shell_capability_always() {
        let caps = detect_capabilities(Path::new("/nonexistent/vakhta-driver.sock"), "no-such-bin");
        assert_eq!(caps, vec!["shell".to_string()]);
    }

    #[tokio::test]
    async fn forward_driver_op_proxies_ndjson_and_handles_missing_socket() {
        let missing = PathBuf::from("/tmp/vakhta-nonexistent-driver-test.sock");
        let err_reply = forward_driver_op(&missing, &json!({ "op": "ping" })).await;
        assert_eq!(err_reply["ok"], json!(false));
        assert!(err_reply["error"].as_str().is_some());

        let sock_path = std::env::temp_dir().join(format!(
            "vakhta-runner-ndjson-test-{}.sock",
            std::process::id()
        ));
        let _ = fs::remove_file(&sock_path);
        let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind test unix socket");

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("read line");
            assert!(n > 0);
            let req: Value = serde_json::from_str(&line).expect("decode req");
            assert_eq!(req["op"], json!("pty_write"));
            write_half
                .write_all(b"{\"ok\":true,\"written\":5}\n")
                .await
                .expect("write reply");
            write_half.flush().await.expect("flush reply");
        });

        let reply =
            forward_driver_op(&sock_path, &json!({ "op": "pty_write", "data": "hello" })).await;
        server_task.await.expect("server join");
        let _ = fs::remove_file(&sock_path);

        assert_eq!(reply, json!({ "ok": true, "written": 5 }));
    }
}
