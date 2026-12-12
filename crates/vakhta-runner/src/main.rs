mod cert_renew;
mod mcp;
mod netns;
mod pty;
mod repo_shim;
mod stream;
mod worker;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use clap::Parser;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{Semaphore, mpsc};
use vakhta_client::{
    CliError, ClientConnectionConfig, LlmLoopbackShim, ModelRecommendation, VakhtaClient,
    build_auth_headers, fetch_public_routes, format_routes_summary, get_raw_bytes_with_headers,
    post_raw_bytes_with_headers, send_json_request_with_headers,
};
use vakhta_core::session::{DeltaKind, StreamChunkKind};

use crate::mcp::{ExternalMcpServerSpec, HostMcpRouter};
use crate::pty::PtyManager;
use crate::repo_shim::{RunnerToolShim, dispatch_session_question};
use crate::stream::{
    NdjsonTailer, TurnStreamPublisher, ensure_psi_stream_extension, turn_stream_path,
};
use crate::worker::{SessionWorkerPool, extract_trailing_question};

const MAX_SUMMARY_CHARS: usize = 240;

#[derive(Debug, Parser)]
#[command(
    name = "vakhta-runner",
    about = "Execution runner daemon for the vakhta control plane"
)]
struct RunnerCli {
    /// Base HTTP or HTTPS URL of the vakhta control plane.
    #[arg(
        long,
        env = "VAKHTA_SERVER_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    server: String,

    /// Path to a PEM CA certificate bundle trusted for HTTPS connections.
    #[arg(long, env = "VAKHTA_TLS_CA")]
    tls_ca: Option<PathBuf>,

    /// Path to a PEM client certificate chain presented for mTLS authentication.
    #[arg(long, env = "VAKHTA_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Path to a PEM client private key paired with `--tls-cert`.
    #[arg(long, env = "VAKHTA_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// Optional SPIFFE identity URI attached via `X-SPIFFE-ID`.
    #[arg(long, env = "VAKHTA_SPIFFE_ID")]
    spiffe_id: Option<String>,

    /// Optional short-lived step-up grant token attached via `X-Step-Up-Token`.
    #[arg(long, env = "VAKHTA_STEP_UP_TOKEN")]
    step_up_token: Option<String>,

    /// Runner host identifier (defaults to /etc/hostname or HOSTNAME).
    #[arg(long)]
    host_id: Option<String>,

    /// Agent command executed for headless steering turns.
    #[arg(long, env = "VAKHTA_AGENT_CMD", default_value = "psi")]
    agent_cmd: String,

    /// Optional model name passed to psi via --model.
    #[arg(long, env = "VAKHTA_AGENT_MODEL")]
    model: Option<String>,

    /// Optional thinking level passed to psi via --thinking.
    #[arg(long, env = "VAKHTA_AGENT_THINKING")]
    thinking: Option<String>,

    /// Directory where per-session JSONL checkpoints are stored (RAM tmpfs on edge hosts).
    #[arg(
        long,
        env = "VAKHTA_SESSION_DIR",
        default_value = "/run/vakhta/sessions"
    )]
    session_dir: PathBuf,

    /// Runner lease TTL in seconds.
    #[arg(long, default_value_t = 15)]
    lease_ttl_secs: u64,

    /// Maximum concurrent steering turns executed on this runner.
    #[arg(long, default_value_t = 4)]
    max_concurrency: usize,

    /// Long-poll timeout in milliseconds for POST /v1/runners/poll.
    #[arg(long, default_value_t = 10_000)]
    poll_timeout_ms: u64,

    /// Process at most one work item and exit.
    #[arg(long)]
    once: bool,

    /// Disable the local loopback LLM proxy shim even when vakhtad advertises routes.
    #[arg(long, env = "VAKHTA_NO_LLM_PROXY")]
    no_llm_proxy: bool,

    /// Fail fast on startup if vakhtad advertises no brokered LLM routes.
    #[arg(
        long,
        env = "VAKHTA_REQUIRE_LLM_PROXY",
        conflicts_with = "no_llm_proxy"
    )]
    require_llm_proxy: bool,

    /// Idle timeout in seconds before a persistent per-session psi worker is reaped (0 disables eviction).
    #[arg(long, env = "VAKHTA_WORKER_IDLE_TTL_SECS", default_value_t = 600)]
    worker_idle_ttl_secs: u64,

    /// Spawn a fresh one-shot psi process per turn instead of keeping a persistent worker per session.
    #[arg(long, env = "VAKHTA_ONESHOT_PSI")]
    oneshot_psi: bool,

    /// Optional external stdio MCP server to aggregate on this runner (`NAME=COMMAND`).
    #[arg(long = "mcp-server", value_name = "NAME=COMMAND")]
    mcp_servers: Vec<String>,

    /// Enable periodic automatic mTLS client certificate renewal via `POST /v1/runners/renew-cert`.
    #[arg(long, env = "VAKHTA_AUTO_RENEW_CERT")]
    auto_renew_cert: bool,

    /// Renew certificate when remaining lifetime falls below this many seconds (0 = 1/3 of cert TTL).
    #[arg(long, env = "VAKHTA_CERT_RENEW_BEFORE_SECS")]
    renew_before_secs: Option<u64>,

    /// Interval in seconds between certificate expiry checks when `--auto-renew-cert` is enabled.
    #[arg(long, env = "VAKHTA_CERT_CHECK_INTERVAL_SECS", default_value_t = 3_600)]
    cert_check_interval_secs: u64,

    /// Optional mount point (for example `/state`) temporarily remounted rw/ro during atomic cert persistence.
    #[arg(long, env = "VAKHTA_CERT_REMOUNT_DIR")]
    cert_remount_dir: Option<PathBuf>,

    /// Renew the runner mTLS certificate immediately via `POST /v1/runners/renew-cert`, persist atomically, and exit.
    #[arg(long)]
    renew_cert_now: bool,
}

#[derive(Clone)]
struct RunnerConfig {
    host_id: String,
    agent_cmd: String,
    model: Option<String>,
    thinking: Option<String>,
    session_dir: PathBuf,
    lease_ttl_ms: u64,
    max_concurrency: usize,
    capabilities: Vec<String>,
    llm_shim: Option<Arc<LlmLoopbackShim>>,
    tool_shim: Arc<RunnerToolShim>,
    pty_manager: Arc<PtyManager>,
    mcp_router: HostMcpRouter,
    worker_pool: SessionWorkerPool,
    oneshot_psi: bool,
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

fn resolve_host_id(explicit: Option<String>) -> String {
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

fn command_is_available(cmd: &str) -> bool {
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

fn detect_capabilities(agent_cmd: &str) -> Vec<String> {
    // Built-in Rust multi-session PTY manager and host MCP router are always available.
    let mut caps = vec!["pty".to_string(), "mcp".to_string()];
    if !is_psi_command(agent_cmd) || command_is_available(agent_cmd) {
        caps.push("steer".to_string());
    }
    caps
}

fn is_psi_command(agent_cmd: &str) -> bool {
    let trimmed = agent_cmd.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return false;
    }
    Path::new(trimmed)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "psi")
}

fn session_jsonl_path(session_dir: &Path, session_id: &str) -> PathBuf {
    let safe_id: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = if safe_id.is_empty() {
        "session".to_string()
    } else {
        safe_id
    };
    session_dir.join(format!("{stem}.jsonl"))
}

fn summarize_output(stdout: &str, stderr: &str, exit_code: i32) -> String {
    let primary = if stdout.lines().any(|l| !l.trim().is_empty()) {
        stdout
    } else {
        stderr
    };
    let mut parts = Vec::new();
    let mut total_len = 0usize;
    for line in primary.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !parts.is_empty() {
            total_len += 1;
        }
        parts.push(trimmed);
        total_len += trimmed.len();
        if total_len >= MAX_SUMMARY_CHARS {
            break;
        }
    }
    let joined = parts.join(" ");
    if joined.is_empty() {
        return format!("turn completed (exit={exit_code})");
    }
    let mut summary: String = joined.chars().take(MAX_SUMMARY_CHARS).collect();
    if joined.chars().count() > MAX_SUMMARY_CHARS {
        summary.push('…');
    }
    summary
}

fn combine_artifact_text(stdout: &str, stderr: &str) -> String {
    let has_stdout = !stdout.trim().is_empty();
    let has_stderr = !stderr.trim().is_empty();
    match (has_stdout, has_stderr) {
        (true, false) => stdout.to_string(),
        (false, true) => format!("[stderr]\n{stderr}"),
        (true, true) => format!("{stdout}\n\n[stderr]\n{stderr}"),
        (false, false) => "(no output)\n".to_string(),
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
    cfg: RunnerConfig,
    auth_headers: Vec<(&'static str, String)>,
    work: Value,
) -> Result<(), CliError> {
    let Some(op_id) = work["op_id"].as_str().map(ToString::to_string) else {
        return Err(CliError::InvalidArg(
            "pty_op work item missing op_id".into(),
        ));
    };
    let session_id = work["session_id"].as_str().unwrap_or("default").to_string();
    let request = work["request"].clone();

    let reply = if request["op"].as_str() == Some("mcp") {
        let rpc = request.get("rpc").cloned().unwrap_or(Value::Null);
        let response = cfg
            .mcp_router
            .handle_jsonrpc(&rpc, Some((&client, auth_headers.as_slice())))
            .await;
        json!({ "ok": true, "rpc": response })
    } else {
        let (env_removals, extra_envs) = if request["op"].as_str() == Some("pty_open") {
            let (removals, mut envs) = if let Some(ref shim) = cfg.llm_shim {
                let _ = shim.refresh_routes().await;
                (
                    shim.env_removals(),
                    shim.local_env_for_session(&session_id, None),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            envs.extend(cfg.tool_shim.local_env_for_session(&session_id));
            (removals, envs)
        } else {
            (Vec::new(), Vec::new())
        };

        let pty_mgr = Arc::clone(&cfg.pty_manager);
        tokio::task::spawn_blocking(move || {
            pty_mgr.handle_op(&session_id, &request, &env_removals, &extra_envs)
        })
        .await
        .unwrap_or_else(
            |err| json!({ "ok": false, "error": format!("pty worker panicked: {err}") }),
        )
    };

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedTurnModel<'a> {
    model: Option<&'a str>,
    thinking: Option<&'a str>,
    max_tokens: Option<u32>,
    tier: Option<&'a str>,
}

fn parse_recommended_model(work: &Value) -> Option<ModelRecommendation> {
    work.get("recommended_model")
        .filter(|v| !v.is_null())
        .and_then(
            |v| match serde_json::from_value::<ModelRecommendation>(v.clone()) {
                Ok(rec) => Some(rec),
                Err(err) => {
                    eprintln!("vakhta-runner: ignoring malformed recommended_model: {err}");
                    None
                }
            },
        )
}

fn resolve_turn_model_settings<'a>(
    cli_model: Option<&'a str>,
    cli_thinking: Option<&'a str>,
    rec: Option<&'a ModelRecommendation>,
) -> ResolvedTurnModel<'a> {
    let model = cli_model.or_else(|| rec.map(|r| r.model.as_str()));
    let thinking = cli_thinking.or_else(|| rec.and_then(|r| r.thinking.as_deref()));
    let max_tokens = rec.and_then(|r| r.max_tokens);
    let tier = rec.map(|r| r.tier.as_str());
    ResolvedTurnModel {
        model,
        thinking,
        max_tokens,
        tier,
    }
}

fn build_psi_args(
    prompt: &str,
    jsonl_path: &Path,
    resolved: &ResolvedTurnModel<'_>,
) -> Vec<String> {
    let mut args = vec![
        format!("--agent={prompt}"),
        format!("--session={}", jsonl_path.display()),
    ];
    if let Some(model) = resolved.model {
        args.push(format!("--model={model}"));
    }
    if let Some(thinking) = resolved.thinking {
        args.push(format!("--thinking={thinking}"));
    }
    if let Some(max_tokens) = resolved.max_tokens {
        args.push(format!("--max-tokens={max_tokens}"));
    }
    args
}

fn build_turn_digest_payload(
    host_id: &str,
    request_id: &str,
    exit_code: i32,
    agent_cmd: &str,
    resolved: &ResolvedTurnModel<'_>,
) -> Value {
    let mut payload = json!({
        "host_id": host_id,
        "request_id": request_id,
        "exit_code": exit_code,
        "agent_cmd": agent_cmd,
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(model) = resolved.model {
            obj.insert("model".to_string(), json!(model));
        }
        if let Some(tier) = resolved.tier {
            obj.insert("tier".to_string(), json!(tier));
        }
    }
    payload
}

async fn init_llm_shim(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    no_llm_proxy: bool,
    require_llm_proxy: bool,
) -> Result<Option<Arc<LlmLoopbackShim>>, CliError> {
    if no_llm_proxy {
        return Ok(None);
    }
    match fetch_public_routes(client, auth_headers).await {
        Ok(Some(routes)) => {
            if routes.is_empty() && require_llm_proxy {
                return Err(CliError::InvalidArg(
                    "control plane advertised no brokered LLM routes (--require-llm-proxy)"
                        .to_string(),
                ));
            }
            let shim =
                LlmLoopbackShim::start(client.clone(), auth_headers.to_vec(), routes).await?;
            let live_routes = shim.routes();
            let summary = if live_routes.is_empty() {
                "none yet — awaiting `vakhta login`".to_string()
            } else {
                format_routes_summary(&live_routes)
            };
            eprintln!(
                "vakhta-runner: llm loopback shim listening on 127.0.0.1:{} routes=[{summary}]",
                shim.port(),
            );
            Ok(Some(Arc::new(shim)))
        }
        Ok(None) => {
            if require_llm_proxy {
                return Err(CliError::InvalidArg(
                    "control plane advertised no brokered LLM routes (--require-llm-proxy)"
                        .to_string(),
                ));
            }
            Ok(None)
        }
        Err(err) => {
            if require_llm_proxy {
                return Err(err);
            }
            eprintln!(
                "vakhta-runner: failed to query /v1/llm/routes ({err}); continuing with local device auth"
            );
            Ok(None)
        }
    }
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
    let recommended_model = parse_recommended_model(&work);
    let resolved_model = resolve_turn_model_settings(
        cfg.model.as_deref(),
        cfg.thinking.as_deref(),
        recommended_model.as_ref(),
    );

    let _active_guard = ActiveSessionGuard::acquire(active, session_id.clone());

    tokio::fs::create_dir_all(&cfg.session_dir).await?;
    let jsonl_path = session_jsonl_path(&cfg.session_dir, &session_id);

    let evicted_stale_epoch = cfg
        .worker_pool
        .evict_if_epoch_mismatch(&session_id, epoch)
        .await;

    const MAX_HYDRATED_BLOB_BYTES: usize = 10 * 1024 * 1024;

    /// Hydrate canonical `blob:sha256:<64-hex>` image blocks in a JSONL checkpoint into inline base64
    /// so `psi` can read multimodal images pasted from `omp` or other CAS-backed harnesses.
    async fn hydrate_checkpoint_blobs(
        client: &VakhtaClient,
        auth_headers: &[(&str, String)],
        raw_jsonl: &str,
    ) -> String {
        if !raw_jsonl.contains("blob:sha256:") {
            return raw_jsonl.to_string();
        }
        let mut cache: std::collections::HashMap<String, Option<String>> =
            std::collections::HashMap::new();
        let mut out_lines = Vec::new();
        for line in raw_jsonl.lines() {
            if !line.contains("blob:sha256:") {
                out_lines.push(line.to_string());
                continue;
            }
            let Ok(mut val) = serde_json::from_str::<Value>(line) else {
                out_lines.push(line.to_string());
                continue;
            };
            let mut digests = Vec::new();
            collect_blob_refs(&val, &mut digests);
            for d in digests {
                if let std::collections::hash_map::Entry::Vacant(e) = cache.entry(d) {
                    let digest = e.key();
                    let fetched = get_raw_bytes_with_headers(
                        client,
                        &format!("/v1/cas/{digest}"),
                        auth_headers,
                    )
                    .await
                    .ok()
                    .filter(|bytes| bytes.len() <= MAX_HYDRATED_BLOB_BYTES)
                    .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes));
                    e.insert(fetched);
                }
            }
            if replace_blob_refs_with_base64(&mut val, &cache) {
                out_lines.push(serde_json::to_string(&val).unwrap_or_else(|_| line.to_string()));
            } else {
                out_lines.push(line.to_string());
            }
        }
        let mut joined = out_lines.join("\n");
        if raw_jsonl.ends_with('\n') {
            joined.push('\n');
        }
        joined
    }

    /// Externalize inline base64 image blocks in a JSONL checkpoint into `/v1/cas` and replace them
    /// with canonical `blob:sha256:<64-hex>` references before uploading to `vakhtad`.
    async fn externalize_checkpoint_blobs(
        client: &VakhtaClient,
        auth_headers: &[(&str, String)],
        raw_jsonl: &str,
    ) -> String {
        if !raw_jsonl.contains("\"image\"") {
            return raw_jsonl.to_string();
        }
        let mut out_lines = Vec::new();
        for line in raw_jsonl.lines() {
            if !line.contains("\"image\"") {
                out_lines.push(line.to_string());
                continue;
            }
            let Ok(mut val) = serde_json::from_str::<Value>(line) else {
                out_lines.push(line.to_string());
                continue;
            };
            let mut inline_blobs: Vec<String> = Vec::new();
            collect_inline_image_base64(&val, &mut inline_blobs);
            if inline_blobs.is_empty() {
                out_lines.push(line.to_string());
                continue;
            }
            let mut uploaded: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            for b64 in inline_blobs {
                if uploaded.contains_key(&b64) {
                    continue;
                }
                if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                    if let Ok(resp) = post_raw_bytes_with_headers(
                        client,
                        "/v1/cas",
                        "application/octet-stream",
                        raw,
                        auth_headers,
                    )
                    .await
                    {
                        if let Some(blob_ref) = resp.get("blob_ref").and_then(Value::as_str) {
                            uploaded.insert(b64, blob_ref.to_string());
                        }
                    }
                }
            }
            if replace_inline_base64_with_blob_refs(&mut val, &uploaded) {
                out_lines.push(serde_json::to_string(&val).unwrap_or_else(|_| line.to_string()));
            } else {
                out_lines.push(line.to_string());
            }
        }
        let mut joined = out_lines.join("\n");
        if raw_jsonl.ends_with('\n') {
            joined.push('\n');
        }
        joined
    }

    fn collect_blob_refs(val: &Value, out: &mut Vec<String>) {
        match val {
            Value::Array(arr) => {
                for item in arr {
                    collect_blob_refs(item, out);
                }
            }
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("image") {
                    if let Some(data) = map.get("data").and_then(Value::as_str) {
                        if let Some(hex) = data.strip_prefix("blob:sha256:") {
                            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                                out.push(hex.to_ascii_lowercase());
                            }
                        }
                    }
                }
                for child in map.values() {
                    collect_blob_refs(child, out);
                }
            }
            _ => {}
        }
    }

    fn replace_blob_refs_with_base64(
        val: &mut Value,
        cache: &std::collections::HashMap<String, Option<String>>,
    ) -> bool {
        let mut changed = false;
        match val {
            Value::Array(arr) => {
                for item in arr {
                    changed |= replace_blob_refs_with_base64(item, cache);
                }
            }
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("image") {
                    let maybe_hex = map
                        .get("data")
                        .and_then(Value::as_str)
                        .and_then(|s| s.strip_prefix("blob:sha256:"))
                        .map(str::to_ascii_lowercase);
                    if let Some(hex) = maybe_hex {
                        if let Some(Some(b64)) = cache.get(&hex) {
                            map.insert("data".to_string(), Value::String(b64.clone()));
                            changed = true;
                        }
                    }
                }
                for child in map.values_mut() {
                    changed |= replace_blob_refs_with_base64(child, cache);
                }
            }
            _ => {}
        }
        changed
    }

    fn collect_inline_image_base64(val: &Value, out: &mut Vec<String>) {
        match val {
            Value::Array(arr) => {
                for item in arr {
                    collect_inline_image_base64(item, out);
                }
            }
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("image") {
                    if let Some(data) = map.get("data").and_then(Value::as_str) {
                        if !data.starts_with("blob:sha256:") && data.len() >= 64 {
                            out.push(data.to_string());
                        }
                    }
                }
                for child in map.values() {
                    collect_inline_image_base64(child, out);
                }
            }
            _ => {}
        }
    }

    fn replace_inline_base64_with_blob_refs(
        val: &mut Value,
        uploaded: &std::collections::HashMap<String, String>,
    ) -> bool {
        let mut changed = false;
        match val {
            Value::Array(arr) => {
                for item in arr {
                    changed |= replace_inline_base64_with_blob_refs(item, uploaded);
                }
            }
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("image") {
                    let maybe_ref = map
                        .get("data")
                        .and_then(Value::as_str)
                        .and_then(|s| uploaded.get(s))
                        .cloned();
                    if let Some(blob_ref) = maybe_ref {
                        map.insert("data".to_string(), Value::String(blob_ref));
                        changed = true;
                    }
                }
                for child in map.values_mut() {
                    changed |= replace_inline_base64_with_blob_refs(child, uploaded);
                }
            }
            _ => {}
        }
        changed
    }

    let digest_sidecar_path = jsonl_path.with_extension("checkpoint.digest");
    let local_checkpoint_digest = tokio::fs::read_to_string(&digest_sidecar_path)
        .await
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(ref digest) = checkpoint_cas_digest {
        let digest_changed = local_checkpoint_digest.as_deref() != Some(digest.as_str());
        if !jsonl_path.exists() || evicted_stale_epoch || digest_changed {
            if digest_changed && !evicted_stale_epoch {
                cfg.worker_pool.evict_session(&session_id).await;
            }
            match get_raw_bytes_with_headers(&client, &format!("/v1/cas/{digest}"), &auth_headers)
                .await
            {
                Ok(bytes) => {
                    let hydrated = match String::from_utf8(bytes) {
                        Ok(text) => hydrate_checkpoint_blobs(&client, &auth_headers, &text)
                            .await
                            .into_bytes(),
                        Err(err) => err.into_bytes(),
                    };
                    tokio::fs::write(&jsonl_path, &hydrated).await?;
                    let _ = tokio::fs::write(&digest_sidecar_path, digest.as_bytes()).await;
                }
                Err(err) => {
                    eprintln!(
                        "vakhta-runner: failed to hydrate checkpoint {digest} for {session_id}: {err}"
                    );
                }
            }
        }
    }

    let is_psi = is_psi_command(&cfg.agent_cmd);
    let mut publisher = TurnStreamPublisher::new(
        client.clone(),
        auth_headers.clone(),
        session_id.clone(),
        epoch,
        request_id.clone(),
        cfg.host_id.clone(),
    );
    publisher
        .emit_turn_start(resolved_model.model, resolved_model.tier)
        .await;

    let mut effective_model_override: Option<String> = None;
    let mut worker_pid: Option<u32> = None;
    let mut asked_user_in_turn = false;

    let (stdout_str, stderr_str, exit_code) = if is_psi && !cfg.oneshot_psi {
        match cfg
            .worker_pool
            .execute_turn(
                &client,
                &auth_headers,
                &cfg.host_id,
                &cfg.agent_cmd,
                &cfg.session_dir,
                &session_id,
                epoch,
                &jsonl_path,
                resolved_model.model,
                resolved_model.thinking,
                resolved_model.max_tokens,
                cfg.llm_shim.as_deref(),
                Some(&cfg.tool_shim),
                recommended_model.as_ref(),
                &request_id,
                &prompt,
                &mut publisher,
            )
            .await
        {
            Ok(outcome) => {
                effective_model_override = outcome.effective_model;
                worker_pid = outcome.worker_pid;
                asked_user_in_turn = outcome.asked_user;
                (outcome.stdout, outcome.stderr, outcome.exit_code)
            }
            Err(err) => (String::new(), err, -1),
        }
    } else {
        let mut psi_stream_path: Option<PathBuf> = None;

        let mut cmd = if is_psi {
            let mut c = Command::new(&cfg.agent_cmd);
            c.args(build_psi_args(&prompt, &jsonl_path, &resolved_model));
            if let Ok(ext_dir) = ensure_psi_stream_extension(&cfg.session_dir).await {
                let stream_path = turn_stream_path(&cfg.session_dir, &session_id, &request_id);
                let _ = tokio::fs::remove_file(&stream_path).await;
                let ext_env = match std::env::var("PSI_EXTENSIONS_DIR") {
                    Ok(existing) if !existing.trim().is_empty() => {
                        format!("{}:{existing}", ext_dir.display())
                    }
                    _ => ext_dir.display().to_string(),
                };
                c.env("PSI_EXTENSIONS_DIR", ext_env)
                    .env("VAKHTA_STREAM_PATH", &stream_path);
                psi_stream_path = Some(stream_path);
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

        if let Some(ref shim) = cfg.llm_shim {
            let _ = shim.refresh_routes().await;
            shim.apply_to_command(&mut cmd, &session_id, recommended_model.as_ref());
        }
        cfg.tool_shim.apply_to_command(&mut cmd, &session_id);

        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        match cmd.spawn() {
            Ok(mut child) => {
                let (raw_tx, mut raw_rx) = if psi_stream_path.is_none() {
                    let (tx, rx) = mpsc::unbounded_channel::<String>();
                    (Some(tx), Some(rx))
                } else {
                    (None, None)
                };

                let stdout_handle = child.stdout.take().map(|mut out| {
                    tokio::spawn(async move {
                        let mut all = Vec::new();
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = out.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            all.extend_from_slice(&buf[..n]);
                            if let Some(ref tx) = raw_tx {
                                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                            }
                        }
                        all
                    })
                });
                let stderr_handle = child.stderr.take().map(|mut err| {
                    tokio::spawn(async move {
                        let mut all = Vec::new();
                        let _ = err.read_to_end(&mut all).await;
                        all
                    })
                });

                let mut tailer = psi_stream_path.clone().map(NdjsonTailer::new);
                let mut ticker = tokio::time::interval(Duration::from_millis(25));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                let wait_fut = child.wait();
                tokio::pin!(wait_fut);

                let exit_code = loop {
                    tokio::select! {
                        status = &mut wait_fut => {
                            break status.ok().and_then(|s| s.code()).unwrap_or(-1);
                        }
                        _ = ticker.tick() => {
                            if let Some(ref mut t) = tailer {
                                for ev in t.read_new_events().await {
                                    publisher.emit_psi_event(ev).await;
                                }
                            }
                            if let Some(ref mut rx) = raw_rx {
                                while let Ok(chunk) = rx.try_recv() {
                                    publisher
                                        .push_text_chunk(StreamChunkKind::AssistantTextDelta, None, &chunk)
                                        .await;
                                }
                            }
                            publisher.flush_if_due().await;
                        }
                    }
                };

                let stdout_bytes = match stdout_handle {
                    Some(h) => h.await.unwrap_or_default(),
                    None => Vec::new(),
                };
                let stderr_bytes = match stderr_handle {
                    Some(h) => h.await.unwrap_or_default(),
                    None => Vec::new(),
                };

                if let Some(ref mut t) = tailer {
                    for ev in t.drain_final().await {
                        publisher.emit_psi_event(ev).await;
                    }
                }
                if let Some(ref mut rx) = raw_rx {
                    while let Ok(chunk) = rx.try_recv() {
                        publisher
                            .push_text_chunk(StreamChunkKind::AssistantTextDelta, None, &chunk)
                            .await;
                    }
                }
                if let Some(ref path) = psi_stream_path {
                    let _ = tokio::fs::remove_file(path).await;
                }

                (
                    String::from_utf8_lossy(&stdout_bytes).into_owned(),
                    String::from_utf8_lossy(&stderr_bytes).into_owned(),
                    exit_code,
                )
            }
            Err(err) => {
                if let Some(ref path) = psi_stream_path {
                    let _ = tokio::fs::remove_file(path).await;
                }
                (
                    String::new(),
                    format!("failed to spawn agent command '{}': {err}", cfg.agent_cmd),
                    -1,
                )
            }
        }
    };

    publisher.emit_turn_end(exit_code).await;

    let use_clean_streamed_text =
        publisher.emitted_tool_deltas > 0 && !publisher.assistant_text.trim().is_empty();
    let effective_stdout = if use_clean_streamed_text {
        publisher.assistant_text.as_str()
    } else {
        stdout_str.as_str()
    };
    // Plain-text question fallback on turn_complete when ask_user was not explicitly called.
    if exit_code == 0 && !asked_user_in_turn {
        if let Some(question_text) = extract_trailing_question(effective_stdout) {
            if let Err(err) = dispatch_session_question(
                &client,
                &auth_headers,
                &session_id,
                &cfg.host_id,
                Some(&request_id),
                &question_text,
                &[],
                "turn_complete",
            )
            .await
            {
                eprintln!(
                    "vakhta-runner: failed to dispatch turn_complete question alert for {session_id}: {err}"
                );
            }
        }
    }
    let summary = summarize_output(effective_stdout, &stderr_str, exit_code);
    let artifact_text = combine_artifact_text(effective_stdout, &stderr_str);
    let checkpoint_text = match tokio::fs::read_to_string(&jsonl_path).await {
        Ok(text) if !text.is_empty() => {
            Some(externalize_checkpoint_blobs(&client, &auth_headers, &text).await)
        }
        _ => None,
    };

    let mut payload = build_turn_digest_payload(
        &cfg.host_id,
        &request_id,
        exit_code,
        &cfg.agent_cmd,
        &resolved_model,
    );
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("streamed".to_string(), json!(publisher.streamed_any));
        if let Some(ref model_name) = effective_model_override {
            obj.insert("model".to_string(), json!(model_name));
        }
        if let Some(pid) = worker_pid {
            obj.insert("worker_pid".to_string(), json!(pid));
            obj.insert("persistent_worker".to_string(), json!(true));
        }
        if publisher.emitted_tool_deltas > 0 {
            obj.insert(
                "tool_deltas".to_string(),
                json!(publisher.emitted_tool_deltas),
            );
        }
        if !publisher.thinking_text.trim().is_empty() {
            obj.insert(
                "thinking".to_string(),
                json!(publisher.thinking_text.trim()),
            );
        }
    }

    let post_res = send_json_request_with_headers(
        &client,
        Method::POST,
        &format!("/v1/sessions/{session_id}/deltas"),
        Some(json!({
            "epoch": epoch,
            "kind": DeltaKind::TurnDigest,
            "summary": summary,
            "artifact_text": artifact_text,
            "checkpoint_text": checkpoint_text,
            "payload": payload,
        })),
        &auth_headers,
    )
    .await;
    if let Err(CliError::Server { status: 404, .. }) = &post_res {
        cfg.worker_pool.evict_session(&session_id).await;
    }
    let post_val = post_res?;
    if let Some(new_digest) = post_val
        .get("checkpoint_cas_digest")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = tokio::fs::write(&digest_sidecar_path, new_digest.as_bytes()).await;
    }

    Ok(())
}

async fn run_runner(args: RunnerCli) -> Result<(), CliError> {
    let tls_cert_path = args.tls_cert.clone();
    let tls_key_path = args.tls_key.clone();
    let client = VakhtaClient::connect(&ClientConnectionConfig {
        server: args.server,
        tls_ca: args.tls_ca,
        tls_cert: args.tls_cert,
        tls_key: args.tls_key,
    })?;
    let auth_headers = build_auth_headers(args.spiffe_id.as_deref(), args.step_up_token.as_deref());

    let host_id = resolve_host_id(args.host_id);

    if args.renew_cert_now {
        let cert_path = tls_cert_path.as_deref().ok_or_else(|| {
            CliError::InvalidArg("--renew-cert-now requires --tls-cert".to_string())
        })?;
        let key_path = tls_key_path.as_deref().ok_or_else(|| {
            CliError::InvalidArg("--renew-cert-now requires --tls-key".to_string())
        })?;
        let renewed = cert_renew::renew_runner_cert_once(
            &client,
            &auth_headers,
            &host_id,
            cert_path,
            key_path,
            args.cert_remount_dir.as_deref(),
        )
        .await?;
        eprintln!(
            "vakhta-runner: renewed mTLS cert host_id={} spiffe_id={} ttl_secs={} not_after={}",
            renewed.host_id, renewed.spiffe_id, renewed.ttl_secs, renewed.not_after_secs
        );
        return Ok(());
    }
    let capabilities = detect_capabilities(&args.agent_cmd);
    let lease_ttl_secs = args.lease_ttl_secs.max(3);
    let max_concurrency = args.max_concurrency.max(1);

    let llm_shim = init_llm_shim(
        &client,
        &auth_headers,
        args.no_llm_proxy,
        args.require_llm_proxy,
    )
    .await?;

    let mut external_mcp_specs = Vec::with_capacity(args.mcp_servers.len());
    for raw in &args.mcp_servers {
        let spec = ExternalMcpServerSpec::parse(raw).map_err(CliError::InvalidArg)?;
        external_mcp_specs.push(spec);
    }

    let pty_manager = Arc::new(PtyManager::new());
    let mcp_router = HostMcpRouter::new(host_id.clone(), external_mcp_specs);
    let worker_pool = SessionWorkerPool::new(Duration::from_secs(args.worker_idle_ttl_secs));
    let tool_shim = Arc::new(
        RunnerToolShim::start(
            client.clone(),
            auth_headers.clone(),
            args.session_dir.clone(),
            host_id.clone(),
        )
        .await
        .map_err(CliError::InvalidArg)?,
    );

    let cfg = RunnerConfig {
        host_id,
        agent_cmd: args.agent_cmd,
        model: args.model,
        thinking: args.thinking,
        session_dir: args.session_dir,
        lease_ttl_ms: lease_ttl_secs.saturating_mul(1_000),
        max_concurrency,
        capabilities,
        llm_shim,
        tool_shim,
        pty_manager: Arc::clone(&pty_manager),
        mcp_router,
        worker_pool: worker_pool.clone(),
        oneshot_psi: args.oneshot_psi,
    };

    register_runner(&client, &cfg, &auth_headers).await?;
    eprintln!(
        "vakhta-runner: registered host_id={} capabilities={:?} max_concurrency={} persistent_psi={} idle_ttl_secs={}",
        cfg.host_id,
        cfg.capabilities,
        cfg.max_concurrency,
        !cfg.oneshot_psi,
        args.worker_idle_ttl_secs
    );

    let reaper_pool = worker_pool.clone();
    let reaper_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let _ = reaper_pool.reap_idle().await;
        }
    });

    let active_sessions: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let heartbeat_interval = Duration::from_secs((lease_ttl_secs / 3).max(1));

    let hb_client = client.clone();
    let hb_host_id = cfg.host_id.clone();
    let hb_headers = auth_headers.clone();
    let hb_active = Arc::clone(&active_sessions);
    let hb_pty = Arc::clone(&pty_manager);
    let hb_workers = worker_pool.clone();
    let heartbeat_task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(heartbeat_interval).await;
            let mut merged: BTreeSet<String> = hb_active
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default();
            for sid in hb_pty.active_session_ids() {
                merged.insert(sid);
            }
            for sid in hb_workers.active_session_ids().await {
                merged.insert(sid);
            }
            let sessions: Vec<String> = merged.into_iter().collect();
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

    let (reload_tx, mut reload_rx) = tokio::sync::oneshot::channel::<()>();
    let cert_renew_task = if args.auto_renew_cert {
        match (tls_cert_path.clone(), tls_key_path.clone()) {
            (Some(cert_path), Some(key_path)) => {
                let renew_client = client.clone();
                let renew_headers = auth_headers.clone();
                let renew_host_id = cfg.host_id.clone();
                let renew_before = args.renew_before_secs;
                let check_interval = Duration::from_secs(args.cert_check_interval_secs.max(60));
                let remount_dir = args.cert_remount_dir.clone();
                let renew_active = Arc::clone(&active_sessions);
                let mut reload_tx = Some(reload_tx);
                Some(tokio::spawn(async move {
                    loop {
                        let needs_renewal = match cert_renew::read_cert_validity(&cert_path) {
                            Ok(validity) => cert_renew::should_renew_cert(
                                validity,
                                cert_renew::now_unix_secs(),
                                renew_before,
                            ),
                            Err(err) => {
                                eprintln!("vakhta-runner: cert expiry check failed: {err}");
                                false
                            }
                        };
                        if needs_renewal {
                            match cert_renew::renew_runner_cert_once(
                                &renew_client,
                                &renew_headers,
                                &renew_host_id,
                                &cert_path,
                                &key_path,
                                remount_dir.as_deref(),
                            )
                            .await
                            {
                                Ok(renewed) => {
                                    eprintln!(
                                        "vakhta-runner: auto-renewed mTLS cert host_id={} ttl_secs={} not_after={}; waiting for active turns to drain before reload",
                                        renewed.host_id, renewed.ttl_secs, renewed.not_after_secs
                                    );
                                    for _ in 0..60 {
                                        let busy = renew_active
                                            .lock()
                                            .map(|g| !g.is_empty())
                                            .unwrap_or(false);
                                        if !busy {
                                            break;
                                        }
                                        tokio::time::sleep(Duration::from_secs(1)).await;
                                    }
                                    if let Some(tx) = reload_tx.take() {
                                        let _ = tx.send(());
                                    }
                                    break;
                                }
                                Err(err) => {
                                    eprintln!("vakhta-runner: auto cert renewal failed: {err}");
                                }
                            }
                        }
                        tokio::time::sleep(check_interval).await;
                    }
                }))
            }
            _ => {
                eprintln!(
                    "vakhta-runner: --auto-renew-cert enabled but --tls-cert/--tls-key missing; skipping renewal loop"
                );
                None
            }
        }
    } else {
        None
    };

    let steer_semaphore = Arc::new(Semaphore::new(cfg.max_concurrency));
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let loop_result: Result<(), CliError> = loop {
        let poll_future = send_json_request_with_headers(
            &client,
            Method::POST,
            "/v1/runners/poll",
            Some(json!({
                "host_id": cfg.host_id,
                "timeout_ms": args.poll_timeout_ms,
            })),
            &auth_headers,
        );

        let poll_resp = tokio::select! {
            res = poll_future => res,
            Ok(()) = &mut reload_rx => {
                eprintln!("vakhta-runner: exiting cleanly to reload renewed mTLS certificate");
                break Ok(());
            }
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
                if let Err(reg_err) = register_runner(&client, &cfg, &auth_headers).await {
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
                    break handle_pty_op(client.clone(), cfg.clone(), auth_headers.clone(), work)
                        .await;
                }
                let task_client = client.clone();
                let task_cfg = cfg.clone();
                let task_headers = auth_headers.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_pty_op(task_client, task_cfg, task_headers, work).await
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
                        auth_headers.clone(),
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
                let task_headers = auth_headers.clone();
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
            }
        }
    };

    heartbeat_task.abort();
    reaper_task.abort();
    if let Some(task) = cert_renew_task {
        task.abort();
    }
    worker_pool.shutdown_all().await;
    loop_result
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = RunnerCli::parse();
    match run_runner(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_runner_cli_flags() {
        let cli = RunnerCli::parse_from([
            "vakhta-runner",
            "--server",
            "https://10.77.0.2:8443",
            "--host-id",
            "uz801-0",
            "--max-concurrency",
            "2",
            "--worker-idle-ttl-secs",
            "120",
            "--oneshot-psi",
            "--once",
        ]);
        assert_eq!(cli.server, "https://10.77.0.2:8443");
        assert_eq!(cli.host_id.as_deref(), Some("uz801-0"));
        assert_eq!(cli.max_concurrency, 2);
        assert_eq!(cli.worker_idle_ttl_secs, 120);
        assert!(cli.oneshot_psi);
        assert!(cli.once);
    }

    #[test]
    fn detect_capabilities_always_includes_native_pty() {
        let caps = detect_capabilities("no-such-agent-bin");
        assert!(caps.contains(&"pty".to_string()));
        assert!(caps.contains(&"steer".to_string()));
    }

    #[test]
    fn resolve_turn_model_settings_prefers_cli_override_over_control_plane_rec() {
        let rec = ModelRecommendation {
            route: "claude-pro-max".to_string(),
            model: "claude-opus-4-6".to_string(),
            thinking: Some("high".to_string()),
            max_tokens: Some(16_384),
            tier: "deep".to_string(),
            reason: "deep reasoning".to_string(),
            available_models: vec!["claude-opus-4-6".to_string()],
            remaining_budget_usd: None,
            input_cost_per_mtok_usd: None,
            output_cost_per_mtok_usd: None,
        };
        let from_rec = resolve_turn_model_settings(None, None, Some(&rec));
        assert_eq!(from_rec.model, Some("claude-opus-4-6"));
        assert_eq!(from_rec.thinking, Some("high"));
        assert_eq!(from_rec.max_tokens, Some(16_384));

        let overridden =
            resolve_turn_model_settings(Some("claude-haiku-4-5"), Some("low"), Some(&rec));
        assert_eq!(overridden.model, Some("claude-haiku-4-5"));
        assert_eq!(overridden.thinking, Some("low"));
    }
}
