use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use vakhta_client::{VakhtaClient, send_json_request_with_headers};

#[derive(Clone)]
struct ToolShimState {
    client: VakhtaClient,
    auth_headers: Vec<(&'static str, String)>,
    session_dir: PathBuf,
    host_id: String,
    token: String,
}

/// Loopback HTTP shim bound to `127.0.0.1:0` allowing `psi` tools on minimal runner hosts
/// to resolve OpenBao-backed GitHub/SourceHut repositories and dispatch user questions
/// without exposing mTLS keys or raw git SSH keys to the agent process.
#[derive(Clone)]
pub struct RunnerToolShim {
    base_url: String,
    token: String,
}

impl RunnerToolShim {
    pub async fn start(
        client: VakhtaClient,
        auth_headers: Vec<(&'static str, String)>,
        session_dir: PathBuf,
        host_id: String,
    ) -> Result<Self, String> {
        let token = generate_ephemeral_token();
        let state = Arc::new(ToolShimState {
            client,
            auth_headers,
            session_dir,
            host_id,
            token: token.clone(),
        });
        let app = Router::new()
            .route("/v1/tools/resolve-repo", post(handle_resolve_repo))
            .route("/v1/tools/question", post(handle_question))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind runner tool shim: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("tool shim local addr: {e}"))?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Self {
            base_url: format!("http://{addr}"),
            token,
        })
    }

    pub fn apply_to_command(&self, cmd: &mut Command, session_id: &str) {
        cmd.env("VAKHTA_TOOL_SHIM_URL", &self.base_url)
            .env("VAKHTA_TOOL_SHIM_TOKEN", &self.token)
            .env("VAKHTA_SESSION_ID", session_id);
    }

    pub fn local_env_for_session(&self, session_id: &str) -> Vec<(String, String)> {
        vec![
            ("VAKHTA_TOOL_SHIM_URL".to_string(), self.base_url.clone()),
            ("VAKHTA_TOOL_SHIM_TOKEN".to_string(), self.token.clone()),
            ("VAKHTA_SESSION_ID".to_string(), session_id.to_string()),
        ]
    }
}

fn generate_ephemeral_token() -> String {
    let mut bytes = [0u8; 24];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("vakhta-shim-{}-{nanos:x}", std::process::id())
}

fn check_bearer(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|tok| tok == expected)
}

fn sanitize_slug(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "repo".to_string()
    } else {
        cleaned
    }
}

fn validate_relative_dest(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err("dest must not be empty".to_string());
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            _ => return Err(format!("dest must be a clean relative path: '{raw}'")),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("dest must not be empty".to_string());
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct ResolveRepoToolReq {
    session_id: String,
    repo: String,
    #[serde(default, alias = "ref")]
    ref_name: Option<String>,
    #[serde(default)]
    subpath: Option<String>,
    #[serde(default)]
    dest: Option<String>,
}

#[derive(Debug, Serialize)]
struct ResolveRepoToolResp {
    ok: bool,
    path: String,
    host: String,
    repo: String,
    resolved_ref: String,
    commit_sha: String,
    file_count: usize,
    openbao_path: String,
}

async fn handle_resolve_repo(
    State(state): State<Arc<ToolShimState>>,
    headers: HeaderMap,
    Json(req): Json<ResolveRepoToolReq>,
) -> Result<Json<ResolveRepoToolResp>, (StatusCode, Json<Value>)> {
    if !check_bearer(&headers, &state.token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "unauthorized tool shim call" })),
        ));
    }

    let mut body = json!({ "repo": req.repo });
    if let Some(ref r) = req.ref_name {
        if !r.trim().is_empty() {
            body["ref"] = json!(r.trim());
        }
    }
    if let Some(ref sp) = req.subpath {
        if !sp.trim().is_empty() {
            body["subpath"] = json!(sp.trim());
        }
    }

    let resolved = send_json_request_with_headers(
        &state.client,
        Method::POST,
        "/v1/repos/resolve",
        Some(body),
        &state.auth_headers,
    )
    .await
    .map_err(|err| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
    })?;

    let host = resolved["host"].as_str().unwrap_or("repo").to_string();
    let repo = resolved["repo"].as_str().unwrap_or("unknown").to_string();
    let resolved_ref = resolved["resolved_ref"].as_str().unwrap_or("").to_string();
    let commit_sha = resolved["commit_sha"].as_str().unwrap_or("").to_string();
    let openbao_path = resolved["openbao_path"].as_str().unwrap_or("").to_string();
    let file_count = resolved["file_count"].as_u64().unwrap_or(0) as usize;
    let b64 = resolved["archive_tar_gz_b64"].as_str().ok_or_else(|| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": "missing archive_tar_gz_b64 from vakhtad" })),
        )
    })?;
    let archive_bytes = B64.decode(b64).map_err(|err| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": format!("decode archive base64: {err}") })),
        )
    })?;

    let workspace_root = state
        .session_dir
        .join("workspaces")
        .join(sanitize_slug(&req.session_id));
    let dest_dir = if let Some(ref custom_dest) = req.dest {
        if custom_dest.trim().is_empty() {
            default_repo_dest(&workspace_root, &host, &repo)
        } else {
            let rel = validate_relative_dest(custom_dest).map_err(|err| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": err })),
                )
            })?;
            workspace_root.join(rel)
        }
    } else {
        default_repo_dest(&workspace_root, &host, &repo)
    };

    let _ = tokio::fs::remove_dir_all(&dest_dir).await;
    tokio::fs::create_dir_all(&dest_dir).await.map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("create repo dir: {err}") })),
        )
    })?;

    extract_tar_gz(&archive_bytes, &dest_dir)
        .await
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": err })),
            )
        })?;

    Ok(Json(ResolveRepoToolResp {
        ok: true,
        path: dest_dir.to_string_lossy().into_owned(),
        host,
        repo,
        resolved_ref,
        commit_sha,
        file_count,
        openbao_path,
    }))
}

fn default_repo_dest(workspace_root: &Path, host: &str, repo: &str) -> PathBuf {
    let mut p = workspace_root.join("repos").join(sanitize_slug(host));
    for seg in repo.split('/') {
        p.push(sanitize_slug(seg));
    }
    p
}

async fn extract_tar_gz(archive_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
    let mut child = Command::new("tar")
        .arg("-xzf")
        .arg("-")
        .arg("-C")
        .arg(dest_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn tar: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(archive_bytes)
            .await
            .map_err(|e| format!("write tar stdin: {e}"))?;
        let _ = stdin.shutdown().await;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("wait tar: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tar extraction failed: {}", stderr.trim()));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct QuestionToolReq {
    session_id: String,
    question: String,
    #[serde(default)]
    options: Vec<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

async fn handle_question(
    State(state): State<Arc<ToolShimState>>,
    headers: HeaderMap,
    Json(req): Json<QuestionToolReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !check_bearer(&headers, &state.token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "unauthorized tool shim call" })),
        ));
    }
    let resp = dispatch_session_question(
        &state.client,
        &state.auth_headers,
        &req.session_id,
        &state.host_id,
        req.request_id.as_deref(),
        &req.question,
        &req.options,
        req.source.as_deref().unwrap_or("ask_user"),
    )
    .await
    .map_err(|err| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": err })),
        )
    })?;
    Ok(Json(resp))
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_session_question(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    session_id: &str,
    host_id: &str,
    request_id: Option<&str>,
    question: &str,
    options: &[String],
    source: &str,
) -> Result<Value, String> {
    let trimmed = question.trim();
    if trimmed.is_empty() {
        return Err("question must not be empty".to_string());
    }
    send_json_request_with_headers(
        client,
        Method::POST,
        &format!("/v1/sessions/{session_id}/question"),
        Some(json!({
            "question": trimmed,
            "options": options,
            "source": source,
            "host_id": host_id,
            "request_id": request_id,
        })),
        auth_headers,
    )
    .await
    .map_err(|err| err.to_string())
}
