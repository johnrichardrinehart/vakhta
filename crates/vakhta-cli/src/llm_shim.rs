use std::fmt;
use std::fs::File;
use std::io::Read;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method as HttpMethod, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::{CliError, VakhtaClient, send_json_request_with_headers};

const LOCAL_TOKEN_PREFIX: &str = "vakhta-local-";
const LOCAL_TOKEN_RANDOM_BYTES: usize = 32;
const MAX_LLM_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const SSE_STREAM_CHANNEL_CAPACITY: usize = 16;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct LlmModelSpec {
    pub(crate) id: String,
    pub(crate) tier: String,
    #[serde(default)]
    pub(crate) default_thinking: Option<String>,
    #[serde(default)]
    pub(crate) max_tokens: Option<u32>,
    #[serde(default)]
    pub(crate) context_window: Option<u32>,
    #[serde(default)]
    pub(crate) input_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub(crate) output_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub(crate) cache_read_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub(crate) budget_usd: Option<f64>,
    #[serde(default)]
    pub(crate) max_requests: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct PublicLlmRoute {
    pub(crate) name: String,
    pub(crate) protocol: String,
    pub(crate) base_url_env: String,
    #[serde(default)]
    pub(crate) api_key_env: Option<String>,
    #[serde(default)]
    pub(crate) model_env: Option<String>,
    #[serde(default)]
    pub(crate) models: Vec<LlmModelSpec>,
    #[serde(default)]
    pub(crate) budget_usd: Option<f64>,
    #[serde(default)]
    pub(crate) max_requests: Option<u64>,
    #[serde(default)]
    pub(crate) window_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PublicLlmRoutesResponse {
    #[serde(default)]
    pub(crate) routes: Vec<PublicLlmRoute>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ModelRecommendation {
    pub(crate) route: String,
    pub(crate) model: String,
    #[serde(default)]
    pub(crate) thinking: Option<String>,
    #[serde(default)]
    pub(crate) max_tokens: Option<u32>,
    pub(crate) tier: String,
    #[serde(default)]
    pub(crate) reason: String,
    #[serde(default)]
    pub(crate) available_models: Vec<String>,
    #[serde(default)]
    pub(crate) remaining_budget_usd: Option<f64>,
    #[serde(default)]
    pub(crate) input_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub(crate) output_cost_per_mtok_usd: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct LlmModelBudgetStatus {
    pub(crate) id: String,
    pub(crate) tier: String,
    #[serde(default)]
    pub(crate) input_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub(crate) output_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub(crate) cache_read_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub(crate) budget_usd: Option<f64>,
    #[serde(default)]
    pub(crate) spent_usd: f64,
    #[serde(default)]
    pub(crate) remaining_usd: Option<f64>,
    #[serde(default)]
    pub(crate) max_requests: Option<u64>,
    #[serde(default)]
    pub(crate) requests: u64,
    #[serde(default)]
    pub(crate) remaining_requests: Option<u64>,
    #[serde(default)]
    pub(crate) input_tokens: u64,
    #[serde(default)]
    pub(crate) output_tokens: u64,
    #[serde(default)]
    pub(crate) cache_read_tokens: u64,
    #[serde(default)]
    pub(crate) exhausted: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct LlmRouteBudgetStatus {
    pub(crate) name: String,
    pub(crate) protocol: String,
    #[serde(default)]
    pub(crate) window_secs: Option<u64>,
    #[serde(default)]
    pub(crate) budget_usd: Option<f64>,
    #[serde(default)]
    pub(crate) spent_usd: f64,
    #[serde(default)]
    pub(crate) remaining_usd: Option<f64>,
    #[serde(default)]
    pub(crate) max_requests: Option<u64>,
    #[serde(default)]
    pub(crate) requests: u64,
    #[serde(default)]
    pub(crate) remaining_requests: Option<u64>,
    #[serde(default)]
    pub(crate) input_tokens: u64,
    #[serde(default)]
    pub(crate) output_tokens: u64,
    #[serde(default)]
    pub(crate) cache_read_tokens: u64,
    #[serde(default)]
    pub(crate) exhausted: bool,
    #[serde(default)]
    pub(crate) models: Vec<LlmModelBudgetStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct LlmBudgetReport {
    #[serde(default)]
    pub(crate) generated_at_ms: u64,
    #[serde(default)]
    pub(crate) source: String,
    #[serde(default)]
    pub(crate) total_spent_usd: f64,
    #[serde(default)]
    pub(crate) total_requests: u64,
    #[serde(default)]
    pub(crate) routes: Vec<LlmRouteBudgetStatus>,
}

struct ShimState {
    client: VakhtaClient,
    auth_headers: Vec<(&'static str, String)>,
    routes: Arc<RwLock<Vec<PublicLlmRoute>>>,
    local_token: String,
}

pub(crate) struct LlmLoopbackShim {
    port: u16,
    local_token: String,
    client: VakhtaClient,
    auth_headers: Vec<(&'static str, String)>,
    routes: Arc<RwLock<Vec<PublicLlmRoute>>>,
    server_handle: JoinHandle<()>,
}

impl fmt::Debug for LlmLoopbackShim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let routes_snapshot = self.routes.read().map(|g| g.clone()).unwrap_or_default();
        f.debug_struct("LlmLoopbackShim")
            .field("port", &self.port)
            .field("local_token", &"<redacted>")
            .field("routes", &routes_snapshot)
            .finish()
    }
}

impl Drop for LlmLoopbackShim {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

fn generate_local_token() -> Result<String, CliError> {
    let mut random_bytes = [0u8; LOCAL_TOKEN_RANDOM_BYTES];
    let mut file = File::open("/dev/urandom")?;
    file.read_exact(&mut random_bytes)?;

    let mut token = String::with_capacity(LOCAL_TOKEN_PREFIX.len() + LOCAL_TOKEN_RANDOM_BYTES * 2);
    token.push_str(LOCAL_TOKEN_PREFIX);
    for byte in random_bytes {
        use std::fmt::Write as _;
        let _ = write!(token, "{byte:02x}");
    }
    Ok(token)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn has_valid_local_token(headers: &HeaderMap, expected: &str) -> bool {
    for value in headers.get_all("x-api-key") {
        if let Ok(raw) = value.to_str() {
            if constant_time_eq(raw.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    for value in headers.get_all(axum::http::header::AUTHORIZATION) {
        if let Ok(raw) = value.to_str() {
            if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("bearer ") {
                let candidate = &raw[7..];
                if constant_time_eq(candidate.as_bytes(), expected.as_bytes()) {
                    return true;
                }
            }
        }
    }
    false
}

fn should_strip_request_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "transfer-encoding"
            | "content-length"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "x-api-key"
            | "authorization"
            | "x-vakhta-session-id"
            | "x-spiffe-id"
            | "x-step-up-token"
    )
}

fn should_strip_response_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "transfer-encoding"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

pub(crate) async fn fetch_public_routes(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
) -> Result<Option<Vec<PublicLlmRoute>>, CliError> {
    match send_json_request_with_headers(
        client,
        reqwest::Method::GET,
        "/v1/llm/routes",
        None,
        auth_headers,
    )
    .await
    {
        Ok(val) => {
            let parsed: PublicLlmRoutesResponse = serde_json::from_value(val)?;
            Ok(Some(parsed.routes))
        }
        Err(CliError::Server { status: 404, .. }) => Ok(None),
        Err(err) => Err(err),
    }
}

impl LlmLoopbackShim {
    pub(crate) async fn start(
        client: VakhtaClient,
        auth_headers: Vec<(&'static str, String)>,
        routes: Vec<PublicLlmRoute>,
    ) -> Result<Self, CliError> {
        let local_token = generate_local_token()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let shared_routes = Arc::new(RwLock::new(routes));

        let state = Arc::new(ShimState {
            client: client.clone(),
            auth_headers: auth_headers.clone(),
            routes: Arc::clone(&shared_routes),
            local_token: local_token.clone(),
        });

        let app = Router::new()
            .route("/s/{session_id}/models", get(handle_models_discovery))
            .route("/s/{session_id}/r/{route}", any(handle_llm_proxy_root))
            .route("/s/{session_id}/r/{route}/", any(handle_llm_proxy_root))
            .route("/s/{session_id}/r/{route}/{*tail}", any(handle_llm_proxy))
            .with_state(state);

        let server_handle = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, app).await {
                eprintln!("vakhta-runner: llm loopback shim exited: {err}");
            }
        });

        Ok(Self {
            port,
            local_token,
            client,
            auth_headers,
            routes: shared_routes,
            server_handle,
        })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn routes(&self) -> Vec<PublicLlmRoute> {
        self.routes.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Refresh the live route snapshot from `vakhtad` (`GET /v1/llm/routes`) so providers added
    /// dynamically via `vakhta login` take effect immediately without restarting the runner.
    pub(crate) async fn refresh_routes(&self) -> Vec<PublicLlmRoute> {
        if let Ok(Some(live)) = fetch_public_routes(&self.client, &self.auth_headers).await {
            if let Ok(mut guard) = self.routes.write() {
                *guard = live.clone();
            }
            return live;
        }
        self.routes()
    }

    #[cfg(test)]
    pub(crate) fn local_token(&self) -> &str {
        &self.local_token
    }

    pub(crate) fn env_removals(&self) -> Vec<&'static str> {
        let mut removals = Vec::new();
        let routes = self.routes();
        let has_anthropic = routes.iter().any(|route| {
            route.protocol.eq_ignore_ascii_case("anthropic")
                || route.api_key_env.as_deref() == Some("ANTHROPIC_API_KEY")
        });
        if has_anthropic {
            removals.push("ANTHROPIC_AUTH_TOKEN");
        }
        removals
    }

    pub(crate) fn local_env_for_session(
        &self,
        session_id: &str,
        rec: Option<&ModelRecommendation>,
    ) -> Vec<(String, String)> {
        let routes = self.routes();
        let mut envs = Vec::new();
        for route in &routes {
            if !route.base_url_env.is_empty() {
                envs.push((
                    route.base_url_env.clone(),
                    format!(
                        "http://127.0.0.1:{}/s/{session_id}/r/{}/",
                        self.port, route.name
                    ),
                ));
            }
            if let Some(ref api_key_env) = route.api_key_env {
                if !api_key_env.is_empty() {
                    envs.push((api_key_env.clone(), self.local_token.clone()));
                }
            }
        }

        envs.push((
            "VAKHTA_LLM_MODELS_URL".to_string(),
            format!("http://127.0.0.1:{}/s/{session_id}/models", self.port),
        ));

        if let Some(r) = rec {
            envs.push(("VAKHTA_RECOMMENDED_MODEL".to_string(), r.model.clone()));
            envs.push(("VAKHTA_RECOMMENDED_TIER".to_string(), r.tier.clone()));
            if let Some(ref thinking) = r.thinking {
                if !thinking.is_empty() {
                    envs.push(("VAKHTA_RECOMMENDED_THINKING".to_string(), thinking.clone()));
                }
            }
            if let Some(max_tokens) = r.max_tokens {
                envs.push((
                    "VAKHTA_RECOMMENDED_MAX_TOKENS".to_string(),
                    max_tokens.to_string(),
                ));
            }
            if let Some(route) = routes.iter().find(|candidate| candidate.name == r.route) {
                if let Some(ref model_env) = route.model_env {
                    if !model_env.is_empty() {
                        envs.push((model_env.clone(), r.model.clone()));
                    }
                }
            }
        }

        envs
    }

    pub(crate) fn apply_to_command(
        &self,
        cmd: &mut Command,
        session_id: &str,
        rec: Option<&ModelRecommendation>,
    ) {
        for removed in self.env_removals() {
            cmd.env_remove(removed);
        }
        for (key, value) in self.local_env_for_session(session_id, rec) {
            cmd.env(key, value);
        }
    }
}

#[derive(Debug, Deserialize)]
struct ModelsQuery {
    prompt: Option<String>,
}

async fn handle_models_discovery(
    State(state): State<Arc<ShimState>>,
    Path(session_id): Path<String>,
    Query(query): Query<ModelsQuery>,
) -> Response {
    let routes = match fetch_public_routes(&state.client, &state.auth_headers).await {
        Ok(Some(live)) => {
            if let Ok(mut guard) = state.routes.write() {
                *guard = live.clone();
            }
            live
        }
        _ => state.routes.read().map(|g| g.clone()).unwrap_or_default(),
    };

    let mut payload = json!({
        "session_id": session_id,
        "routes": routes,
    });

    if let Some(prompt) = query
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let mut req_headers = state.auth_headers.clone();
        req_headers.push(("x-vakhta-session-id", session_id.clone()));
        if let Ok(rec) = send_json_request_with_headers(
            &state.client,
            reqwest::Method::POST,
            "/v1/llm/recommend",
            Some(json!({
                "prompt": prompt,
                "session_id": session_id,
            })),
            &req_headers,
        )
        .await
        {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("recommendation".to_string(), rec);
            }
        }
    }

    (StatusCode::OK, axum::Json(payload)).into_response()
}

async fn handle_llm_proxy_root(
    State(state): State<Arc<ShimState>>,
    Path((session_id, route_name)): Path<(String, String)>,
    method: HttpMethod,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    proxy_llm_request(
        state,
        session_id,
        route_name,
        String::new(),
        method,
        uri,
        headers,
        body,
    )
    .await
}

async fn handle_llm_proxy(
    State(state): State<Arc<ShimState>>,
    Path((session_id, route_name, tail)): Path<(String, String, String)>,
    method: HttpMethod,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    proxy_llm_request(
        state, session_id, route_name, tail, method, uri, headers, body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_llm_request(
    state: Arc<ShimState>,
    session_id: String,
    route_name: String,
    tail: String,
    method: HttpMethod,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let mut route_spec = state
        .routes
        .read()
        .ok()
        .and_then(|g| g.iter().find(|r| r.name == route_name).cloned());
    if route_spec.is_none() {
        if let Ok(Some(live)) = fetch_public_routes(&state.client, &state.auth_headers).await {
            if let Ok(mut guard) = state.routes.write() {
                *guard = live.clone();
            }
            route_spec = live.into_iter().find(|r| r.name == route_name);
        }
    }
    let Some(route_spec) = route_spec else {
        return (StatusCode::NOT_FOUND, "unknown llm route").into_response();
    };

    if route_spec.api_key_env.is_some() && !has_valid_local_token(&headers, &state.local_token) {
        return (
            StatusCode::UNAUTHORIZED,
            "missing or invalid local llm shim token",
        )
            .into_response();
    }

    let body_bytes = match axum::body::to_bytes(body, MAX_LLM_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("failed to read llm request body: {err}"),
            )
                .into_response();
        }
    };

    let clean_tail = tail.trim_start_matches('/');
    let mut upstream_path = if clean_tail.is_empty() {
        format!("/v1/llm/{route_name}")
    } else {
        format!("/v1/llm/{route_name}/{clean_tail}")
    };
    if let Some(query) = uri.query() {
        if !query.is_empty() {
            upstream_path.push('?');
            upstream_path.push_str(query);
        }
    }

    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return (StatusCode::METHOD_NOT_ALLOWED, "unsupported HTTP method").into_response();
        }
    };

    let mut req_builder = state
        .client
        .http()
        .request(reqwest_method, state.client.url(&upstream_path));

    for (name, value) in &headers {
        let lower = name.as_str();
        if should_strip_request_header(lower) {
            continue;
        }
        if let (Ok(r_name), Ok(r_val)) = (
            reqwest::header::HeaderName::from_bytes(lower.as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            req_builder = req_builder.header(r_name, r_val);
        }
    }

    for (name, value) in &state.auth_headers {
        req_builder = req_builder.header(*name, value.as_str());
    }
    req_builder = req_builder.header("x-vakhta-session-id", session_id.as_str());

    if !body_bytes.is_empty() {
        req_builder = req_builder.body(body_bytes);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("upstream llm gateway request failed: {err}"),
            )
                .into_response();
        }
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_builder = Response::builder().status(status);
    if let Some(out_headers) = resp_builder.headers_mut() {
        for (name, value) in upstream_resp.headers() {
            if should_strip_response_header(name.as_str()) {
                continue;
            }
            if let (Ok(h_name), Ok(h_val)) = (
                HeaderName::from_bytes(name.as_str().as_bytes()),
                HeaderValue::from_bytes(value.as_bytes()),
            ) {
                out_headers.append(h_name, h_val);
            }
        }
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(SSE_STREAM_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        let mut resp = upstream_resp;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                    break;
                }
            }
        }
    });

    let stream = ReceiverStream::new(rx);
    resp_builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) fn format_routes_summary(routes: &[PublicLlmRoute]) -> String {
    routes
        .iter()
        .map(|route| {
            if route.models.is_empty() {
                format!("{}({})", route.name, route.protocol)
            } else {
                format!("{}({} models)", route.name, route.models.len())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn format_llm_routes_styled(routes: &[PublicLlmRoute], color: bool) -> String {
    if routes.is_empty() {
        return "No brokered LLM routes configured.\n".to_string();
    }

    let (bold, green, cyan, dim, reset) = if color {
        ("\x1b[1m", "\x1b[32m", "\x1b[36m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let max_name_len = routes.iter().map(|r| r.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for route in routes {
        let models_label = if route.models.is_empty() {
            "-".to_string()
        } else {
            route
                .models
                .iter()
                .map(
                    |m| match (m.input_cost_per_mtok_usd, m.output_cost_per_mtok_usd) {
                        (Some(i), Some(o)) => format!("{} ({}) [${i:.2}/${o:.2}/M]", m.id, m.tier),
                        _ => format!("{} ({})", m.id, m.tier),
                    },
                )
                .collect::<Vec<_>>()
                .join(", ")
        };
        let name = &route.name;
        out.push_str(&format!(
            "  {green}●{reset} {bold}{name:<max_name_len$}{reset}  {cyan}{models_label}{reset}\n"
        ));

        let mut meta = vec![
            format!("protocol={}", route.protocol),
            format!("base_url_env={}", route.base_url_env),
        ];
        if let Some(ref key_env) = route.api_key_env {
            meta.push(format!("api_key_env={key_env}"));
        }
        if let Some(ref model_env) = route.model_env {
            meta.push(format!("model_env={model_env}"));
        }
        if let Some(budget) = route.budget_usd {
            meta.push(format!("budget=${budget:.2}"));
        }
        if let Some(max_req) = route.max_requests {
            meta.push(format!("max_requests={max_req}"));
        }
        out.push_str(&format!("    {dim}{}{reset}\n", meta.join(" · ")));
    }
    out
}

pub(crate) fn parse_public_routes_value(val: &Value) -> Result<Vec<PublicLlmRoute>, CliError> {
    let parsed: PublicLlmRoutesResponse = serde_json::from_value(val.clone())?;
    Ok(parsed.routes)
}

pub(crate) fn parse_budget_report_value(val: &Value) -> Result<LlmBudgetReport, CliError> {
    Ok(serde_json::from_value(val.clone())?)
}

pub(crate) fn format_llm_budgets_styled(report: &LlmBudgetReport, color: bool) -> String {
    if report.routes.is_empty() {
        return "No brokered LLM routes configured.\n".to_string();
    }

    let (bold, green, red, cyan, dim, reset) = if color {
        (
            "\x1b[1m", "\x1b[32m", "\x1b[31m", "\x1b[36m", "\x1b[2m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "")
    };

    let mut out = format!(
        "{bold}LLM Budgets{reset} {dim}(source={}, spent=${:.4}, requests={}){reset}\n",
        report.source, report.total_spent_usd, report.total_requests
    );

    for route in &report.routes {
        let (dot_color, state) = if route.exhausted {
            (red, "EXHAUSTED")
        } else {
            (green, "ok")
        };
        let cap = route
            .budget_usd
            .map(|b| format!(" / ${b:.2}"))
            .unwrap_or_default();
        let req_cap = route
            .max_requests
            .map(|m| format!(" / {m}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "  {dot_color}●{reset} {bold}{}{reset} {dim}({}){reset}  spent=${:.4}{cap}  req={}{req_cap}  [{dot_color}{state}{reset}]\n",
            route.name, route.protocol, route.spent_usd, route.requests
        ));

        let max_id_len = route.models.iter().map(|m| m.id.len()).max().unwrap_or(0);
        for m in &route.models {
            let m_cap = m
                .budget_usd
                .map(|b| format!("/${b:.2}"))
                .unwrap_or_default();
            let rate = match (m.input_cost_per_mtok_usd, m.output_cost_per_mtok_usd) {
                (Some(i), Some(o)) => format!("${i:.2}/${o:.2}/M"),
                _ => "-".to_string(),
            };
            let m_state = if m.exhausted {
                format!(" {red}[exhausted]{reset}")
            } else {
                String::new()
            };
            let id = &m.id;
            out.push_str(&format!(
                "      {cyan}{id:<max_id_len$}{reset}  {dim}{:<8}{reset}  {rate:<14}  spent=${:.4}{m_cap}  req={}  tok={}/{}/{}{m_state}\n",
                m.tier,
                m.spent_usd,
                m.requests,
                m.input_tokens,
                m.output_tokens,
                m.cache_read_tokens
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn sample_routes() -> Vec<PublicLlmRoute> {
        vec![
            PublicLlmRoute {
                name: "anthropic".to_string(),
                protocol: "anthropic".to_string(),
                base_url_env: "PSI_ANTHROPIC_BASE_URL".to_string(),
                api_key_env: Some("ANTHROPIC_API_KEY".to_string()),
                model_env: Some("PSI_ANTHROPIC_MODEL".to_string()),
                models: vec![
                    LlmModelSpec {
                        id: "claude-haiku-4-5".to_string(),
                        tier: "fast".to_string(),
                        default_thinking: None,
                        max_tokens: Some(4096),
                        context_window: Some(200_000),
                        input_cost_per_mtok_usd: Some(0.80),
                        output_cost_per_mtok_usd: Some(4.00),
                        cache_read_cost_per_mtok_usd: Some(0.08),
                        budget_usd: None,
                        max_requests: None,
                    },
                    LlmModelSpec {
                        id: "claude-sonnet-4-5".to_string(),
                        tier: "balanced".to_string(),
                        default_thinking: Some("medium".to_string()),
                        max_tokens: Some(8192),
                        context_window: Some(200_000),
                        input_cost_per_mtok_usd: Some(3.00),
                        output_cost_per_mtok_usd: Some(15.00),
                        cache_read_cost_per_mtok_usd: Some(0.30),
                        budget_usd: None,
                        max_requests: None,
                    },
                    LlmModelSpec {
                        id: "claude-opus-4-6".to_string(),
                        tier: "deep".to_string(),
                        default_thinking: Some("high".to_string()),
                        max_tokens: Some(16384),
                        context_window: Some(200_000),
                        input_cost_per_mtok_usd: Some(15.00),
                        output_cost_per_mtok_usd: Some(75.00),
                        cache_read_cost_per_mtok_usd: Some(1.50),
                        budget_usd: Some(5.0),
                        max_requests: None,
                    },
                ],
                budget_usd: Some(20.0),
                max_requests: None,
                window_secs: Some(86_400),
            },
            PublicLlmRoute {
                name: "ollama".to_string(),
                protocol: "openai-compatible".to_string(),
                base_url_env: "PSI_OLLAMA_BASE_URL".to_string(),
                api_key_env: None,
                model_env: None,
                models: vec![],
                budget_usd: None,
                max_requests: None,
                window_secs: None,
            },
        ]
    }

    #[tokio::test]
    async fn local_env_for_session_sets_loopback_urls_dummy_keys_and_recommendation() {
        let client = VakhtaClient::for_test("http://127.0.0.1:1");
        let shim = LlmLoopbackShim::start(client, vec![], sample_routes())
            .await
            .expect("start loopback shim");

        assert!(shim.local_token().starts_with(LOCAL_TOKEN_PREFIX));
        assert_eq!(
            shim.local_token().len(),
            LOCAL_TOKEN_PREFIX.len() + LOCAL_TOKEN_RANDOM_BYTES * 2
        );
        assert!(shim.env_removals().contains(&"ANTHROPIC_AUTH_TOKEN"));
        assert!(format!("{shim:?}").contains("<redacted>"));
        assert!(!format!("{shim:?}").contains(shim.local_token()));

        let rec = ModelRecommendation {
            route: "anthropic".to_string(),
            model: "claude-opus-4-6".to_string(),
            thinking: Some("high".to_string()),
            max_tokens: Some(16384),
            tier: "deep".to_string(),
            reason: "complex architecture task".to_string(),
            available_models: vec![
                "claude-haiku-4-5".to_string(),
                "claude-sonnet-4-5".to_string(),
                "claude-opus-4-6".to_string(),
            ],
            remaining_budget_usd: Some(5.0),
            input_cost_per_mtok_usd: Some(15.0),
            output_cost_per_mtok_usd: Some(75.0),
        };

        let env_map: BTreeMap<String, String> = shim
            .local_env_for_session("sess-42", Some(&rec))
            .into_iter()
            .collect();

        assert_eq!(
            env_map.get("PSI_ANTHROPIC_BASE_URL").map(String::as_str),
            Some(format!("http://127.0.0.1:{}/s/sess-42/r/anthropic/", shim.port()).as_str())
        );
        assert_eq!(
            env_map.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some(shim.local_token())
        );
        assert_eq!(
            env_map.get("PSI_OLLAMA_BASE_URL").map(String::as_str),
            Some(format!("http://127.0.0.1:{}/s/sess-42/r/ollama/", shim.port()).as_str())
        );
        assert_eq!(
            env_map.get("VAKHTA_LLM_MODELS_URL").map(String::as_str),
            Some(format!("http://127.0.0.1:{}/s/sess-42/models", shim.port()).as_str())
        );
        assert_eq!(
            env_map.get("VAKHTA_RECOMMENDED_MODEL").map(String::as_str),
            Some("claude-opus-4-6")
        );
        assert_eq!(
            env_map.get("VAKHTA_RECOMMENDED_TIER").map(String::as_str),
            Some("deep")
        );
        assert_eq!(
            env_map
                .get("VAKHTA_RECOMMENDED_THINKING")
                .map(String::as_str),
            Some("high")
        );
        assert_eq!(
            env_map
                .get("VAKHTA_RECOMMENDED_MAX_TOKENS")
                .map(String::as_str),
            Some("16384")
        );
        assert_eq!(
            env_map.get("PSI_ANTHROPIC_MODEL").map(String::as_str),
            Some("claude-opus-4-6")
        );
    }

    #[tokio::test]
    async fn loopback_shim_streams_sse_enforces_local_token_and_exposes_models() {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_for_proxy = Arc::clone(&upstream_hits);

        let mock_routes_payload = json!({ "routes": sample_routes() });
        let mock_app = Router::new()
            .route(
                "/v1/llm/routes",
                get(move || {
                    let payload = mock_routes_payload.clone();
                    async move { axum::Json(payload) }
                }),
            )
            .route(
                "/v1/llm/recommend",
                axum::routing::post(
                    |headers: HeaderMap, axum::Json(body): axum::Json<Value>| async move {
                        assert_eq!(
                            headers
                                .get("x-vakhta-session-id")
                                .and_then(|v| v.to_str().ok()),
                            Some("sess-stream-1")
                        );
                        let prompt = body["prompt"].as_str().unwrap_or("");
                        axum::Json(json!({
                            "route": "anthropic",
                            "model": "claude-haiku-4-5",
                            "thinking": null,
                            "max_tokens": 4096,
                            "tier": "fast",
                            "reason": format!("matched prompt: {prompt}"),
                            "available_models": ["claude-haiku-4-5", "claude-sonnet-4-5"]
                        }))
                    },
                ),
            )
            .route(
                "/v1/llm/{route}/{*tail}",
                any(
                    move |Path((route, tail)): Path<(String, String)>,
                          uri: Uri,
                          headers: HeaderMap,
                          body: Bytes| {
                        let hits = Arc::clone(&hits_for_proxy);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(
                                headers
                                    .get("x-vakhta-session-id")
                                    .and_then(|v| v.to_str().ok()),
                                Some("sess-stream-1")
                            );
                            assert_eq!(
                                headers.get("x-spiffe-id").and_then(|v| v.to_str().ok()),
                                Some("spiffe://vakhta.internal/runner/uz801-0")
                            );
                            assert!(
                                headers.get("x-api-key").is_none(),
                                "local dummy x-api-key must be stripped before upstream"
                            );
                            assert!(
                                headers.get("authorization").is_none(),
                                "local dummy authorization must be stripped before upstream"
                            );

                            if route == "ollama" {
                                assert_eq!(tail, "api/tags");
                                return (
                                    StatusCode::OK,
                                    axum::Json(json!({ "models": ["qwen3"] })),
                                )
                                    .into_response();
                            }

                            assert_eq!(route, "anthropic");
                            assert_eq!(tail, "v1/messages");
                            assert_eq!(uri.query(), Some("beta=true"));
                            assert_eq!(
                                headers.get("anthropic-beta").and_then(|v| v.to_str().ok()),
                                Some("prompt-caching-2024-07-31")
                            );
                            assert_eq!(
                                headers
                                    .get("anthropic-version")
                                    .and_then(|v| v.to_str().ok()),
                                Some("2023-06-01")
                            );
                            let parsed: Value =
                                serde_json::from_slice(&body).expect("json request body");
                            assert_eq!(parsed["stream"], json!(true));

                            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                            tokio::spawn(async move {
                                let chunks = [
                                    "event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
                                    "event: content_block_delta\ndata: {\"delta\":\"hello \"}\n\n",
                                    "event: content_block_delta\ndata: {\"delta\":\"world\"}\n\n",
                                ];
                                for chunk in chunks {
                                    let _ = tx.send(Ok(Bytes::from_static(chunk.as_bytes()))).await;
                                    tokio::task::yield_now().await;
                                }
                            });
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .header("x-request-id", "req-upstream-123")
                                .body(Body::from_stream(ReceiverStream::new(rx)))
                                .expect("build sse response")
                        }
                    },
                ),
            );

        let mock_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock vakhtad");
        let mock_port = mock_listener.local_addr().expect("mock addr").port();
        let mock_handle = tokio::spawn(async move {
            axum::serve(mock_listener, mock_app)
                .await
                .expect("serve mock vakhtad");
        });

        let client = VakhtaClient::for_test(format!("http://127.0.0.1:{mock_port}"));
        let auth_headers = vec![(
            "x-spiffe-id",
            "spiffe://vakhta.internal/runner/uz801-0".to_string(),
        )];
        let discovered = fetch_public_routes(&client, &auth_headers)
            .await
            .expect("fetch routes")
            .expect("routes endpoint available");
        assert_eq!(discovered.len(), 2);

        let shim = LlmLoopbackShim::start(client, auth_headers, discovered)
            .await
            .expect("start shim");

        let local_http = reqwest::Client::new();
        let anthropic_url = format!(
            "http://127.0.0.1:{}/s/sess-stream-1/r/anthropic/v1/messages?beta=true",
            shim.port()
        );

        // 1. Missing token -> 401 without hitting upstream.
        let unauth = local_http
            .post(&anthropic_url)
            .json(&json!({ "stream": true }))
            .send()
            .await
            .expect("unauth req");
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

        // 2. Wrong token -> 401 without hitting upstream.
        let wrong = local_http
            .post(&anthropic_url)
            .header("x-api-key", "vakhta-local-wrong")
            .json(&json!({ "stream": true }))
            .send()
            .await
            .expect("wrong token req");
        assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

        // 3. Valid x-api-key token -> streams all SSE chunks & preserves custom headers.
        let mut sse_resp = local_http
            .post(&anthropic_url)
            .header("x-api-key", shim.local_token())
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", "prompt-caching-2024-07-31")
            .json(&json!({ "model": "claude-sonnet-4-5", "stream": true }))
            .send()
            .await
            .expect("valid sse req");
        assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            sse_resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream")
        );
        assert_eq!(
            sse_resp
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok()),
            Some("req-upstream-123")
        );

        let mut collected = String::new();
        while let Some(chunk) = sse_resp.chunk().await.expect("read sse chunk") {
            collected.push_str(&String::from_utf8_lossy(&chunk));
        }
        assert!(collected.contains("event: message_start"));
        assert!(collected.contains("{\"delta\":\"hello \"}"));
        assert!(collected.contains("{\"delta\":\"world\"}"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 4. Valid Authorization: Bearer token also works.
        let bearer_resp = local_http
            .post(&anthropic_url)
            .header("authorization", format!("Bearer {}", shim.local_token()))
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", "prompt-caching-2024-07-31")
            .json(&json!({ "stream": true }))
            .send()
            .await
            .expect("bearer req");
        assert_eq!(bearer_resp.status(), reqwest::StatusCode::OK);
        let _ = bearer_resp.bytes().await.expect("drain bearer body");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

        // 5. Keyless route (ollama) works without a dummy token.
        let ollama_url = format!(
            "http://127.0.0.1:{}/s/sess-stream-1/r/ollama/api/tags",
            shim.port()
        );
        let ollama_resp = local_http
            .get(&ollama_url)
            .send()
            .await
            .expect("ollama req");
        assert_eq!(ollama_resp.status(), reqwest::StatusCode::OK);
        let ollama_json: Value = ollama_resp.json().await.expect("ollama json");
        assert_eq!(ollama_json["models"], json!(["qwen3"]));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

        // 6. Unknown route -> 404 without hitting upstream.
        let unknown_url = format!(
            "http://127.0.0.1:{}/s/sess-stream-1/r/unknown/v1/messages",
            shim.port()
        );
        let unknown_resp = local_http
            .post(&unknown_url)
            .header("x-api-key", shim.local_token())
            .send()
            .await
            .expect("unknown route req");
        assert_eq!(unknown_resp.status(), reqwest::StatusCode::NOT_FOUND);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

        // 7. Discovery endpoint GET /s/{session_id}/models (catalog only) and with ?prompt=...
        let catalog_url = format!("http://127.0.0.1:{}/s/sess-stream-1/models", shim.port());
        let catalog_resp: Value = local_http
            .get(&catalog_url)
            .send()
            .await
            .expect("models catalog req")
            .json()
            .await
            .expect("catalog json");
        assert_eq!(catalog_resp["session_id"], json!("sess-stream-1"));
        assert_eq!(catalog_resp["routes"].as_array().map(Vec::len), Some(2));
        assert!(catalog_resp.get("recommendation").is_none());

        let models_url = format!(
            "http://127.0.0.1:{}/s/sess-stream-1/models?prompt=quick+lint+check",
            shim.port()
        );
        let models_resp: Value = local_http
            .get(&models_url)
            .send()
            .await
            .expect("models discovery req")
            .json()
            .await
            .expect("models json");
        assert_eq!(models_resp["session_id"], json!("sess-stream-1"));
        assert_eq!(models_resp["routes"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            models_resp["recommendation"]["model"],
            json!("claude-haiku-4-5")
        );
        assert_eq!(models_resp["recommendation"]["tier"], json!("fast"));

        mock_handle.abort();
    }

    #[test]
    fn formats_llm_routes_with_models_and_tiers() {
        let rendered = format_llm_routes_styled(&sample_routes(), false);
        assert!(rendered.contains("anthropic"));
        assert!(rendered.contains("claude-haiku-4-5 (fast)"));
        assert!(rendered.contains("claude-sonnet-4-5 (balanced)"));
        assert!(rendered.contains("claude-opus-4-6 (deep)"));
        assert!(rendered.contains("PSI_ANTHROPIC_BASE_URL"));
        assert!(rendered.contains("ANTHROPIC_API_KEY"));
        assert!(rendered.contains("PSI_ANTHROPIC_MODEL"));
        assert!(rendered.contains("ollama"));
        assert_eq!(
            format_llm_routes_styled(&[], false),
            "No brokered LLM routes configured.\n"
        );
    }

    #[test]
    fn formats_llm_budgets_report() {
        let report = LlmBudgetReport {
            generated_at_ms: 1_700_000_000_000,
            source: "postgres".to_string(),
            total_spent_usd: 0.3075,
            total_requests: 1,
            routes: vec![LlmRouteBudgetStatus {
                name: "anthropic".to_string(),
                protocol: "anthropic".to_string(),
                window_secs: Some(86_400),
                budget_usd: Some(25.0),
                spent_usd: 0.3075,
                remaining_usd: Some(24.6925),
                max_requests: Some(500),
                requests: 1,
                remaining_requests: Some(499),
                input_tokens: 10_000,
                output_tokens: 2_000,
                cache_read_tokens: 5_000,
                exhausted: false,
                models: vec![LlmModelBudgetStatus {
                    id: "claude-opus-4-6".to_string(),
                    tier: "deep".to_string(),
                    input_cost_per_mtok_usd: Some(15.0),
                    output_cost_per_mtok_usd: Some(75.0),
                    cache_read_cost_per_mtok_usd: Some(1.5),
                    budget_usd: Some(0.25),
                    spent_usd: 0.3075,
                    remaining_usd: Some(0.0),
                    max_requests: None,
                    requests: 1,
                    remaining_requests: None,
                    input_tokens: 10_000,
                    output_tokens: 2_000,
                    cache_read_tokens: 5_000,
                    exhausted: true,
                }],
            }],
        };

        let rendered = format_llm_budgets_styled(&report, false);
        assert!(rendered.contains("source=postgres"));
        assert!(rendered.contains("anthropic"));
        assert!(rendered.contains("claude-opus-4-6"));
        assert!(rendered.contains("$15.00/$75.00/M"));
        assert!(rendered.contains("[exhausted]"));
    }
}
