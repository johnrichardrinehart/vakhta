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
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    CliError, ModelRecommendation, PublicLlmRoute, VakhtaClient, fetch_public_routes,
    send_json_request_with_headers,
};

const LOCAL_TOKEN_PREFIX: &str = "vakhta-local-";
const LOCAL_TOKEN_RANDOM_BYTES: usize = 32;
const MAX_LLM_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const SSE_STREAM_CHANNEL_CAPACITY: usize = 16;

struct ShimState {
    client: VakhtaClient,
    auth_headers: Vec<(&'static str, String)>,
    routes: Arc<RwLock<Vec<PublicLlmRoute>>>,
    local_token: String,
}

pub struct LlmLoopbackShim {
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
    for hdr_name in ["x-api-key", "x-goog-api-key"] {
        for value in headers.get_all(hdr_name) {
            if let Ok(raw) = value.to_str() {
                if constant_time_eq(raw.as_bytes(), expected.as_bytes()) {
                    return true;
                }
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
            | "x-goog-api-key"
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

impl LlmLoopbackShim {
    pub async fn start(
        client: VakhtaClient,
        auth_headers: Vec<(&'static str, String)>,
        routes: Vec<PublicLlmRoute>,
    ) -> Result<Self, CliError> {
        Self::start_on("127.0.0.1:0", client, auth_headers, routes).await
    }

    pub async fn start_on(
        bind_addr: &str,
        client: VakhtaClient,
        auth_headers: Vec<(&'static str, String)>,
        routes: Vec<PublicLlmRoute>,
    ) -> Result<Self, CliError> {
        let local_token = generate_local_token()?;
        let listener = TcpListener::bind(bind_addr).await?;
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

    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn routes(&self) -> Vec<PublicLlmRoute> {
        self.routes.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub async fn refresh_routes(&self) -> Vec<PublicLlmRoute> {
        if let Ok(Some(live)) = fetch_public_routes(&self.client, &self.auth_headers).await {
            if let Ok(mut guard) = self.routes.write() {
                *guard = live.clone();
            }
            return live;
        }
        self.routes()
    }

    #[must_use]
    pub fn local_token(&self) -> &str {
        &self.local_token
    }

    #[must_use]
    pub fn route_base_url(&self, session_id: &str, route_name: &str) -> String {
        format!(
            "http://127.0.0.1:{}/s/{session_id}/r/{route_name}",
            self.port
        )
    }

    #[must_use]
    pub fn env_removals(&self) -> Vec<&'static str> {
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

    pub fn local_env_for_session(
        &self,
        session_id: &str,
        rec: Option<&ModelRecommendation>,
    ) -> Vec<(String, String)> {
        let routes = self.routes();
        let has_explicit_anthropic_api = routes
            .iter()
            .any(|r| r.base_url_env == "PSI_ANTHROPIC_BASE_URL");
        let mut envs = Vec::new();
        for route in &routes {
            let route_url = format!(
                "http://127.0.0.1:{}/s/{session_id}/r/{}/",
                self.port, route.name
            );
            if !route.base_url_env.is_empty() {
                envs.push((route.base_url_env.clone(), route_url.clone()));
            }
            if route.name == "claude-pro-max" && !has_explicit_anthropic_api {
                envs.push(("PSI_ANTHROPIC_BASE_URL".to_string(), route_url));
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

    pub fn apply_to_command(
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
                format!(
                    "upstream llm gateway request failed: {}",
                    crate::error_chain(&err)
                ),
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
                    let _ = tx
                        .send(Err(std::io::Error::other(crate::error_chain(&err))))
                        .await;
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::Value;

    use super::*;
    use crate::LlmModelSpec;

    fn sample_routes() -> Vec<PublicLlmRoute> {
        vec![
            PublicLlmRoute {
                name: "claude-pro-max".to_string(),
                protocol: "anthropic".to_string(),
                base_url_env: "PSI_ANTHROPIC_CLAUDE_BASE_URL".to_string(),
                api_key_env: Some("ANTHROPIC_API_KEY".to_string()),
                model_env: Some("PSI_ANTHROPIC_CLAUDE_MODEL".to_string()),
                models: vec![LlmModelSpec {
                    id: "claude-opus-4-6".to_string(),
                    tier: "deep".to_string(),
                    default_thinking: Some("high".to_string()),
                    max_tokens: Some(16_384),
                    context_window: Some(200_000),
                    input_cost_per_mtok_usd: None,
                    output_cost_per_mtok_usd: None,
                    cache_read_cost_per_mtok_usd: None,
                    budget_usd: None,
                    max_requests: None,
                }],
                budget_usd: None,
                max_requests: None,
                window_secs: None,
            },
            PublicLlmRoute {
                name: "gemini".to_string(),
                protocol: "gemini".to_string(),
                base_url_env: "PSI_GEMINI_BASE_URL".to_string(),
                api_key_env: Some("GEMINI_API_KEY".to_string()),
                model_env: Some("PSI_GEMINI_MODEL".to_string()),
                models: vec![],
                budget_usd: None,
                max_requests: None,
                window_secs: None,
            },
        ]
    }

    #[tokio::test]
    async fn shim_enforces_local_token_and_streams_sse_and_gemini_header() {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);
        let routes_for_mock = sample_routes();

        let mock_app = Router::new()
            .route(
                "/v1/llm/routes",
                get({
                    let routes = routes_for_mock.clone();
                    move || async move { axum::Json(json!({ "routes": routes })) }
                }),
            )
            .route(
                "/v1/llm/{route}/{*tail}",
                any(
                    move |Path((route, tail)): Path<(String, String)>, headers: HeaderMap| {
                        let hits = Arc::clone(&hits_clone);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            assert!(headers.get("x-api-key").is_none());
                            assert!(headers.get("x-goog-api-key").is_none());
                            assert!(headers.get("authorization").is_none());
                            assert_eq!(
                                headers
                                    .get("x-vakhta-session-id")
                                    .and_then(|v| v.to_str().ok()),
                                Some("sess-shim-1")
                            );
                            (
                                StatusCode::OK,
                                axum::Json(json!({ "route": route, "tail": tail })),
                            )
                                .into_response()
                        }
                    },
                ),
            );

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mock_port = mock_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let client = VakhtaClient::for_test(format!("http://127.0.0.1:{mock_port}"));
        let shim = LlmLoopbackShim::start(client, vec![], sample_routes())
            .await
            .expect("start shim");

        let envs = shim.local_env_for_session("sess-shim-1", None);
        assert!(
            envs.iter()
                .any(|(k, _)| k == "PSI_ANTHROPIC_CLAUDE_BASE_URL")
        );
        assert!(envs.iter().any(|(k, _)| k == "PSI_ANTHROPIC_BASE_URL"));
        assert!(envs.iter().any(|(k, _)| k == "PSI_GEMINI_BASE_URL"));
        assert!(envs.iter().any(|(k, _)| k == "GEMINI_API_KEY"));

        let http = reqwest::Client::new();
        let gemini_url = format!(
            "http://127.0.0.1:{}/s/sess-shim-1/r/gemini/models/gemini-2.5-pro:generateContent",
            shim.port()
        );
        let unauth = http.post(&gemini_url).send().await.expect("unauth");
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let ok: Value = http
            .post(&gemini_url)
            .header("x-goog-api-key", shim.local_token())
            .send()
            .await
            .expect("ok")
            .json()
            .await
            .expect("json");
        assert_eq!(ok["route"], json!("gemini"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    }
}
