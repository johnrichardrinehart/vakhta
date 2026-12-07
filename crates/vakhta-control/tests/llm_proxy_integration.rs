use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt;
use vakhta_control::{
    ControlPlane, ControlPlaneOptions, DEFAULT_MODEL_REFRESH_TTL_MS, LlmGateway, RecordingNotifier,
    build_router,
};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::MemorySnapshotStore;

#[derive(Debug, Clone)]
struct CapturedUpstreamRequest {
    method: String,
    path_and_query: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct MockUpstreamState {
    hits: AtomicUsize,
    models_hits: AtomicUsize,
    rate_limited_key: Mutex<Option<String>>,
    extra_model: Mutex<Option<String>>,
    captured: Mutex<Vec<CapturedUpstreamRequest>>,
}

async fn start_mock_upstream() -> (String, Arc<MockUpstreamState>) {
    let state = Arc::new(MockUpstreamState {
        hits: AtomicUsize::new(0),
        models_hits: AtomicUsize::new(0),
        rate_limited_key: Mutex::new(None),
        extra_model: Mutex::new(None),
        captured: Mutex::new(Vec::new()),
    });

    let app = Router::new()
        .fallback(any(mock_upstream_handler))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let addr = listener.local_addr().expect("mock upstream local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (format!("http://{addr}"), state)
}

async fn mock_upstream_handler(
    State(state): State<Arc<MockUpstreamState>>,
    req: Request<Body>,
) -> Response {
    let (parts, body) = req.into_parts();
    let body_bytes = axum::body::to_bytes(body, 16 * 1024 * 1024)
        .await
        .expect("read upstream req body")
        .to_vec();

    let mut headers_map = BTreeMap::new();
    for (k, v) in &parts.headers {
        if let Ok(val) = v.to_str() {
            headers_map.insert(k.as_str().to_string(), val.to_string());
        }
    }

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_default();

    if path_and_query == "/v1/models" && parts.method == Method::GET {
        state.models_hits.fetch_add(1, Ordering::SeqCst);
        let mut models = vec![
            json!({ "id": "claude-haiku-4-5" }),
            json!({ "id": "claude-sonnet-4-5" }),
            json!({ "id": "claude-opus-4-6" }),
        ];
        if let Some(extra) = state.extra_model.lock().await.clone() {
            models.push(json!({ "id": extra }));
        }
        return (StatusCode::OK, axum::Json(json!({ "data": models }))).into_response();
    }

    state.hits.fetch_add(1, Ordering::SeqCst);
    state.captured.lock().await.push(CapturedUpstreamRequest {
        method: parts.method.as_str().to_string(),
        path_and_query: path_and_query.clone(),
        headers: headers_map.clone(),
        body: body_bytes,
    });

    if let Some(limited_key) = state.rate_limited_key.lock().await.clone() {
        if headers_map.get("x-api-key").map(String::as_str) == Some(limited_key.as_str()) {
            return Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("retry-after", "30")
                .body(Body::from(r#"{"error":"rate_limit_error"}"#))
                .expect("build 429 response");
        }
    }

    if path_and_query.starts_with("/v1/messages") {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
        tokio::spawn(async move {
            let chunks = [
                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-4-6\",\"usage\":{\"input_tokens\":10000,\"cache_read_input_tokens\":5000,\"output_tokens\":0}}}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"verifying\"}}\n\n",
                "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2000}}\n\n",
                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            ];
            for chunk in chunks {
                if tx
                    .send(Ok(Bytes::from_static(chunk.as_bytes())))
                    .await
                    .is_err()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        });

        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream; charset=utf-8")
            .header("anthropic-ratelimit-requests-remaining", "42")
            .header("request-id", "req_upstream_01")
            .header("cache-control", "no-cache")
            .body(Body::from_stream(ReceiverStream::new(rx)))
            .expect("build SSE response");
        resp.headers_mut().insert(
            "x-upstream-echo",
            axum::http::HeaderValue::from_static("ok"),
        );
        return resp;
    }

    (
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "path": path_and_query })),
    )
        .into_response()
}

struct MockOpenBaoState {
    kv_hits: AtomicUsize,
    expected_token: String,
    secret_value: String,
}

async fn start_mock_openbao(
    expected_token: &str,
    secret_value: &str,
) -> (String, Arc<MockOpenBaoState>) {
    let state = Arc::new(MockOpenBaoState {
        kv_hits: AtomicUsize::new(0),
        expected_token: expected_token.to_string(),
        secret_value: secret_value.to_string(),
    });

    let app = Router::new()
        .route("/v1/secret/data/llm/anthropic", get(mock_openbao_kv_get))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock openbao");
    let addr = listener.local_addr().expect("mock openbao local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (format!("http://{addr}"), state)
}

async fn mock_openbao_kv_get(
    State(state): State<Arc<MockOpenBaoState>>,
    headers: HeaderMap,
) -> Response {
    let token = headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if token != state.expected_token {
        return (StatusCode::FORBIDDEN, "invalid openbao token").into_response();
    }
    state.kv_hits.fetch_add(1, Ordering::SeqCst);
    axum::Json(json!({
        "data": {
            "data": {
                "api_key": state.secret_value
            }
        }
    }))
    .into_response()
}

fn build_cp_router(llm_gateway: Option<Arc<LlmGateway>>) -> (Arc<ControlPlane>, Router) {
    let snapshot_store = Arc::new(MemorySnapshotStore);
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem-cas")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let options = ControlPlaneOptions {
        llm_gateway,
        ..ControlPlaneOptions::default()
    };
    let cp = ControlPlane::open_with_options(snapshot_store, cas, notifier, options)
        .expect("open control plane");
    let router = build_router(cp.clone());
    (cp, router)
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let req_body = if let Some(val) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&val).expect("serialize request"))
    } else {
        Body::empty()
    };
    let response = router
        .clone()
        .oneshot(builder.body(req_body).expect("build request"))
        .await
        .expect("oneshot request");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, val)
}

#[tokio::test]
async fn dynamic_login_discovers_models_streams_sse_enforces_selection_and_blocks_ssrf() {
    let (upstream_url, upstream_state) = start_mock_upstream().await;
    let real_secret = "sk-ant-real-server-only-secret-9999";
    let (cp, router) = build_cp_router(None);

    // 0. Before login, plugins are advertised but zero routes are active.
    let (cat_st, cat_json) = send_json(&router, Method::GET, "/v1/llm/providers", None).await;
    assert_eq!(cat_st, StatusCode::OK);
    assert!(cat_json["plugins"].as_array().unwrap().len() >= 4);
    assert_eq!(cat_json["providers"].as_array().unwrap().len(), 0);

    // 1. Dynamic client login (zero env/JSON config!) discovers models live from /v1/models.
    let (login_st, login_json) = send_json(
        &router,
        Method::POST,
        "/v1/llm/providers/anthropic/login",
        Some(json!({
            "upstream_base_url": upstream_url,
            "label": "primary",
            "auth_kind": "api_key",
            "secret": real_secret,
            "provider_extra_headers": { "x-vakhta-gateway": "dynamic-v2" }
        })),
    )
    .await;
    assert_eq!(login_st, StatusCode::OK, "login failed: {login_json}");
    assert_eq!(login_json["discovery_source"], "live");
    assert_eq!(login_json["provider"]["model_selection_mode"], "all");
    assert_eq!(login_json["models"].as_array().unwrap().len(), 3);
    assert!(!login_json.to_string().contains(real_secret));
    assert_eq!(upstream_state.models_hits.load(Ordering::SeqCst), 1);

    // 2. 30-minute model refresh cadence skips probing fresh models, refreshes when stale.
    let skipped = cp
        .llm_gateway()
        .refresh_stale_provider_models(DEFAULT_MODEL_REFRESH_TTL_MS)
        .await;
    assert!(skipped.is_empty());
    assert_eq!(upstream_state.models_hits.load(Ordering::SeqCst), 1);

    *upstream_state.extra_model.lock().await = Some("claude-sonnet-4-6".to_string());
    let refreshed = cp.llm_gateway().refresh_stale_provider_models(0).await;
    assert_eq!(refreshed, vec!["anthropic".to_string()]);
    assert_eq!(upstream_state.models_hits.load(Ordering::SeqCst), 2);

    // 3. GET /v1/llm/routes exposes all 4 discovered models with zero secret leakage.
    let (status, routes_json) = send_json(&router, Method::GET, "/v1/llm/routes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!routes_json.to_string().contains(real_secret));
    let routes = routes_json["routes"].as_array().expect("routes array");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["name"], "anthropic");
    assert_eq!(routes[0]["models"].as_array().unwrap().len(), 4);

    // 4. Streaming SSE request passes headers/body intact and injects server-side secret.
    let exact_body = br#"{"model":"claude-opus-4-6","stream":true,"thinking":{"type":"enabled","budget_tokens":4096,"signature":"sig_exact_opaque_123"},"messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}]}"#;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages?beta=true")
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .header("anthropic-version", "2023-06-01")
        .header("x-api-key", "sk-dummy-client-placeholder")
        .header("authorization", "Bearer dummy-client-token")
        .header(
            "x-spiffe-id",
            "spiffe://vakhta.internal/host/uz801-0/session/sess-llm-1",
        )
        .header("x-vakhta-session-id", "sess-llm-1")
        .body(Body::from(exact_body.as_slice()))
        .expect("build proxy request");

    let resp = router.clone().oneshot(req).await.expect("proxy oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("anthropic-ratelimit-requests-remaining")
            .and_then(|v| v.to_str().ok()),
        Some("42")
    );

    let mut body = resp.into_body();
    let mut frames = 0usize;
    let mut full_sse = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.expect("frame").into_data() {
            frames += 1;
            full_sse.extend_from_slice(&data);
        }
    }
    assert!(frames >= 2, "expected incremental SSE chunks");
    let sse_text = String::from_utf8(full_sse).expect("utf8");
    assert!(sse_text.contains("thinking_delta"));

    let captured = upstream_state.captured.lock().await;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].path_and_query, "/v1/messages?beta=true");
    assert_eq!(captured[0].body.as_slice(), exact_body);
    assert_eq!(
        captured[0].headers.get("x-api-key").map(String::as_str),
        Some(real_secret)
    );
    assert_eq!(
        captured[0]
            .headers
            .get("x-vakhta-gateway")
            .map(String::as_str),
        Some("dynamic-v2")
    );
    assert!(!captured[0].headers.contains_key("authorization"));
    drop(captured);

    // 5. Restrict available models to claude-haiku-4-5 only -> opus is blocked with 403.
    let (sel_st, _) = send_json(
        &router,
        Method::PUT,
        "/v1/llm/providers/anthropic/models",
        Some(json!({
            "mode": "selected",
            "selected_models": ["claude-haiku-4-5"]
        })),
    )
    .await;
    assert_eq!(sel_st, StatusCode::OK);

    let hits_before = upstream_state.hits.load(Ordering::SeqCst);
    let disallowed_model_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"model":"claude-opus-4-6","messages":[]}"#))
        .expect("req");
    let disallowed_model_resp = router
        .clone()
        .oneshot(disallowed_model_req)
        .await
        .expect("oneshot");
    assert_eq!(disallowed_model_resp.status(), StatusCode::FORBIDDEN);

    // 6. SSRF / path traversal and guest without step-up never touch upstream.
    let traversal_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/../admin/keys")
        .body(Body::empty())
        .expect("traversal");
    assert_eq!(
        router
            .clone()
            .oneshot(traversal_req)
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let guest_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages")
        .header("x-spiffe-id", "spiffe://vakhta.internal/guest/reviewer-1")
        .body(Body::from("{}"))
        .expect("guest");
    assert_eq!(
        router.clone().oneshot(guest_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(upstream_state.hits.load(Ordering::SeqCst), hits_before);
}

#[tokio::test]
async fn multi_credential_provider_automatically_overflows_on_upstream_429() {
    let (upstream_url, upstream_state) = start_mock_upstream().await;
    let primary_key = "sk-ant-primary-rate-limited";
    let overflow_key = "sk-ant-overflow-healthy-222";
    *upstream_state.rate_limited_key.lock().await = Some(primary_key.to_string());

    let (_cp, router) = build_cp_router(None);

    // Log in two credentials under the same provider: primary (priority 10) and overflow (priority 20).
    let (st1, _) = send_json(
        &router,
        Method::POST,
        "/v1/llm/providers/anthropic/login",
        Some(json!({
            "upstream_base_url": upstream_url,
            "label": "primary",
            "priority": 10,
            "secret": primary_key,
            "discover_models": false
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);

    let (st2, _) = send_json(
        &router,
        Method::POST,
        "/v1/llm/providers/anthropic/login",
        Some(json!({
            "label": "overflow",
            "priority": 20,
            "secret": overflow_key,
            "discover_models": false
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);

    // Request 1 hits primary -> upstream 429 -> gateway marks primary in cooldown and transparently
    // overflows to overflow_key -> returns 200 OK SSE!
    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"model":"claude-opus-4-6","stream":true,"messages":[]}"#,
        ))
        .expect("req1");
    let resp1 = router.clone().oneshot(req1).await.expect("resp1");
    assert_eq!(resp1.status(), StatusCode::OK);
    let _ = resp1.into_body().collect().await.expect("drain resp1");

    // Verify primary is now in cooldown and overflow succeeded.
    let (cred_st, creds_json) = send_json(
        &router,
        Method::GET,
        "/v1/llm/providers/anthropic/credentials",
        None,
    )
    .await;
    assert_eq!(cred_st, StatusCode::OK);
    let creds = creds_json.as_array().expect("creds array");
    assert_eq!(creds.len(), 2);
    assert_eq!(creds[0]["label"], "primary");
    assert_eq!(creds[0]["in_cooldown"], true);
    assert_eq!(creds[1]["label"], "overflow");
    assert_eq!(creds[1]["in_cooldown"], false);

    // Request 2 skips cooled-down primary and goes directly to overflow_key (1 upstream hit, not 2).
    let hits_before_req2 = upstream_state.hits.load(Ordering::SeqCst);
    assert_eq!(hits_before_req2, 2); // primary 429 + overflow 200
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"model":"claude-opus-4-6","stream":true,"messages":[]}"#,
        ))
        .expect("req2");
    let resp2 = router.clone().oneshot(req2).await.expect("resp2");
    assert_eq!(resp2.status(), StatusCode::OK);
    let _ = resp2.into_body().collect().await.expect("drain resp2");
    assert_eq!(
        upstream_state.hits.load(Ordering::SeqCst),
        hits_before_req2 + 1,
        "cooled-down primary should be skipped on subsequent request"
    );
    let captured = upstream_state.captured.lock().await;
    assert_eq!(
        captured
            .last()
            .unwrap()
            .headers
            .get("x-api-key")
            .map(String::as_str),
        Some(overflow_key)
    );
}

#[tokio::test]
async fn openbao_kv_backed_credential_resolves_fresh_without_storing_plaintext() {
    let (upstream_url, upstream_state) = start_mock_upstream().await;
    let bao_token = "bao-ephemeral-token-42";
    let bao_secret = "sk-ant-openbao-shared-secret-777";
    let (bao_url, bao_state) = start_mock_openbao(bao_token, bao_secret).await;

    let gw = Arc::new(
        LlmGateway::new(None, Some(bao_url), Some(bao_token.to_string())).expect("gateway"),
    );
    let (_cp, router) = build_cp_router(Some(gw));

    let (st, resp) = send_json(
        &router,
        Method::POST,
        "/v1/llm/providers/anthropic/login",
        Some(json!({
            "upstream_base_url": upstream_url,
            "label": "vault-acct",
            "auth_kind": "api_key",
            "openbao_kv": {
                "mount": "secret",
                "path": "llm/anthropic",
                "field": "api_key"
            },
            "discover_models": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "openbao login failed: {resp}");
    assert_eq!(resp["credential"]["has_secret"], true);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/complete")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"turn":1}"#))
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.expect("drain");

    assert_eq!(bao_state.kv_hits.load(Ordering::SeqCst), 1);
    let captured = upstream_state.captured.lock().await;
    assert_eq!(
        captured[0].headers.get("x-api-key").map(String::as_str),
        Some(bao_secret)
    );
}

#[tokio::test]
async fn llm_budgets_track_sse_tokens_enforce_429_step_down_and_attach_to_runner_poll() {
    let (upstream_url, upstream_state) = start_mock_upstream().await;
    let (_cp, router) = build_cp_router(None);

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/llm/providers/anthropic/login",
        Some(json!({
            "upstream_base_url": upstream_url,
            "label": "primary",
            "secret": "sk-ant-budget-test",
            "budget_usd": 1.00,
            "discover_models": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Cap claude-opus-4-6 at $0.25 (one mock SSE turn costs $0.3075).
    let (m_st, _) = send_json(
        &router,
        Method::PUT,
        "/v1/llm/providers/anthropic/models",
        Some(json!({
            "model_budgets": [{ "model_id": "claude-opus-4-6", "budget_usd": 0.25 }]
        })),
    )
    .await;
    assert_eq!(m_st, StatusCode::OK);

    // Before usage: deep prompt recommends opus with $0.25 remaining.
    let (pre_st, pre_rec) = send_json(
        &router,
        Method::POST,
        "/v1/llm/recommend",
        Some(json!({ "prompt": "audit the security architecture" })),
    )
    .await;
    assert_eq!(pre_st, StatusCode::OK);
    assert_eq!(pre_rec["model"], "claude-opus-4-6");
    assert!((pre_rec["remaining_budget_usd"].as_f64().unwrap() - 0.25).abs() < 1e-6);

    // Execute one streaming SSE turn on opus.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages")
        .header("content-type", "application/json")
        .header("x-vakhta-session-id", "sess-budget-1")
        .body(Body::from(
            r#"{"model":"claude-opus-4-6","stream":true,"messages":[]}"#,
        ))
        .expect("sse req");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.expect("drain");

    let mut budgets = Value::Null;
    for _ in 0..20 {
        let (bst, val) = send_json(&router, Method::GET, "/v1/llm/budgets", None).await;
        assert_eq!(bst, StatusCode::OK);
        if val["total_requests"].as_u64() == Some(1) {
            budgets = val;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(budgets["total_requests"], 1);
    let expected_cost = (10_000.0 * 15.0 + 2_000.0 * 75.0 + 5_000.0 * 1.5) / 1_000_000.0;
    assert!((budgets["total_spent_usd"].as_f64().unwrap() - expected_cost).abs() < 1e-6);

    // Second request targeting opus is rejected pre-flight with 429 Too Many Requests.
    let hits_before = upstream_state.hits.load(Ordering::SeqCst);
    let blocked_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"model":"claude-opus-4-6","stream":true,"messages":[]}"#,
        ))
        .expect("blocked req");
    assert_eq!(
        router.clone().oneshot(blocked_req).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(upstream_state.hits.load(Ordering::SeqCst), hits_before);

    // Right-sizing automatically steps down from exhausted opus to balanced sonnet,
    // and runner poll attaches the budget-aware recommendation to the Steer work item!
    let (create_st, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({ "initial_prompt": "audit the post-quantum crypto handshake" })),
    )
    .await;
    assert_eq!(create_st, StatusCode::CREATED);
    let sid = created["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (reg_st, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-uz801-0",
            "capabilities": ["pty", "steer"],
            "lease_ttl_ms": 10_000,
            "max_concurrency": 4
        })),
    )
    .await;
    assert_eq!(reg_st, StatusCode::OK);

    let (poll_st, poll_resp) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({ "host_id": "runner-uz801-0", "timeout_ms": 1_000 })),
    )
    .await;
    assert_eq!(poll_st, StatusCode::OK);
    assert_eq!(poll_resp["work"]["session_id"], sid);
    assert_eq!(
        poll_resp["work"]["recommended_model"]["model"],
        "claude-sonnet-4-5"
    );
    assert_eq!(poll_resp["work"]["recommended_model"]["tier"], "balanced");
}
