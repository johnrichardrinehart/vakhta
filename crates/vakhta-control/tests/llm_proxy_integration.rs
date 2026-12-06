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
    ControlPlane, ControlPlaneOptions, LlmModelSpec, LlmProxyRegistry, LlmUpstreamRoute,
    RecordingNotifier, SecretSource, build_router,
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
    captured: Mutex<Vec<CapturedUpstreamRequest>>,
}

async fn start_mock_upstream() -> (String, Arc<MockUpstreamState>) {
    let state = Arc::new(MockUpstreamState {
        hits: AtomicUsize::new(0),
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
    state.hits.fetch_add(1, Ordering::SeqCst);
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

    state.captured.lock().await.push(CapturedUpstreamRequest {
        method: parts.method.as_str().to_string(),
        path_and_query: path_and_query.clone(),
        headers: headers_map,
        body: body_bytes,
    });

    if path_and_query.starts_with("/v1/messages") {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
        tokio::spawn(async move {
            let chunks = [
                "event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"verifying\"}}\n\n",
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
            },
            "metadata": {
                "version": 1
            }
        }
    }))
    .into_response()
}

fn anthropic_route(upstream_base_url: String, secret: SecretSource) -> LlmUpstreamRoute {
    LlmUpstreamRoute {
        name: "anthropic".to_string(),
        upstream_base_url,
        protocol: "anthropic".to_string(),
        base_url_env: "PSI_ANTHROPIC_BASE_URL".to_string(),
        api_key_env: Some("ANTHROPIC_API_KEY".to_string()),
        model_env: Some("PSI_ANTHROPIC_MODEL".to_string()),
        auth_header_name: Some("x-api-key".to_string()),
        auth_header_prefix: String::new(),
        strip_client_headers: vec!["x-client-secret-leak".to_string()],
        extra_headers: BTreeMap::from([(
            "x-vakhta-gateway".to_string(),
            "stateless-v1".to_string(),
        )]),
        allowed_path_prefixes: vec!["/v1/".to_string()],
        models: vec![
            LlmModelSpec {
                id: "claude-haiku-4-5".to_string(),
                tier: "fast".to_string(),
                default_thinking: Some("low".to_string()),
                max_tokens: Some(8_192),
                context_window: Some(200_000),
            },
            LlmModelSpec {
                id: "claude-sonnet-4-5".to_string(),
                tier: "balanced".to_string(),
                default_thinking: Some("medium".to_string()),
                max_tokens: Some(16_384),
                context_window: Some(200_000),
            },
            LlmModelSpec {
                id: "claude-opus-4-6".to_string(),
                tier: "deep".to_string(),
                default_thinking: Some("high".to_string()),
                max_tokens: Some(32_768),
                context_window: Some(200_000),
            },
        ],
        secret,
    }
}

fn build_cp_router(llm_proxy: Option<Arc<LlmProxyRegistry>>) -> (Arc<ControlPlane>, Router) {
    let snapshot_store = Arc::new(MemorySnapshotStore);
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem-cas")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let options = ControlPlaneOptions {
        llm_proxy,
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
async fn llm_gateway_preserves_sse_headers_body_strips_client_auth_and_blocks_ssrf() {
    let (upstream_url, upstream_state) = start_mock_upstream().await;
    let real_secret = "sk-ant-real-server-only-secret-999";
    let registry = Arc::new(
        LlmProxyRegistry::new(vec![anthropic_route(
            upstream_url,
            SecretSource::Literal(real_secret.to_string()),
        )])
        .expect("build registry"),
    );
    let (_cp, router) = build_cp_router(Some(registry));

    // 1. GET /v1/llm/routes exposes metadata + models and zero secret material.
    let (status, routes_json) = send_json(&router, Method::GET, "/v1/llm/routes", None).await;
    assert_eq!(status, StatusCode::OK);
    let routes_raw = routes_json.to_string();
    assert!(
        !routes_raw.contains(real_secret),
        "secret leaked into /v1/llm/routes: {routes_raw}"
    );
    let routes = routes_json["routes"].as_array().expect("routes array");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["name"], "anthropic");
    assert_eq!(routes[0]["protocol"], "anthropic");
    assert_eq!(routes[0]["base_url_env"], "PSI_ANTHROPIC_BASE_URL");
    assert_eq!(routes[0]["api_key_env"], "ANTHROPIC_API_KEY");
    assert_eq!(routes[0]["model_env"], "PSI_ANTHROPIC_MODEL");
    assert_eq!(routes[0]["models"].as_array().expect("models").len(), 3);

    // 2. Streaming SSE request with custom headers and thinking/cache_control JSON passes intact.
    let exact_body = br#"{"model":"claude-opus-4-6","stream":true,"thinking":{"type":"enabled","budget_tokens":4096,"signature":"sig_exact_opaque_123"},"messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}]}"#;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages?beta=true")
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .header("anthropic-version", "2023-06-01")
        .header(
            "anthropic-beta",
            "prompt-caching-2024-07-31,interleaved-thinking-2025-05-14",
        )
        .header("x-api-key", "sk-dummy-client-placeholder")
        .header("authorization", "Bearer dummy-client-token")
        .header("x-client-secret-leak", "must-be-stripped")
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
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(
        resp.headers()
            .get("anthropic-ratelimit-requests-remaining")
            .and_then(|v| v.to_str().ok()),
        Some("42")
    );
    assert_eq!(
        resp.headers()
            .get("request-id")
            .and_then(|v| v.to_str().ok()),
        Some("req_upstream_01")
    );

    let mut body = resp.into_body();
    let mut streamed_frames = Vec::new();
    let mut full_sse = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("sse frame");
        if let Ok(data) = frame.into_data() {
            streamed_frames.push(data.clone());
            full_sse.extend_from_slice(&data);
        }
    }
    assert!(
        streamed_frames.len() >= 2,
        "expected incremental streaming chunks, got {} frame(s)",
        streamed_frames.len()
    );
    let sse_text = String::from_utf8(full_sse).expect("utf8 sse");
    assert!(sse_text.contains("event: message_start"));
    assert!(sse_text.contains("thinking_delta"));
    assert!(sse_text.contains("event: message_stop"));

    // Verify what upstream actually received.
    let captured = upstream_state.captured.lock().await;
    assert_eq!(captured.len(), 1);
    let first = &captured[0];
    assert_eq!(first.method, "POST");
    assert_eq!(first.path_and_query, "/v1/messages?beta=true");
    assert_eq!(first.body.as_slice(), exact_body);
    assert_eq!(
        first.headers.get("x-api-key").map(String::as_str),
        Some(real_secret)
    );
    assert_eq!(
        first.headers.get("anthropic-version").map(String::as_str),
        Some("2023-06-01")
    );
    assert_eq!(
        first.headers.get("anthropic-beta").map(String::as_str),
        Some("prompt-caching-2024-07-31,interleaved-thinking-2025-05-14")
    );
    assert_eq!(
        first.headers.get("x-vakhta-gateway").map(String::as_str),
        Some("stateless-v1")
    );
    assert!(!first.headers.contains_key("authorization"));
    assert!(!first.headers.contains_key("x-client-secret-leak"));
    assert!(!first.headers.contains_key("x-spiffe-id"));
    assert!(!first.headers.contains_key("x-vakhta-session-id"));
    drop(captured);

    // Audit log recorded the LLM gateway call.
    let (audit_status, audit_json) = send_json(&router, Method::GET, "/v1/audit", None).await;
    assert_eq!(audit_status, StatusCode::OK);
    let entries = audit_json.as_array().expect("audit array");
    assert!(
        entries.iter().any(|entry| {
            entry["capability"] == "llm_completion"
                && entry["session"] == "sess-llm-1"
                && entry["resource"] == "llm:anthropic/v1/messages"
                && entry["decision"]
                    .as_str()
                    .is_some_and(|d| d.contains("status=200"))
        }),
        "expected llm_completion audit entry, got {audit_json}"
    );

    // 3. SSRF / path traversal and disallowed prefix never touch upstream.
    let hits_before = upstream_state.hits.load(Ordering::SeqCst);

    let traversal_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/../admin/keys")
        .body(Body::empty())
        .expect("traversal req");
    let traversal_resp = router
        .clone()
        .oneshot(traversal_req)
        .await
        .expect("traversal oneshot");
    assert_eq!(traversal_resp.status(), StatusCode::BAD_REQUEST);

    let encoded_traversal_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/%2e%2e/admin")
        .body(Body::empty())
        .expect("encoded traversal req");
    let encoded_traversal_resp = router
        .clone()
        .oneshot(encoded_traversal_req)
        .await
        .expect("encoded traversal oneshot");
    assert_eq!(encoded_traversal_resp.status(), StatusCode::BAD_REQUEST);

    let disallowed_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v2/messages")
        .body(Body::empty())
        .expect("disallowed prefix req");
    let disallowed_resp = router
        .clone()
        .oneshot(disallowed_req)
        .await
        .expect("disallowed oneshot");
    assert_eq!(disallowed_resp.status(), StatusCode::FORBIDDEN);

    let unknown_route_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/nonexistent/v1/messages")
        .body(Body::empty())
        .expect("unknown route req");
    let unknown_route_resp = router
        .clone()
        .oneshot(unknown_route_req)
        .await
        .expect("unknown route oneshot");
    assert_eq!(unknown_route_resp.status(), StatusCode::NOT_FOUND);

    // 4. Guest principal without X-Step-Up-Token is blocked before touching upstream.
    let guest_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/llm/anthropic/v1/messages")
        .header("x-spiffe-id", "spiffe://vakhta.internal/guest/reviewer-1")
        .body(Body::from("{}"))
        .expect("guest req");
    let guest_resp = router
        .clone()
        .oneshot(guest_req)
        .await
        .expect("guest oneshot");
    assert_eq!(guest_resp.status(), StatusCode::FORBIDDEN);

    assert_eq!(
        upstream_state.hits.load(Ordering::SeqCst),
        hits_before,
        "rejected requests must never reach upstream"
    );
}

#[tokio::test]
async fn multi_replica_stateless_proxy_shares_openbao_kv_credentials() {
    let (upstream_url, upstream_state) = start_mock_upstream().await;
    let bao_token = "bao-ephemeral-token-42";
    let bao_secret = "sk-ant-openbao-shared-secret-777";
    let (bao_url, bao_state) = start_mock_openbao(bao_token, bao_secret).await;

    let make_replica = || {
        let route = anthropic_route(
            upstream_url.clone(),
            SecretSource::OpenBaoKv {
                mount: "secret".to_string(),
                path: "llm/anthropic".to_string(),
                field: "api_key".to_string(),
            },
        );
        let registry = Arc::new(
            LlmProxyRegistry::with_openbao(
                vec![route],
                Some(bao_url.clone()),
                Some(bao_token.to_string()),
            )
            .expect("replica registry"),
        );
        build_cp_router(Some(registry)).1
    };

    // Two completely independent ControlPlane/Router instances sharing zero process memory.
    let replica_a = make_replica();
    let replica_b = make_replica();

    for idx in 0..4 {
        let router = if idx % 2 == 0 { &replica_a } else { &replica_b };
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/llm/anthropic/v1/complete")
            .header("content-type", "application/json")
            .header("x-api-key", "dummy-key")
            .body(Body::from(format!("{{\"turn\":{idx}}}")))
            .expect("build replica req");
        let resp = router.clone().oneshot(req).await.expect("replica oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.expect("drain body");
    }

    let captured = upstream_state.captured.lock().await;
    assert_eq!(captured.len(), 4);
    for req in captured.iter() {
        assert_eq!(
            req.headers.get("x-api-key").map(String::as_str),
            Some(bao_secret)
        );
    }
    // Each replica fetches once from OpenBao KV v2 and caches in memory for the TTL window.
    assert_eq!(bao_state.kv_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn model_recommendation_right_sizes_prompts_and_attaches_to_runner_poll_steer() {
    // Empty registry returns null recommendation and empty available_models.
    let (_empty_cp, empty_router) = build_cp_router(None);
    let (empty_status, empty_resp) = send_json(
        &empty_router,
        Method::POST,
        "/v1/llm/recommend",
        Some(json!({ "prompt": "check status" })),
    )
    .await;
    assert_eq!(empty_status, StatusCode::OK);
    assert!(empty_resp["recommendation"].is_null());
    assert_eq!(empty_resp["available_models"], json!([]));

    // Populated registry right-sizes fast / balanced / deep prompts deterministically.
    let registry = Arc::new(
        LlmProxyRegistry::new(vec![anthropic_route(
            "https://api.anthropic.com".to_string(),
            SecretSource::Literal("sk-unused".to_string()),
        )])
        .expect("registry"),
    );
    let (_cp, router) = build_cp_router(Some(registry));

    let (fast_status, fast_rec) = send_json(
        &router,
        Method::POST,
        "/v1/llm/recommend",
        Some(json!({ "prompt": "summarize cluster status" })),
    )
    .await;
    assert_eq!(fast_status, StatusCode::OK);
    assert_eq!(fast_rec["route"], "anthropic");
    assert_eq!(fast_rec["tier"], "fast");
    assert_eq!(fast_rec["model"], "claude-haiku-4-5");
    assert_eq!(fast_rec["thinking"], "low");

    let (bal_status, bal_rec) = send_json(
        &router,
        Method::POST,
        "/v1/llm/recommend",
        Some(json!({ "prompt": "implement a new CSV exporter for session logs" })),
    )
    .await;
    assert_eq!(bal_status, StatusCode::OK);
    assert_eq!(bal_rec["tier"], "balanced");
    assert_eq!(bal_rec["model"], "claude-sonnet-4-5");
    assert_eq!(bal_rec["thinking"], "medium");

    let (deep_status, deep_rec) = send_json(
        &router,
        Method::POST,
        "/v1/llm/recommend",
        Some(json!({ "prompt": "audit the security architecture for privilege escalation" })),
    )
    .await;
    assert_eq!(deep_status, StatusCode::OK);
    assert_eq!(deep_rec["tier"], "deep");
    assert_eq!(deep_rec["model"], "claude-opus-4-6");
    assert_eq!(deep_rec["thinking"], "high");
    assert_eq!(
        deep_rec["available_models"],
        json!(["claude-haiku-4-5", "claude-sonnet-4-5", "claude-opus-4-6"])
    );

    // Create a pending session with a deep initial prompt and verify POST /v1/runners/poll
    // attaches recommended_model to the Steer work item.
    let (create_status, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "initial_prompt": "debug the distributed mTLS crypto handshake deadlock"
        })),
    )
    .await;
    assert_eq!(
        create_status,
        StatusCode::CREATED,
        "create failed: {created}"
    );
    let session_id = created["session"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    // Also test session-facet-aware recommendation via POST /v1/llm/recommend.
    let (override_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/sessions/{session_id}/override"),
        Some(json!({
            "facet": "security",
            "overridden_by": "john"
        })),
    )
    .await;
    assert_eq!(override_status, StatusCode::OK);

    let (facet_status, facet_rec) = send_json(
        &router,
        Method::POST,
        "/v1/llm/recommend",
        Some(json!({
            "session_id": session_id,
            "prompt": "review this small change"
        })),
    )
    .await;
    assert_eq!(facet_status, StatusCode::OK);
    assert_eq!(facet_rec["tier"], "deep");
    assert_eq!(facet_rec["model"], "claude-opus-4-6");

    let (reg_status, _) = send_json(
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
    assert_eq!(reg_status, StatusCode::OK);

    let (poll_status, poll_resp) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-uz801-0",
            "timeout_ms": 1_000
        })),
    )
    .await;
    assert_eq!(poll_status, StatusCode::OK);
    assert_eq!(poll_resp["work"]["kind"], "steer");
    assert_eq!(poll_resp["work"]["session_id"], session_id);
    assert_eq!(poll_resp["work"]["recommended_model"]["route"], "anthropic");
    assert_eq!(
        poll_resp["work"]["recommended_model"]["model"],
        "claude-opus-4-6"
    );
    assert_eq!(poll_resp["work"]["recommended_model"]["tier"], "deep");
    assert_eq!(poll_resp["work"]["recommended_model"]["thinking"], "high");
    assert_eq!(
        poll_resp["work"]["recommended_model"]["available_models"],
        json!(["claude-haiku-4-5", "claude-sonnet-4-5", "claude-opus-4-6"])
    );
}
