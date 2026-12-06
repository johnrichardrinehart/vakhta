use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::any;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use vakhta_control::{
    ControlPlane, ControlPlaneOptions, RecordingNotifier, RestateClient, RestateWireConfig,
    build_router,
};
use vakhta_core::broker::{ApprovalStatus, BrokerDecision};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::MemorySnapshotStore;

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    path: String,
    query: Option<String>,
    idempotency_key: Option<String>,
    authorization: Option<String>,
    content_type: Option<String>,
    body: String,
}

async fn capture_handler(
    State(log): State<Arc<Mutex<Vec<CapturedRequest>>>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    log.lock().expect("lock").push(CapturedRequest {
        method: method.to_string(),
        path: uri.path().to_string(),
        query: uri.query().map(ToString::to_string),
        idempotency_key: headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string),
        authorization: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string),
        content_type: headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string),
        body: String::from_utf8_lossy(&body).into_owned(),
    });
    (StatusCode::OK, Json(json!({ "status": "accepted" })))
}

async fn spawn_capture_server() -> (
    String,
    Arc<Mutex<Vec<CapturedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/{*rest}", any(capture_handler))
        .with_state(captured.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind restate mock");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), captured, handle)
}

#[tokio::test]
async fn restate_wire_client_emits_exact_awakeable_object_and_delayed_timer_requests() {
    let (base_url, captured, server) = spawn_capture_server().await;
    let mut cfg = RestateWireConfig::new(base_url);
    cfg.auth_token = Some("ephemeral-restate-token".to_string());
    let client = RestateClient::new(cfg).expect("restate client");

    // 1. Resolve awakeable callback.
    client
        .resolve_awakeable(
            "awk-001",
            &json!({"approved": true, "lease_id": "openbao-lease-000001"}),
            Some("idem-resolve-1"),
        )
        .await
        .expect("resolve awakeable");

    // 2. Reject awakeable callback.
    client
        .reject_awakeable(
            "awk-002",
            "operator denied deployment",
            Some("idem-reject-2"),
        )
        .await
        .expect("reject awakeable");

    // 3. Keyed Virtual Object invocation on SessionActor.
    let invoke_resp = client
        .invoke_session_object(
            "sess-42",
            "applySteering",
            &json!({"request_id": "steer-1", "prompt": "run clippy"}),
            Some("idem-steer-1"),
        )
        .await
        .expect("invoke virtual object");
    assert_eq!(invoke_resp["status"], "accepted");

    // 4. Delayed TTL teardown timer dispatch.
    let timer_resp = client
        .send_delayed_timer(
            "sess-42",
            "teardown",
            "15m",
            &json!({"reason": "idle_ttl_expired", "epoch": 2}),
            Some("idem-ttl-42"),
        )
        .await
        .expect("send delayed timer");
    assert_eq!(timer_resp["status"], "accepted");

    let reqs = captured.lock().expect("lock").clone();
    assert_eq!(reqs.len(), 4);

    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/restate/awakeables/awk-001/resolve");
    assert_eq!(reqs[0].idempotency_key.as_deref(), Some("idem-resolve-1"));
    assert_eq!(
        reqs[0].authorization.as_deref(),
        Some("Bearer ephemeral-restate-token")
    );
    let resolve_body: Value = serde_json::from_str(&reqs[0].body).expect("json body");
    assert_eq!(resolve_body["approved"], true);

    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].path, "/restate/awakeables/awk-002/reject");
    assert_eq!(reqs[1].idempotency_key.as_deref(), Some("idem-reject-2"));
    assert_eq!(reqs[1].body, "operator denied deployment");
    assert!(
        reqs[1]
            .content_type
            .as_deref()
            .unwrap_or("")
            .starts_with("text/plain")
    );

    assert_eq!(reqs[2].method, "POST");
    assert_eq!(reqs[2].path, "/SessionActor/sess-42/applySteering");
    assert_eq!(reqs[2].idempotency_key.as_deref(), Some("idem-steer-1"));

    assert_eq!(reqs[3].method, "POST");
    assert_eq!(reqs[3].path, "/SessionActor/sess-42/teardown/send");
    assert_eq!(reqs[3].query.as_deref(), Some("delay=15m"));
    assert_eq!(reqs[3].idempotency_key.as_deref(), Some("idem-ttl-42"));

    // 5. End-to-end ControlPlane approval resolution dispatches Restate awakeable resolve.
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let cp = ControlPlane::open_with_options(
        Arc::new(MemorySnapshotStore),
        cas,
        Arc::new(RecordingNotifier::new()),
        ControlPlaneOptions {
            restate_client: Some(client),
            ..ControlPlaneOptions::default()
        },
    )
    .expect("open control plane");
    let router = build_router(cp);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/capabilities/request")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "request_id": "cap-restate-1",
                "deployment": "prod",
                "host_id": "host-1",
                "session_id": "sess-42",
                "capability": "provision_compute",
                "resource": "gpu-node-1",
                "justification": "run benchmark",
                "estimated_cost_units": 50
            }))
            .expect("encode cap req"),
        ))
        .expect("build req");
    let resp = router.clone().oneshot(req).await.expect("cap req");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let decision: BrokerDecision = serde_json::from_slice(&body).expect("decode decision");
    let approval = match decision {
        BrokerDecision::RequireApproval(apr) => apr,
        other => panic!("expected RequireApproval, got {other:?}"),
    };

    let resolve_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/approvals/{}/resolve", approval.approval_id))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "approved": true,
                "actor": "john"
            }))
            .expect("encode resolve"),
        ))
        .expect("build resolve");
    let resolve_resp = router.oneshot(resolve_req).await.expect("resolve");
    assert_eq!(resolve_resp.status(), StatusCode::OK);
    let resolved_bytes = resolve_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let resolved: vakhta_core::broker::ApprovalRequest =
        serde_json::from_slice(&resolved_bytes).expect("decode approval");
    assert!(matches!(resolved.status, ApprovalStatus::Approved { .. }));

    let all_reqs = captured.lock().expect("lock").clone();
    // 4 direct client tests + 3 delayed escalation timers (T2/T3/default-deny) + 1 awakeable resolve.
    assert_eq!(all_reqs.len(), 8);
    assert_eq!(
        all_reqs[4].path,
        "/SessionActor/sess-42/escalate_approval_tier2/send"
    );
    assert_eq!(all_reqs[4].query.as_deref(), Some("delay=5m"));
    assert_eq!(
        all_reqs[5].path,
        "/SessionActor/sess-42/escalate_approval_tier3/send"
    );
    assert_eq!(all_reqs[5].query.as_deref(), Some("delay=15m"));
    assert_eq!(
        all_reqs[6].path,
        "/SessionActor/sess-42/approval_default_deny/send"
    );
    assert_eq!(all_reqs[6].query.as_deref(), Some("delay=30m"));
    assert_eq!(
        all_reqs[7].path,
        format!("/restate/awakeables/{}/resolve", approval.awakeable_id)
    );
    assert_eq!(
        all_reqs[7].idempotency_key.as_deref(),
        Some(format!("approval-resolve-{}", approval.approval_id).as_str())
    );

    server.abort();
}
