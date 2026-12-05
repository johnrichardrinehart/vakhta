use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use vakhta_control::{
    ApprovalNotification, ApprovalNotifier, AwakeableState, ControlPlane, HttpNtfyNotifier,
    RecordingNotifier, build_router,
};
use vakhta_core::broker::{ApprovalStatus, BrokerDecision, Capability, TrustMode};
use vakhta_core::memory::{MemoryNote, MemoryQuery, QuarantineStatus, RankedMemory, Scope};
use vakhta_core::session::{DeltaKind, SemanticDelta, SessionId, SteeringReceipt};
use vakhta_storage::cas::{FsObjectStore, MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::JsonFileSnapshotStore;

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
    let json_val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, json_val)
}

#[tokio::test]
async fn host_crash_failover_resumes_from_persisted_state_and_cas_with_sse_catchup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));

    let cas_primary = Arc::new(MemoryObjectStore::new("s3-primary"));
    let cas_secondary =
        Arc::new(FsObjectStore::new("fs-secondary", dir.path().join("cas-b")).expect("fs cas"));
    let cas = Arc::new(MultiBackendCas::new(
        vec![
            cas_primary.clone() as Arc<dyn ObjectStore>,
            cas_secondary.clone() as Arc<dyn ObjectStore>,
        ],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp_before =
        ControlPlane::open(snapshot_store.clone(), cas.clone(), notifier.clone()).expect("open cp");
    let router = build_router(cp_before);

    // 1. Start session on host-a.
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-failover",
            "host_id": "host-a"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 2. Append a turn with a CAS artifact at epoch 1.
    let (status, delta_json) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-failover/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "compiled control plane",
            "artifact_text": "full build transcript from host-a",
            "payload": {"step": 1}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let turn_delta: SemanticDelta = serde_json::from_value(delta_json).expect("decode delta");
    let artifact_digest = turn_delta
        .cas_digest
        .clone()
        .expect("artifact stored in CAS");

    // 3. Apply steering intent twice with same request_id to confirm idempotency.
    let steer_body = json!({
        "request_id": "steer-001",
        "prompt": "verify failover recovery",
        "requested_by": "john"
    });
    let (status, r1) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-failover/steer",
        Some(steer_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let receipt1: SteeringReceipt = serde_json::from_value(r1).expect("receipt 1");
    assert!(!receipt1.deduplicated);

    let (status, r2) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-failover/steer",
        Some(steer_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let receipt2: SteeringReceipt = serde_json::from_value(r2).expect("receipt 2");
    assert!(receipt2.deduplicated);

    // 4. Simulate host-a crash, primary CAS outage, and control-plane restart.
    cas_primary.set_available(false);
    let cas_after = Arc::new(MultiBackendCas::new(
        vec![
            cas_primary.clone() as Arc<dyn ObjectStore>,
            cas_secondary.clone() as Arc<dyn ObjectStore>,
        ],
        1,
    ));
    let cp_after = ControlPlane::open(snapshot_store, cas_after, notifier).expect("reopen cp");
    let router_after = build_router(cp_after);

    // 5. Migrate session to host-b.
    let (status, mig_val) = send_json(
        &router_after,
        Method::POST,
        "/v1/sessions/sess-failover/migrate",
        Some(json!({
            "target_host": "host-b",
            "reason": "host-a crashed"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mig_val["session"]["host_id"], "host-b");
    assert_eq!(mig_val["session"]["epoch"], 2);
    let checkpoint_digest = mig_val["checkpoint_digest"]
        .as_str()
        .expect("checkpoint digest")
        .to_string();

    // 6. Stale writes from crashed host-a (epoch 1) are fenced out.
    let (stale_status, _) = send_json(
        &router_after,
        Method::POST,
        "/v1/sessions/sess-failover/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "zombie write from host-a",
            "payload": {}
        })),
    )
    .await;
    assert_eq!(stale_status, StatusCode::CONFLICT);

    // 7. Verify CAS artifact and checkpoint both read cleanly via secondary failover backend.
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/cas/{artifact_digest}"))
        .body(Body::empty())
        .expect("cas req");
    let resp = router_after.clone().oneshot(req).await.expect("cas get");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(bytes.as_ref(), b"full build transcript from host-a");

    let cp_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/cas/{checkpoint_digest}"))
        .body(Body::empty())
        .expect("checkpoint req");
    let cp_resp = router_after.clone().oneshot(cp_req).await.expect("cp get");
    assert_eq!(cp_resp.status(), StatusCode::OK);

    // 8. Bind live HTTP listener and verify SSE catch-up (since_seq=0) + live delta on host-b.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let router_for_server = router_after.clone();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router_for_server).await;
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect sse");
    let sse_req = format!(
        "GET /v1/sessions/sess-failover/events?since_seq=0 HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream
        .write_all(sse_req.as_bytes())
        .await
        .expect("write sse request");

    let mut reader = BufReader::new(stream);
    let mut header_line = String::new();
    loop {
        header_line.clear();
        reader
            .read_line(&mut header_line)
            .await
            .expect("read header");
        if header_line == "\r\n" {
            break;
        }
    }

    // Emit a live delta from host-b at epoch 2 while the SSE client is connected.
    let (live_status, _) = send_json(
        &router_after,
        Method::POST,
        "/v1/sessions/sess-failover/deltas",
        Some(json!({
            "epoch": 2,
            "kind": "turn_digest",
            "summary": "resumed cleanly on host-b",
            "payload": {"host": "host-b"}
        })),
    )
    .await;
    assert_eq!(live_status, StatusCode::OK);

    let mut received_seqs = Vec::new();
    let mut line = String::new();
    while received_seqs.len() < 4 {
        line.clear();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            reader.read_line(&mut line),
        )
        .await
        .expect("sse read timed out")
        .expect("sse read");
        assert!(n > 0, "unexpected EOF on SSE stream");
        if let Some(payload) = line.strip_prefix("data:") {
            let delta: SemanticDelta =
                serde_json::from_str(payload.trim()).expect("decode SSE delta");
            received_seqs.push((delta.seq, delta.kind));
        }
    }

    assert_eq!(
        received_seqs,
        vec![
            (1, DeltaKind::TurnDigest),
            (2, DeltaKind::SteeringApplied),
            (3, DeltaKind::Migrated),
            (4, DeltaKind::TurnDigest),
        ]
    );
    server_handle.abort();
}

#[tokio::test]
async fn untrusted_mode_forces_justification_approval_awakeable_and_ntfy_webhook() {
    // Launch a mock local ntfy HTTP receiver.
    let captured_ntfy: Arc<Mutex<Vec<ApprovalNotification>>> = Arc::new(Mutex::new(Vec::new()));
    let ntfy_sink = captured_ntfy.clone();
    let ntfy_app = Router::new().route(
        "/vakhta-approvals",
        post(move |Json(payload): Json<ApprovalNotification>| {
            let sink = ntfy_sink.clone();
            async move {
                sink.lock().expect("lock").push(payload);
                StatusCode::OK
            }
        }),
    );
    let ntfy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ntfy");
    let ntfy_addr = ntfy_listener.local_addr().expect("ntfy addr");
    let ntfy_server = tokio::spawn(async move {
        let _ = axum::serve(ntfy_listener, ntfy_app).await;
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier: Arc<dyn ApprovalNotifier> = Arc::new(HttpNtfyNotifier::new(format!(
        "http://{ntfy_addr}/vakhta-approvals"
    )));
    let cp = ControlPlane::open(snapshot_store, cas, notifier).expect("open cp");
    let router = build_router(cp.clone());

    // Set host-edge to untrusted mode.
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/trust-mode",
        Some(json!({
            "scope": { "scope": "host", "target": "host-edge" },
            "mode": "untrusted"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Blank justification must be denied.
    let (status, deny_val) = send_json(
        &router,
        Method::POST,
        "/v1/capabilities/request",
        Some(json!({
            "request_id": "cap-deny-1",
            "deployment": "prod",
            "host_id": "host-edge",
            "session_id": "sess-sec",
            "capability": "git_push",
            "resource": "origin/main",
            "justification": "   ",
            "estimated_cost_units": 50
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let deny_decision: BrokerDecision = serde_json::from_value(deny_val).expect("decode deny");
    assert!(matches!(deny_decision, BrokerDecision::Deny { .. }));

    // Valid request with justification forces approval awakeable and triggers ntfy webhook.
    let (status, req_val) = send_json(
        &router,
        Method::POST,
        "/v1/capabilities/request",
        Some(json!({
            "request_id": "cap-apr-1",
            "deployment": "prod",
            "host_id": "host-edge",
            "session_id": "sess-sec",
            "capability": "git_push",
            "resource": "origin/feat",
            "justification": "push reviewed control-plane patch",
            "estimated_cost_units": 120
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let decision: BrokerDecision = serde_json::from_value(req_val).expect("decode decision");
    let approval = match decision {
        BrokerDecision::RequireApproval(a) => a,
        other => panic!("expected RequireApproval, got {other:?}"),
    };
    assert_eq!(approval.effective_trust_mode, TrustMode::Untrusted);
    assert!(matches!(
        cp.restate().get(&approval.awakeable_id),
        Some(AwakeableState::Pending { .. })
    ));

    let alerts = captured_ntfy.lock().expect("lock").clone();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].approval_id, approval.approval_id);
    assert_eq!(alerts[0].capability, Capability::GitPush);

    // Operator approves the awakeable.
    let (status, resolved_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{}/resolve", approval.approval_id),
        Some(json!({
            "approved": true,
            "actor": "john"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resolved: vakhta_core::broker::ApprovalRequest =
        serde_json::from_value(resolved_val).expect("decode resolved");
    assert!(matches!(resolved.status, ApprovalStatus::Approved { .. }));
    assert!(matches!(
        cp.restate().get(&approval.awakeable_id),
        Some(AwakeableState::Resolved { .. })
    ));

    // Verify immutable audit log captured all 3 events.
    let (status, audit_val) = send_json(&router, Method::GET, "/v1/audit", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audit_val.as_array().expect("audit array").len(), 3);

    ntfy_server.abort();
}

#[tokio::test]
async fn dangerous_flag_quarantines_memory_and_admin_scrub_cleans_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open(snapshot_store, cas.clone(), notifier).expect("open cp");
    let router = build_router(cp);

    // Insert memory note stored in CAS with a summary block.
    let (status, note_val) = send_json(
        &router,
        Method::POST,
        "/v1/memory/notes",
        Some(json!({
            "session_id": "sess-bad-author",
            "scope": { "kind": "global" },
            "provenance": "trusted_agent",
            "content": "export SECRET_KEY=leaked-value",
            "embedding": [1.0, 0.0],
            "summary_block_id": "summary-sec-1",
            "store_in_cas": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let note: MemoryNote = serde_json::from_value(note_val).expect("decode note");
    let wire_id = note.id.to_wire();
    let cas_digest = note.cas_digest.clone().expect("cas digest stored");

    // Verify retrieval returns the note before flagging.
    let query_body = serde_json::to_value(MemoryQuery {
        requesting_session: SessionId::new("sess-reader"),
        scope: Scope::Global,
        query_text: "SECRET_KEY".to_string(),
        query_embedding: vec![1.0, 0.0],
        limit: 5,
        min_safety: 0.4,
        include_quarantined: false,
    })
    .expect("query json");
    let (status, results_val) = send_json(
        &router,
        Method::POST,
        "/v1/memory/query",
        Some(query_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let results: Vec<RankedMemory> = serde_json::from_value(results_val).expect("ranked");
    assert_eq!(results.len(), 1);

    // Flag note as dangerous -> immediately quarantined + alert emitted.
    let (status, fb_val) = send_json(
        &router,
        Method::POST,
        "/v1/memory/feedback",
        Some(json!({
            "note_id": wire_id,
            "rater_session": "sess-reader",
            "kind": "dangerous",
            "weight": 1.0,
            "reason": "contains leaked secret"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fb_val["quarantined"], true);
    assert!(fb_val["alert"].is_object());

    // Automatic retrieval no longer returns the quarantined note.
    let (status, results_after_flag) = send_json(
        &router,
        Method::POST,
        "/v1/memory/query",
        Some(query_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(results_after_flag.as_array().expect("arr").is_empty());

    // Admin confirms dangerous -> hard-tombstone + scrub memory & CAS.
    let (status, scrub_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/memory/scrub/{wire_id}"),
        Some(json!({
            "actor": "admin-john",
            "reason": "confirmed credential leak"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(scrub_val["invalidated_summary"], "summary-sec-1");
    assert_eq!(scrub_val["scrubbed_cas_digest"], cas_digest);

    // CAS object is tombstoned and unreadable.
    assert!(cas.is_tombstoned(&cas_digest));
    let cas_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/cas/{cas_digest}"))
        .body(Body::empty())
        .expect("cas req");
    let cas_resp = router.clone().oneshot(cas_req).await.expect("cas resp");
    assert_eq!(cas_resp.status(), StatusCode::GONE);

    // Even admin include_quarantined query never returns tombstoned scrubbed notes.
    let admin_query = serde_json::to_value(MemoryQuery {
        requesting_session: SessionId::new("sess-reader"),
        scope: Scope::Global,
        query_text: "SECRET_KEY".to_string(),
        query_embedding: vec![1.0, 0.0],
        limit: 5,
        min_safety: 0.0,
        include_quarantined: true,
    })
    .expect("admin query");
    let (status, results_after_scrub) =
        send_json(&router, Method::POST, "/v1/memory/query", Some(admin_query)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(results_after_scrub.as_array().expect("arr").is_empty());

    // Verify alert status transitioned to confirmed_dangerous.
    let (status, alerts_val) = send_json(&router, Method::GET, "/v1/memory/alerts", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(alerts_val[0]["status"]["state"], "confirmed_dangerous");
    let _ = QuarantineStatus::Tombstoned;
}

#[tokio::test]
async fn sticky_human_overrides_survive_automated_reclassification() {
    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open(snapshot_store, cas, notifier).expect("open cp");
    let router = build_router(cp);

    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-cls",
            "host_id": "host-a"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-cls/override",
        Some(json!({
            "group": "platform",
            "facet": "storage",
            "overridden_by": "john",
            "context_snippet": "CAS failover testing"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, cls_val) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-cls/classify",
        Some(json!({
            "group": "unrelated-auto",
            "facet": "misc",
            "description": "auto progress update",
            "progress": 0.8,
            "related_sessions": [],
            "updated_at_ms": 0
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cls_val["group"], "platform");
    assert_eq!(cls_val["facet"], "storage");
    assert_eq!(cls_val["description"], "auto progress update");
}
