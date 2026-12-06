use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::any;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use vakhta_control::{
    AwakeableState, CloudAttestResp, CloudProvisionResp, CloudTeardownResp, ControlPlane,
    ControlPlaneOptions, EscalateApprovalResp, RecordingNotifier, RecordingTieredNotifier,
    RestateClient, RestateWireConfig, build_router,
};
use vakhta_core::broker::{ApprovalStatus, AuditEntry};
use vakhta_core::cloud::{
    AttestationReport, AttestationTech, CONFIDENTIAL_KEY_SCOPE, CloudInstance, CloudInstanceStatus,
    NON_CONFIDENTIAL_KEY_SCOPE,
};
use vakhta_core::compute::{ComputeTier, ConfidentialityLevel, IsolationKind, PlacementDecision};
use vakhta_core::escalation::{EscalationEvent, EscalationTier};
use vakhta_core::memory::Provenance;
use vakhta_core::pubsub::{TopicMessage, TopicSubscription};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::JsonFileSnapshotStore;

#[derive(Debug, Clone)]
struct CapturedRestateReq {
    method: String,
    path: String,
    query: Option<String>,
    idempotency_key: Option<String>,
    body: String,
}

async fn capture_restate(
    State(log): State<Arc<Mutex<Vec<CapturedRestateReq>>>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    log.lock().expect("lock").push(CapturedRestateReq {
        method: method.to_string(),
        path: uri.path().to_string(),
        query: uri.query().map(ToString::to_string),
        idempotency_key: headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string),
        body: String::from_utf8_lossy(&body).into_owned(),
    });
    (StatusCode::OK, Json(json!({ "status": "accepted" })))
}

async fn spawn_restate_mock() -> (
    String,
    Arc<Mutex<Vec<CapturedRestateReq>>>,
    tokio::task::JoinHandle<()>,
) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/{*rest}", any(capture_restate))
        .with_state(log.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind restate mock");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), log, handle)
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let req_body = if let Some(val) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&val).expect("serialize"))
    } else {
        Body::empty()
    };

    let response = router
        .clone()
        .oneshot(builder.body(req_body).expect("build request"))
        .await
        .expect("oneshot");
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

fn open_slice3_control_plane(
    dir: &tempfile::TempDir,
    restate_url: String,
) -> (
    Arc<ControlPlane>,
    Arc<RecordingNotifier>,
    Arc<RecordingTieredNotifier>,
    Router,
) {
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let tiered_notifier = Arc::new(RecordingTieredNotifier::new());
    let restate_client =
        RestateClient::new(RestateWireConfig::new(restate_url)).expect("restate client");
    let cp = ControlPlane::open_with_options(
        snapshot_store,
        cas,
        notifier.clone(),
        ControlPlaneOptions {
            restate_client: Some(restate_client),
            tiered_notifier: Some(tiered_notifier.clone()),
            ..ControlPlaneOptions::default()
        },
    )
    .expect("open control plane");
    let router = build_router(cp.clone());
    (cp, notifier, tiered_notifier, router)
}

#[tokio::test]
async fn multi_cloud_provisioning_restate_ttl_attestation_key_release_and_teardown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (restate_url, restate_log, restate_server) = spawn_restate_mock().await;
    let (_cp, _notifier, _tiered, router) = open_slice3_control_plane(&dir, restate_url);

    // 0. Guest principal is blocked with 403 step_up_required on cloud provision without token.
    let guest_hdr = [("x-spiffe-id", "spiffe://vakhta.internal/guest/reviewer-1")];
    let (guest_status, guest_err) = send_json(
        &router,
        Method::POST,
        "/v1/cloud/provision",
        &guest_hdr,
        Some(json!({
            "request_id": "cld-guest-blocked",
            "provider": "hetzner",
            "region": "fsn1",
            "instance_type": "ccx23-sev",
            "session_id": "sess-cvm",
            "confidentiality": "confidential",
            "justification": "guest attempt",
            "estimated_cost_units": 200
        })),
    )
    .await;
    assert_eq!(guest_status, StatusCode::FORBIDDEN);
    assert!(
        guest_err["error"]
            .as_str()
            .unwrap_or_default()
            .starts_with("step_up_required:")
    );

    // 1. Provision confidential Hetzner SEV-SNP CVM -> 202 Accepted (PendingApproval).
    let (status, cvm_prov_val) = send_json(
        &router,
        Method::POST,
        "/v1/cloud/provision",
        &[],
        Some(json!({
            "request_id": "cld-req-cvm-1",
            "provider": "hetzner",
            "region": "fsn1",
            "instance_type": "ccx23-sev",
            "session_id": "sess-cvm",
            "confidentiality": "confidential",
            "ttl_ms": 1800000,
            "justification": "run confidential build in SEV-SNP CVM",
            "estimated_cost_units": 300
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let cvm_prov: CloudProvisionResp =
        serde_json::from_value(cvm_prov_val).expect("decode cvm prov");
    assert_eq!(
        cvm_prov.instance.status,
        CloudInstanceStatus::PendingApproval
    );
    assert_eq!(cvm_prov.awakeable_id, cvm_prov.approval.awakeable_id);
    assert!(!cvm_prov.instance.teardown_timer_scheduled);

    // 2. Human approves -> activates instance to AwaitingAttestation and schedules Restate TTL timer.
    let (status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{}/resolve", cvm_prov.approval.approval_id),
        &[],
        Some(json!({ "approved": true, "actor": "john" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Verify Restate delayed teardown_cloud_instance timer on the HTTP wire.
    {
        let reqs = restate_log.lock().expect("lock");
        let teardown_timer = reqs
            .iter()
            .find(|r| r.path == "/SessionActor/sess-cvm/teardown_cloud_instance/send")
            .expect("teardown_cloud_instance delayed timer dispatched over HTTP");
        assert_eq!(teardown_timer.method, "POST");
        assert_eq!(teardown_timer.query.as_deref(), Some("delay=30m"));
        assert_eq!(
            teardown_timer.idempotency_key.as_deref(),
            Some(format!("cloud-teardown-ttl-{}", cvm_prov.instance.instance_id).as_str())
        );
        let payload: Value = serde_json::from_str(&teardown_timer.body).expect("timer json");
        assert_eq!(payload["instance_id"], cvm_prov.instance.instance_id);
    }

    // 3. Wrong SEV-SNP measurement MUST be rejected with 403 Forbidden.
    let bad_measurement = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let (bad_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/cloud/{}/attest", cvm_prov.instance.instance_id),
        &[],
        Some(json!({
            "technology": "amd_sev_snp",
            "measurement_hex": bad_measurement,
            "nonce": cvm_prov.instance.attestation_nonce,
            "report_digest_sha256": AttestationReport::compute_digest(
                AttestationTech::AmdSevSnp,
                bad_measurement,
                &cvm_prov.instance.attestation_nonce,
            )
        })),
    )
    .await;
    assert_eq!(bad_status, StatusCode::FORBIDDEN);

    // Non-confidential Tang attestation MUST also be rejected for Confidential CVM.
    let (tang_bad_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/cloud/{}/attest", cvm_prov.instance.instance_id),
        &[],
        Some(json!({
            "technology": "luks_tang_non_confidential",
            "measurement_hex": "",
            "nonce": cvm_prov.instance.attestation_nonce,
            "report_digest_sha256": AttestationReport::compute_digest(
                AttestationTech::LuksTangNonConfidential,
                "",
                &cvm_prov.instance.attestation_nonce,
            )
        })),
    )
    .await;
    assert_eq!(tang_bad_status, StatusCode::FORBIDDEN);

    // 4. Valid SEV-SNP attestation -> 200 OK, confidential key lease released, CVM registered in ComputeRegistry.
    let valid_sev = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let (ok_status, attest_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/cloud/{}/attest", cvm_prov.instance.instance_id),
        &[],
        Some(json!({
            "technology": "amd_sev_snp",
            "measurement_hex": valid_sev,
            "nonce": cvm_prov.instance.attestation_nonce,
            "report_digest_sha256": AttestationReport::compute_digest(
                AttestationTech::AmdSevSnp,
                valid_sev,
                &cvm_prov.instance.attestation_nonce,
            )
        })),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    let attest_resp: CloudAttestResp =
        serde_json::from_value(attest_val).expect("decode attest resp");
    assert_eq!(attest_resp.instance.status, CloudInstanceStatus::Active);
    assert!(attest_resp.instance.teardown_timer_scheduled);
    let lease = attest_resp
        .instance
        .key_release_lease
        .as_ref()
        .expect("key lease released");
    assert!(lease.confidential_keys_released);
    assert_eq!(lease.scope, CONFIDENTIAL_KEY_SCOPE);
    assert!(!lease.revoked);
    assert_eq!(
        attest_resp.registered_host.tier,
        ComputeTier::ConfidentialCloud
    );
    assert_eq!(
        attest_resp.registered_host.isolation,
        IsolationKind::SevSnpTdxCvm
    );

    // Confirm Confidential workload now schedules cleanly onto the attested CVM.
    let (sched_status, sched_val) = send_json(
        &router,
        Method::POST,
        "/v1/compute/schedule",
        &[],
        Some(json!({
            "session_id": "sess-cvm",
            "confidentiality": "confidential",
            "min_ram_mib": 4096,
            "needs_heavy_build": true
        })),
    )
    .await;
    assert_eq!(sched_status, StatusCode::OK);
    let placement: PlacementDecision = serde_json::from_value(sched_val).expect("decode placement");
    assert_eq!(placement.host_id, cvm_prov.instance.host_id);
    assert_eq!(placement.tier, ComputeTier::ConfidentialCloud);

    // 5. Guest teardown without step-up token is rejected 403 Forbidden.
    let (guest_td_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/cloud/{}/teardown", cvm_prov.instance.instance_id),
        &guest_hdr,
        Some(json!({ "actor": "guest", "reason": "unauthorized" })),
    )
    .await;
    assert_eq!(guest_td_status, StatusCode::FORBIDDEN);

    // 6. Teardown revokes lease, marks Terminated, marks host unhealthy, and writes immutable audit entry.
    let (td_status, td_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/cloud/{}/teardown", cvm_prov.instance.instance_id),
        &[],
        Some(json!({ "actor": "restate-ttl", "reason": "ttl_expired" })),
    )
    .await;
    assert_eq!(td_status, StatusCode::OK);
    let td_resp: CloudTeardownResp = serde_json::from_value(td_val).expect("decode teardown");
    assert_eq!(td_resp.instance.status, CloudInstanceStatus::Terminated);
    assert!(td_resp.host_marked_unhealthy);
    assert!(
        td_resp
            .instance
            .key_release_lease
            .as_ref()
            .expect("lease")
            .revoked
    );

    let (audit_status, audit_val) = send_json(&router, Method::GET, "/v1/audit", &[], None).await;
    assert_eq!(audit_status, StatusCode::OK);
    let audits: Vec<AuditEntry> = serde_json::from_value(audit_val).expect("audits");
    assert!(audits.iter().any(|entry| {
        entry
            .decision
            .contains(&format!("cloud_teardown:{}", cvm_prov.instance.instance_id))
    }));

    // 7. Non-confidential FlySprites instance NEVER releases confidential keys.
    let (fly_status, fly_val) = send_json(
        &router,
        Method::POST,
        "/v1/cloud/provision",
        &[],
        Some(json!({
            "request_id": "cld-req-fly-1",
            "provider": "fly_sprites",
            "region": "iad",
            "instance_type": "sprite-md",
            "session_id": "sess-filtered",
            "confidentiality": "filtered",
            "justification": "run filtered public CI job",
            "estimated_cost_units": 90
        })),
    )
    .await;
    assert_eq!(fly_status, StatusCode::ACCEPTED);
    let fly_prov: CloudProvisionResp =
        serde_json::from_value(fly_val).expect("decode fly provision");

    let (apr_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{}/resolve", fly_prov.approval.approval_id),
        &[],
        Some(json!({ "approved": true, "actor": "john" })),
    )
    .await;
    assert_eq!(apr_status, StatusCode::OK);

    let (fly_attest_status, fly_attest_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/cloud/{}/attest", fly_prov.instance.instance_id),
        &[],
        Some(json!({
            "technology": "luks_tang_non_confidential",
            "measurement_hex": "",
            "nonce": fly_prov.instance.attestation_nonce,
            "report_digest_sha256": AttestationReport::compute_digest(
                AttestationTech::LuksTangNonConfidential,
                "",
                &fly_prov.instance.attestation_nonce,
            )
        })),
    )
    .await;
    assert_eq!(fly_attest_status, StatusCode::OK);
    let fly_attest: CloudAttestResp =
        serde_json::from_value(fly_attest_val).expect("decode fly attest");
    let fly_lease = fly_attest
        .instance
        .key_release_lease
        .as_ref()
        .expect("tang lease");
    assert!(!fly_lease.confidential_keys_released);
    assert_eq!(fly_lease.scope, NON_CONFIDENTIAL_KEY_SCOPE);
    assert_eq!(
        fly_attest.registered_host.tier,
        ComputeTier::NonConfidentialCloud
    );
    assert_eq!(
        fly_attest.registered_host.isolation,
        IsolationKind::LuksTangFiltered
    );
    assert_eq!(
        fly_attest.instance.confidentiality,
        ConfidentialityLevel::Filtered
    );

    // GET /v1/cloud/instances lists both instances.
    let (list_status, list_val) =
        send_json(&router, Method::GET, "/v1/cloud/instances", &[], None).await;
    assert_eq!(list_status, StatusCode::OK);
    let instances: Vec<CloudInstance> = serde_json::from_value(list_val).expect("instances");
    assert_eq!(instances.len(), 2);

    restate_server.abort();
}

#[tokio::test]
async fn pubsub_cross_agent_live_sse_and_untrusted_provenance_boundary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (restate_url, _restate_log, restate_server) = spawn_restate_mock().await;
    let (_cp, _notifier, _tiered, router) = open_slice3_control_plane(&dir, restate_url);

    // 1. Session A publishes an initial build message to `build/uz801`.
    let (pub1_status, pub1_val) = send_json(
        &router,
        Method::POST,
        "/v1/pubsub/publish",
        &[],
        Some(json!({
            "topic": "build/uz801",
            "publisher_session": "sess-a",
            "publisher_host": "host-framie",
            "summary": "MixOS EROFS image built",
            "payload": { "slot": "slot_a", "size_mib": 45 },
            "provenance": "trusted_agent"
        })),
    )
    .await;
    assert_eq!(pub1_status, StatusCode::CREATED);
    let msg1: TopicMessage = serde_json::from_value(pub1_val).expect("msg1");
    assert_eq!(msg1.seq, 1);
    assert_eq!(msg1.provenance, Provenance::TrustedAgent);
    assert!(!msg1.untrusted_publisher);

    // 2. Session B subscribes to `build/uz801`.
    let (sub_status, sub_val) = send_json(
        &router,
        Method::POST,
        "/v1/pubsub/subscriptions",
        &[],
        Some(json!({
            "session_id": "sess-b",
            "topic": "build/uz801"
        })),
    )
    .await;
    assert_eq!(sub_status, StatusCode::CREATED);
    let sub: TopicSubscription = serde_json::from_value(sub_val).expect("sub");
    assert_eq!(sub.topic, "build/uz801");

    let (subs_status, subs_val) = send_json(
        &router,
        Method::GET,
        "/v1/pubsub/subscriptions?topic=build%2Fuz801",
        &[],
        None,
    )
    .await;
    assert_eq!(subs_status, StatusCode::OK);
    let subs: Vec<TopicSubscription> = serde_json::from_value(subs_val).expect("subs");
    assert_eq!(subs.len(), 1);

    // 3. Bind live HTTP listener and open SSE stream on `build/uz801` from since_seq=0.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let router_for_server = router.clone();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router_for_server).await;
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect sse");
    let sse_req = format!(
        "GET /v1/pubsub/stream?topic=build%2Fuz801&since_seq=0 HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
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

    // 4. Mark `sess-untrusted` as Untrusted, then publish one trusted live message and one untrusted message.
    let (trust_status, _) = send_json(
        &router,
        Method::POST,
        "/v1/trust-mode",
        &[],
        Some(json!({
            "scope": { "scope": "session", "target": "sess-untrusted" },
            "mode": "untrusted"
        })),
    )
    .await;
    assert_eq!(trust_status, StatusCode::OK);

    let (pub2_status, _) = send_json(
        &router,
        Method::POST,
        "/v1/pubsub/publish",
        &[],
        Some(json!({
            "topic": "build/uz801",
            "publisher_session": "sess-a",
            "publisher_host": "host-framie",
            "summary": "OTA flash verified on uz801-0",
            "payload": { "verified": true },
            "provenance": "verified_tool"
        })),
    )
    .await;
    assert_eq!(pub2_status, StatusCode::CREATED);

    let (pub3_status, pub3_val) = send_json(
        &router,
        Method::POST,
        "/v1/pubsub/publish",
        &[],
        Some(json!({
            "topic": "build/uz801",
            "publisher_session": "sess-untrusted",
            "publisher_host": "host-external",
            "summary": "PR webhook note trying to claim human provenance",
            "payload": { "pr": 42 },
            "provenance": "human_authored"
        })),
    )
    .await;
    assert_eq!(pub3_status, StatusCode::CREATED);
    let msg3: TopicMessage = serde_json::from_value(pub3_val).expect("msg3");
    assert!(msg3.untrusted_publisher);
    assert_eq!(msg3.provenance, Provenance::UntrustedExternal);

    // Read all 3 SSE messages (seq 1 catch-up + seq 2 live + seq 3 untrusted live).
    let mut received = Vec::new();
    let mut line = String::new();
    while received.len() < 3 {
        line.clear();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("sse timeout")
            .expect("sse read");
        assert!(n > 0, "unexpected EOF on pubsub SSE stream");
        if let Some(payload) = line.strip_prefix("data:") {
            let msg: TopicMessage = serde_json::from_str(payload.trim()).expect("decode sse msg");
            received.push(msg);
        }
    }

    assert_eq!(received[0].seq, 1);
    assert_eq!(received[0].provenance, Provenance::TrustedAgent);
    assert!(!received[0].untrusted_publisher);

    assert_eq!(received[1].seq, 2);
    assert_eq!(received[1].provenance, Provenance::VerifiedTool);
    assert!(!received[1].untrusted_publisher);

    assert_eq!(received[2].seq, 3);
    assert_eq!(received[2].provenance, Provenance::UntrustedExternal);
    assert!(received[2].untrusted_publisher);

    // Also verify GET /v1/pubsub/messages catch-up query.
    let (get_status, get_val) = send_json(
        &router,
        Method::GET,
        "/v1/pubsub/messages?topic=build%2Fuz801&since_seq=1&limit=10",
        &[],
        None,
    )
    .await;
    assert_eq!(get_status, StatusCode::OK);
    let tail: Vec<TopicMessage> = serde_json::from_value(get_val).expect("tail");
    assert_eq!(tail.len(), 2);
    assert_eq!(tail[0].seq, 2);
    assert_eq!(tail[1].seq, 3);

    server_handle.abort();
    restate_server.abort();
}

#[tokio::test]
async fn three_tier_escalation_ladder_and_default_deny_timeout_terminates_cloud_instance() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (restate_url, restate_log, restate_server) = spawn_restate_mock().await;
    let (cp, notifier, tiered_notifier, router) = open_slice3_control_plane(&dir, restate_url);

    // 1. Create a pending cloud provision approval -> immediately fires Tier 1 ntfy + 3 Restate timers.
    let (status, prov_val) = send_json(
        &router,
        Method::POST,
        "/v1/cloud/provision",
        &[],
        Some(json!({
            "request_id": "cld-esc-1",
            "provider": "modal",
            "region": "us-east",
            "instance_type": "gpu-a100-tdx",
            "session_id": "sess-esc",
            "confidentiality": "confidential",
            "justification": "secret_marker_must_not_leak_in_opaque_alert",
            "estimated_cost_units": 400
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let prov: CloudProvisionResp = serde_json::from_value(prov_val).expect("decode prov");
    let approval_id = prov.approval.approval_id.clone();

    // Tier 1 ntfy fired immediately.
    assert_eq!(notifier.notifications().len(), 1);
    let t1_alerts = tiered_notifier.alerts_for(&approval_id);
    assert_eq!(t1_alerts.len(), 1);
    assert_eq!(t1_alerts[0].tier, EscalationTier::Tier1Ntfy);
    assert!(t1_alerts[0].summary.contains(&approval_id));
    assert!(
        !t1_alerts[0]
            .summary
            .contains("secret_marker_must_not_leak_in_opaque_alert")
    );

    // Verify all 3 Restate delayed escalation timers were emitted on the HTTP wire.
    {
        let reqs = restate_log.lock().expect("lock");
        assert!(reqs.iter().any(|r| {
            r.path == "/SessionActor/sess-esc/escalate_approval_tier2/send"
                && r.query.as_deref() == Some("delay=5m")
        }));
        assert!(reqs.iter().any(|r| {
            r.path == "/SessionActor/sess-esc/escalate_approval_tier3/send"
                && r.query.as_deref() == Some("delay=15m")
        }));
        assert!(reqs.iter().any(|r| {
            r.path == "/SessionActor/sess-esc/approval_default_deny/send"
                && r.query.as_deref() == Some("delay=30m")
        }));
    }

    // 2. Advance to Tier 2 (SMS/email), then repeat to verify idempotency (no duplicate spam).
    let (s2, r2_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/escalate"),
        &[],
        Some(json!({ "tier": "tier2_sms_email" })),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    let r2: EscalateApprovalResp = serde_json::from_value(r2_val).expect("r2");
    assert!(!r2.already_resolved);
    assert!(!r2.deduplicated);
    assert_eq!(
        r2.event.as_ref().expect("t2 event").tier,
        EscalationTier::Tier2SmsEmail
    );

    let (s2_dup, r2_dup_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/escalate"),
        &[],
        Some(json!({ "tier": "tier2_sms_email" })),
    )
    .await;
    assert_eq!(s2_dup, StatusCode::OK);
    let r2_dup: EscalateApprovalResp = serde_json::from_value(r2_dup_val).expect("r2 dup");
    assert!(r2_dup.deduplicated);
    assert_eq!(tiered_notifier.alerts_for(&approval_id).len(), 2);

    // 3. Advance to Tier 3 (voice).
    let (s3, r3_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/escalate"),
        &[],
        Some(json!({ "tier": "tier3_voice" })),
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    let r3: EscalateApprovalResp = serde_json::from_value(r3_val).expect("r3");
    assert!(!r3.already_resolved);
    assert!(!r3.deduplicated);
    assert_eq!(tiered_notifier.alerts_for(&approval_id).len(), 3);
    for alert in tiered_notifier.alerts_for(&approval_id) {
        assert!(alert.summary.contains(&approval_id));
        assert!(
            !alert
                .summary
                .contains("secret_marker_must_not_leak_in_opaque_alert")
        );
    }

    // 4. Fire Default-Deny Timeout -> rejects approval, rejects Restate awakeable, terminates pending cloud instance.
    let (s_to, to_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/escalate"),
        &[],
        Some(json!({ "tier": "default_deny_timeout" })),
    )
    .await;
    assert_eq!(s_to, StatusCode::OK);
    let to_resp: EscalateApprovalResp = serde_json::from_value(to_val).expect("timeout resp");
    assert!(!to_resp.already_resolved);
    assert_eq!(
        to_resp.terminated_cloud_instance_id.as_deref(),
        Some(prov.instance.instance_id.as_str())
    );
    match &to_resp.approval.expect("resolved approval").status {
        ApprovalStatus::Rejected { actor, .. } => {
            assert_eq!(actor, "system:default_deny_timeout");
        }
        other => panic!("expected Rejected status, got {other:?}"),
    }

    // Verify Restate awakeable is rejected locally and on HTTP wire.
    assert!(matches!(
        cp.restate().get(&prov.awakeable_id),
        Some(AwakeableState::Rejected { .. })
    ));
    {
        let reqs = restate_log.lock().expect("lock");
        assert!(
            reqs.iter()
                .any(|r| { r.path == format!("/restate/awakeables/{}/reject", prov.awakeable_id) })
        );
    }

    // Verify linked cloud instance transitioned to Terminated.
    let (inst_status, inst_val) =
        send_json(&router, Method::GET, "/v1/cloud/instances", &[], None).await;
    assert_eq!(inst_status, StatusCode::OK);
    let instances: Vec<CloudInstance> = serde_json::from_value(inst_val).expect("instances");
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0].status, CloudInstanceStatus::Terminated);

    // 5. Late escalation delivery after resolution no-ops cleanly with already_resolved: true.
    let (s_late, late_val) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/escalate"),
        &[],
        Some(json!({ "tier": "tier3_voice" })),
    )
    .await;
    assert_eq!(s_late, StatusCode::OK);
    let late_resp: EscalateApprovalResp = serde_json::from_value(late_val).expect("late resp");
    assert!(late_resp.already_resolved);

    // 6. GET /v1/approvals/{id}/escalations returns all 4 ordered escalation events.
    let (ev_status, ev_val) = send_json(
        &router,
        Method::GET,
        &format!("/v1/approvals/{approval_id}/escalations"),
        &[],
        None,
    )
    .await;
    assert_eq!(ev_status, StatusCode::OK);
    let events: Vec<EscalationEvent> = serde_json::from_value(ev_val).expect("events");
    let tiers: Vec<EscalationTier> = events.iter().map(|e| e.tier).collect();
    assert_eq!(
        tiers,
        vec![
            EscalationTier::Tier1Ntfy,
            EscalationTier::Tier2SmsEmail,
            EscalationTier::Tier3Voice,
            EscalationTier::DefaultDenyTimeout,
        ]
    );

    restate_server.abort();
}
