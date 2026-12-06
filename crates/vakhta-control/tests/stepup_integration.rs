use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vakhta_control::{ControlPlane, RecordingNotifier, build_router};
use vakhta_core::broker::{BrokerDecision, Capability};
use vakhta_core::memory::MemoryNote;
use vakhta_core::stepup::{StepUpChallenge, StepUpChallengeStatus, StepUpGrant};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::JsonFileSnapshotStore;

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
async fn guest_observe_succeeds_and_privileged_mutations_require_human_verified_stepup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("primary")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open(snapshot_store.clone(), cas.clone(), notifier.clone())
        .expect("open control plane");
    let router = build_router(cp);

    let guest_uri = "spiffe://vakhta.internal/guest/reviewer-1";
    let human_uri = "spiffe://vakhta.internal/human/john";
    let guest_hdr = [("x-spiffe-id", guest_uri)];
    let human_hdr = [("x-spiffe-id", human_uri)];

    // Seed session, pending approval, and quarantined memory note as owned operator.
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        &[],
        Some(json!({
            "session_id": "sess-stepup",
            "host_id": "host-a"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, decision_json) = send_json(
        &router,
        Method::POST,
        "/v1/capabilities/request",
        &[],
        Some(json!({
            "request_id": "req-prov-1",
            "host_id": "host-a",
            "session_id": "sess-stepup",
            "capability": Capability::ProvisionCompute,
            "resource": "gpu-box-1",
            "justification": "run benchmark",
            "estimated_cost_units": 50
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let decision: BrokerDecision = serde_json::from_value(decision_json).expect("decode decision");
    let approval_id = match decision {
        BrokerDecision::RequireApproval(apr) => apr.approval_id,
        other => panic!("expected pending approval, got {other:?}"),
    };

    let (status, note_json) = send_json(
        &router,
        Method::POST,
        "/v1/memory/notes",
        &[],
        Some(json!({
            "session_id": "sess-stepup",
            "scope": { "kind": "global" },
            "provenance": "untrusted_source",
            "content": "potentially unsafe command",
            "store_in_cas": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let note: MemoryNote = serde_json::from_value(note_json).expect("decode note");
    let note_wire = note.id.to_wire();

    // 1. Guest can observe read-only endpoints without step-up.
    let (status, sessions_json) =
        send_json(&router, Method::GET, "/v1/sessions", &guest_hdr, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sessions_json.as_array().expect("sessions array").len(), 1);

    // 2. Guest is rejected 403 Forbidden on all 4 privileged mutations without a step-up token.
    let (status, err) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-stepup/steer",
        &guest_hdr,
        Some(json!({
            "request_id": "steer-guest-1",
            "prompt": "do something",
            "requested_by": "guest"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("step_up_required:")
    );

    let (status, err) = send_json(
        &router,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/resolve"),
        &guest_hdr,
        Some(json!({ "approved": true, "actor": "guest" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("step_up_required:")
    );

    let (status, err) = send_json(
        &router,
        Method::POST,
        "/v1/trust-mode",
        &guest_hdr,
        Some(json!({
            "scope": { "scope": "global" },
            "mode": "untrusted"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("step_up_required:")
    );

    let (status, err) = send_json(
        &router,
        Method::POST,
        &format!("/v1/memory/scrub/{note_wire}"),
        &guest_hdr,
        Some(json!({ "actor": "guest", "reason": "cleanup" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("step_up_required:")
    );

    // 3. Guest requests a step-up challenge for steering `sess-stepup`; notifier alerts operator.
    let before_notifs = notifier.notifications().len();
    let (status, challenge_json) = send_json(
        &router,
        Method::POST,
        "/v1/stepup/challenge",
        &guest_hdr,
        Some(json!({
            "guest_spiffe_id": guest_uri,
            "action": "steer_session",
            "resource": "sess-stepup",
            "justification": "pair-debugging failing build"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let challenge: StepUpChallenge =
        serde_json::from_value(challenge_json).expect("decode challenge");
    assert_eq!(challenge.status, StepUpChallengeStatus::Pending);

    let notifs = notifier.notifications();
    assert_eq!(notifs.len(), before_notifs + 1);
    let latest = notifs.last().expect("stepup notification");
    assert_eq!(latest.approval_id, challenge.challenge_id);
    assert!(latest.resource.contains("steer_session"));

    let (status, list_json) = send_json(
        &router,
        Method::GET,
        "/v1/stepup/challenges",
        &human_hdr,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let listed: Vec<StepUpChallenge> = serde_json::from_value(list_json).expect("decode list");
    assert!(
        listed
            .iter()
            .any(|c| c.challenge_id == challenge.challenge_id)
    );

    // 4. Guest cannot self-verify its own challenge (403 Forbidden).
    let (status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/stepup/{}/verify", challenge.challenge_id),
        &guest_hdr,
        Some(json!({
            "approver_spiffe_id": guest_uri,
            "method": "second_device_approval"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Guest also cannot spoof a human approver in the body while presenting a guest header.
    let (status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/stepup/{}/verify", challenge.challenge_id),
        &guest_hdr,
        Some(json!({
            "approver_spiffe_id": human_uri,
            "method": "hardware_fido2_assertion"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 5. Owned human verifies the challenge and receives a short-lived StepUpGrant.
    let (status, grant_json) = send_json(
        &router,
        Method::POST,
        &format!("/v1/stepup/{}/verify", challenge.challenge_id),
        &human_hdr,
        Some(json!({
            "method": "hardware_fido2_assertion",
            "grant_ttl_secs": 300
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let grant: StepUpGrant = serde_json::from_value(grant_json).expect("decode grant");

    // 6. Guest repeats steer with `X-Step-Up-Token` and succeeds 200 OK.
    let guest_with_token = [
        ("x-spiffe-id", guest_uri),
        ("x-step-up-token", grant.token.as_str()),
    ];
    let (status, steer_json) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-stepup/steer",
        &guest_with_token,
        Some(json!({
            "request_id": "steer-guest-ok",
            "prompt": "run focused test",
            "requested_by": guest_uri
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(steer_json["deduplicated"], Value::Bool(false));
    assert!(steer_json["delta"].is_object());

    // 7. Wrong-action token is rejected 403 Forbidden (both trust-mode and deep archive search).
    let (status, err) = send_json(
        &router,
        Method::GET,
        "/v1/search?q=note&deep=true&session_id=sess-stepup",
        &guest_with_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("step_up_required:")
    );

    let (status, err) = send_json(
        &router,
        Method::POST,
        "/v1/trust-mode",
        &guest_with_token,
        Some(json!({
            "scope": { "scope": "global" },
            "mode": "untrusted"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("step_up_required:")
    );

    // 8. Grant survives ControlPlane restart via persisted snapshot.
    let cp_restarted =
        ControlPlane::open(snapshot_store, cas, notifier).expect("reopen control plane");
    let restarted_router = build_router(cp_restarted);
    let (status, _) = send_json(
        &restarted_router,
        Method::POST,
        "/v1/sessions/sess-stepup/steer",
        &guest_with_token,
        Some(json!({
            "request_id": "steer-guest-after-restart",
            "prompt": "check status",
            "requested_by": guest_uri
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 9. Short-lived 1-second token expires and is rejected 403 Forbidden.
    let (status, short_ch_json) = send_json(
        &restarted_router,
        Method::POST,
        "/v1/stepup/challenge",
        &guest_hdr,
        Some(json!({
            "action": "set_trust_mode",
            "resource": "global"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let short_ch: StepUpChallenge =
        serde_json::from_value(short_ch_json).expect("decode short challenge");

    let (status, short_grant_json) = send_json(
        &restarted_router,
        Method::POST,
        &format!("/v1/stepup/{}/verify", short_ch.challenge_id),
        &human_hdr,
        Some(json!({
            "method": "second_device_approval",
            "grant_ttl_secs": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let short_grant: StepUpGrant =
        serde_json::from_value(short_grant_json).expect("decode short grant");

    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let (status, err) = send_json(
        &restarted_router,
        Method::POST,
        "/v1/trust-mode",
        &[
            ("x-spiffe-id", guest_uri),
            ("x-step-up-token", short_grant.token.as_str()),
        ],
        Some(json!({
            "scope": { "scope": "global" },
            "mode": "untrusted"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(err["error"].as_str().unwrap_or("").contains("expired"));
}
