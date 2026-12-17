use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vakhta_control::{
    ControlPlane, ControlPlaneOptions, OpenBaoClient, OpenBaoConfig, RecordingNotifier,
    build_router, host_matches_auto_renew_pattern,
};
use vakhta_core::session::HostId;
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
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

fn build_test_router() -> (tempfile::TempDir, Arc<ControlPlane>, Router) {
    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem-cas")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open(snapshot_store, cas, notifier).expect("open control plane");
    let router = build_router(cp.clone());
    (dir, cp, router)
}

#[tokio::test]
async fn hostless_session_claimed_by_runner_and_persists_checkpoint() {
    let (_dir, _cp, router) = build_test_router();

    // Create a hostless session with no explicit session_id or host_id and an initial prompt.
    let (status, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "initial_prompt": "inspect repository status"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "create failed: {created}");

    let session_id = created["session"]["session_id"]
        .as_str()
        .expect("generated session_id")
        .to_string();
    let parts: Vec<&str> = session_id.split('-').collect();
    assert!(
        parts.len() == 4
            && parts[..3]
                .iter()
                .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase()))
            && !parts[3].is_empty()
            && parts[3].chars().all(|c| c.is_ascii_digit()),
        "expected generated noun-adj-noun-number id, got {session_id}"
    );
    assert_eq!(created["session"]["host_id"], HostId::UNASSIGNED);
    assert_eq!(created["session"]["status"], "pending");
    assert_eq!(created["session"]["epoch"], 1);

    // Runner A registers and polls to claim the Pending session at epoch 1.
    let (reg_status, reg_body) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-a",
            "capabilities": ["pty", "steer"],
            "lease_ttl_ms": 10_000,
            "max_concurrency": 4
        })),
    )
    .await;
    assert_eq!(reg_status, StatusCode::OK, "register failed: {reg_body}");
    assert_eq!(reg_body["host_id"], "runner-a");

    let (poll_status, poll_body) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-a",
            "timeout_ms": 1_000
        })),
    )
    .await;
    assert_eq!(poll_status, StatusCode::OK, "poll failed: {poll_body}");
    assert_eq!(poll_body["work"]["kind"], "steer");
    assert_eq!(poll_body["work"]["session_id"], session_id);
    assert_eq!(poll_body["work"]["epoch"], 1);
    assert_eq!(poll_body["work"]["prompt"], "inspect repository status");
    assert!(poll_body["work"]["checkpoint_cas_digest"].is_null());

    // Runner A posts a TurnDigest with checkpoint_text.
    let checkpoint_payload = "turn 1 checkpoint state: repo clean";
    let (delta_status, delta_body) = send_json(
        &router,
        Method::POST,
        &format!("/v1/sessions/{session_id}/deltas"),
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "inspected repository status",
            "checkpoint_text": checkpoint_payload,
            "payload": {"step": 1}
        })),
    )
    .await;
    assert_eq!(delta_status, StatusCode::OK, "delta failed: {delta_body}");

    // Verify the session is now active on runner-a and checkpoint_cas_digest resolves in CAS.
    let (get_status, fetched) = send_json(
        &router,
        Method::GET,
        &format!("/v1/sessions/{session_id}"),
        None,
    )
    .await;
    assert_eq!(get_status, StatusCode::OK);
    assert_eq!(fetched["session"]["host_id"], "runner-a");
    assert_eq!(fetched["session"]["status"], "active");
    assert_eq!(fetched["session"]["epoch"], 1);
    let digest = fetched["session"]["checkpoint_cas_digest"]
        .as_str()
        .expect("checkpoint_cas_digest saved")
        .to_string();
    assert!(!digest.is_empty());

    let cas_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/cas/{digest}"))
                .body(Body::empty())
                .expect("cas request"),
        )
        .await
        .expect("cas oneshot");
    assert_eq!(cas_resp.status(), StatusCode::OK);
    let cas_bytes = cas_resp
        .into_body()
        .collect()
        .await
        .expect("cas body")
        .to_bytes();
    assert_eq!(cas_bytes.as_ref(), checkpoint_payload.as_bytes());
}

#[tokio::test]
async fn expired_runner_triggers_automatic_failover_fencing_and_checkpoint_handoff() {
    let (_dir, _cp, router) = build_test_router();

    // Create hostless session with an initial prompt.
    let (status, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "initial_prompt": "start build"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let session_id = created["session"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    // Runner A registers with a short 50ms lease TTL and claims the session.
    let (reg_a, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-a",
            "capabilities": ["pty", "steer"],
            "lease_ttl_ms": 50,
            "max_concurrency": 2
        })),
    )
    .await;
    assert_eq!(reg_a, StatusCode::OK);

    let (poll_a, work_a) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-a",
            "timeout_ms": 500
        })),
    )
    .await;
    assert_eq!(poll_a, StatusCode::OK);
    assert_eq!(work_a["work"]["kind"], "steer");
    assert_eq!(work_a["work"]["epoch"], 1);

    // Runner A saves a checkpoint at epoch 1.
    let (delta_a, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/sessions/{session_id}/deltas"),
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "build step 1 complete",
            "checkpoint_text": "checkpoint-after-step-1"
        })),
    )
    .await;
    assert_eq!(delta_a, StatusCode::OK);

    let (_, session_after_a) = send_json(
        &router,
        Method::GET,
        &format!("/v1/sessions/{session_id}"),
        None,
    )
    .await;
    let saved_digest = session_after_a["session"]["checkpoint_cas_digest"]
        .as_str()
        .expect("checkpoint digest")
        .to_string();

    // Runner B registers with a healthy lease while Runner A stops heartbeating.
    let (reg_b, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-b",
            "capabilities": ["pty", "steer"],
            "lease_ttl_ms": 10_000,
            "max_concurrency": 2
        })),
    )
    .await;
    assert_eq!(reg_b, StatusCode::OK);

    // Wait past Runner A's 50ms lease TTL.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // GET /v1/runners reports runner-a as alive=false before reaping.
    let (list_status, runners) = send_json(&router, Method::GET, "/v1/runners", None).await;
    assert_eq!(list_status, StatusCode::OK);
    let runner_a_view = runners
        .as_array()
        .expect("runners array")
        .iter()
        .find(|r| r["host_id"] == "runner-a")
        .expect("runner-a listed");
    assert_eq!(runner_a_view["alive"], false);

    // Enqueue the next steering prompt for the session.
    let (steer_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/sessions/{session_id}/steer"),
        Some(json!({
            "request_id": "steer-after-crash",
            "prompt": "continue build step 2"
        })),
    )
    .await;
    assert_eq!(steer_status, StatusCode::OK);

    // Runner B polls: Runner A is reaped, the session is released & re-claimed by Runner B at epoch > 1,
    // and Runner B receives the steer work item with checkpoint_cas_digest preserved.
    let (poll_b, work_b) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-b",
            "timeout_ms": 1_000
        })),
    )
    .await;
    assert_eq!(poll_b, StatusCode::OK, "runner-b poll failed: {work_b}");
    assert_eq!(work_b["work"]["kind"], "steer");
    assert_eq!(work_b["work"]["session_id"], session_id);
    assert_eq!(work_b["work"]["request_id"], "steer-after-crash");
    assert_eq!(work_b["work"]["prompt"], "continue build step 2");
    assert_eq!(work_b["work"]["checkpoint_cas_digest"], saved_digest);
    let new_epoch = work_b["work"]["epoch"].as_u64().expect("new epoch u64");
    assert!(new_epoch > 1, "expected epoch > 1, got {new_epoch}");

    // Stale delta from dead Runner A at epoch 1 is rejected with 409 Conflict.
    let (stale_status, stale_body) = send_json(
        &router,
        Method::POST,
        &format!("/v1/sessions/{session_id}/deltas"),
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "zombie write from runner-a"
        })),
    )
    .await;
    assert_eq!(
        stale_status,
        StatusCode::CONFLICT,
        "stale epoch must return 409: {stale_body}"
    );

    // Runner B writes cleanly at the new epoch.
    let (fresh_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/sessions/{session_id}/deltas"),
        Some(json!({
            "epoch": new_epoch,
            "kind": "turn_digest",
            "summary": "build step 2 complete on runner-b"
        })),
    )
    .await;
    assert_eq!(fresh_status, StatusCode::OK);
}

#[tokio::test]
async fn remote_pty_rpc_routes_for_pending_on_demand_and_leased_sessions() {
    let (_dir, _cp, router) = build_test_router();

    // Register Runner B as the live runner in the pool.
    let (reg_status, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-b",
            "capabilities": ["pty"],
            "lease_ttl_ms": 10_000,
            "max_concurrency": 4
        })),
    )
    .await;
    assert_eq!(reg_status, StatusCode::OK);

    // Create a hostless Pending session with no initial_prompt.
    let (create_status, created) =
        send_json(&router, Method::POST, "/v1/sessions", Some(json!({}))).await;
    assert_eq!(create_status, StatusCode::CREATED);
    let session_id = created["session"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();
    assert_eq!(created["session"]["status"], "pending");

    // 1. Operator sends pty/open on the Pending session -> claimed on demand by Runner B.
    let expected_open_reply = json!({
        "ok": true,
        "pid": 4242,
        "pty_id": "pty-remote-1"
    });
    let op_router = router.clone();
    let sid_for_open = session_id.clone();
    let open_task = tokio::spawn(async move {
        send_json(
            &op_router,
            Method::POST,
            &format!("/v1/sessions/{sid_for_open}/pty/open"),
            Some(json!({
                "argv": ["/bin/sh", "-c", "hostname"],
                "rows": 30,
                "cols": 100
            })),
        )
        .await
    });

    // Runner B polls and receives the pty_op work item, then posts the driver response.
    let (poll_open_status, poll_open) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-b",
            "timeout_ms": 2_000
        })),
    )
    .await;
    assert_eq!(poll_open_status, StatusCode::OK, "poll failed: {poll_open}");
    assert_eq!(poll_open["work"]["kind"], "pty_op");
    assert_eq!(poll_open["work"]["session_id"], session_id);
    assert_eq!(poll_open["work"]["epoch"], 1);
    assert_eq!(poll_open["work"]["request"]["op"], "pty_open");
    assert_eq!(poll_open["work"]["request"]["rows"], 30);
    assert_eq!(poll_open["work"]["request"]["cols"], 100);
    let open_op_id = poll_open["work"]["op_id"]
        .as_str()
        .expect("op_id")
        .to_string();

    let (reply_status, reply_ack) = send_json(
        &router,
        Method::POST,
        &format!("/v1/runners/pty-result/{open_op_id}"),
        Some(expected_open_reply.clone()),
    )
    .await;
    assert_eq!(reply_status, StatusCode::OK);
    assert_eq!(reply_ack["ok"], true);

    let (open_http_status, open_http_body) = open_task.await.expect("join pty_open");
    assert_eq!(open_http_status, StatusCode::OK);
    assert_eq!(open_http_body, expected_open_reply);

    // Session is now Active and leased to Runner B.
    let (_, fetched) = send_json(
        &router,
        Method::GET,
        &format!("/v1/sessions/{session_id}"),
        None,
    )
    .await;
    assert_eq!(fetched["session"]["host_id"], "runner-b");
    assert_eq!(fetched["session"]["status"], "active");

    // 2. Subsequent PTY op on the already-leased session routes directly to Runner B.
    let expected_read_reply = json!({
        "ok": true,
        "data": "vakhta-runner-b\n",
        "eof": false
    });
    let op_router_2 = router.clone();
    let sid_for_read = session_id.clone();
    let read_task = tokio::spawn(async move {
        send_json(
            &op_router_2,
            Method::POST,
            &format!("/v1/sessions/{sid_for_read}/pty/read"),
            Some(json!({ "timeout_ms": 500 })),
        )
        .await
    });

    let (poll_read_status, poll_read) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-b",
            "timeout_ms": 2_000
        })),
    )
    .await;
    assert_eq!(poll_read_status, StatusCode::OK);
    assert_eq!(poll_read["work"]["kind"], "pty_op");
    assert_eq!(poll_read["work"]["request"]["op"], "pty_read");
    let read_op_id = poll_read["work"]["op_id"]
        .as_str()
        .expect("read op_id")
        .to_string();

    let (read_reply_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/runners/pty-result/{read_op_id}"),
        Some(expected_read_reply.clone()),
    )
    .await;
    assert_eq!(read_reply_status, StatusCode::OK);

    let (read_http_status, read_http_body) = read_task.await.expect("join pty_read");
    assert_eq!(read_http_status, StatusCode::OK);
    assert_eq!(read_http_body, expected_read_reply);
}

#[tokio::test]
async fn heartbeat_reaps_expired_runner_releases_session_and_poll_times_out_cleanly() {
    let (_dir, _cp, router) = build_test_router();

    let (create_status, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "initial_prompt": "initial work"
        })),
    )
    .await;
    assert_eq!(create_status, StatusCode::CREATED);
    let session_id = created["session"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    let (reg_a, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-a",
            "capabilities": ["steer"],
            "lease_ttl_ms": 40,
            "max_concurrency": 2
        })),
    )
    .await;
    assert_eq!(reg_a, StatusCode::OK);

    let (poll_a, work_a) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-a",
            "timeout_ms": 500
        })),
    )
    .await;
    assert_eq!(poll_a, StatusCode::OK);
    assert_eq!(work_a["work"]["kind"], "steer");

    let (reg_b, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-b",
            "capabilities": ["steer"],
            "lease_ttl_ms": 10_000,
            "max_concurrency": 2
        })),
    )
    .await;
    assert_eq!(reg_b, StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(70)).await;

    // Heartbeat from Runner B reaps expired Runner A and releases its session back to Pending.
    let (hb_status, hb_body) = send_json(
        &router,
        Method::POST,
        "/v1/runners/heartbeat",
        Some(json!({
            "host_id": "runner-b",
            "active_sessions": []
        })),
    )
    .await;
    assert_eq!(hb_status, StatusCode::OK, "heartbeat failed: {hb_body}");
    assert_eq!(hb_body["ok"], true);
    assert_eq!(hb_body["reaped_hosts"], json!(["runner-a"]));
    assert_eq!(hb_body["released_sessions"], json!([session_id]));

    let (_, fetched) = send_json(
        &router,
        Method::GET,
        &format!("/v1/sessions/{session_id}"),
        None,
    )
    .await;
    assert_eq!(fetched["session"]["status"], "pending");
    assert_eq!(fetched["session"]["host_id"], HostId::UNASSIGNED);
    assert_eq!(fetched["session"]["epoch"], 2);

    // Polling with no queued work returns { "work": null } once timeout_ms elapses.
    let (idle_status, idle_body) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({
            "host_id": "runner-b",
            "timeout_ms": 30
        })),
    )
    .await;
    assert_eq!(idle_status, StatusCode::OK);
    assert!(idle_body["work"].is_null());
}

#[tokio::test]
async fn delete_session_removes_state_and_claim_refreshes_placeholder_description() {
    let (_tmp, _cp, router) = build_test_router();

    // Hostless creation uses the pool placeholder rather than "Active ... on unassigned".
    let (create_status, created) =
        send_json(&router, Method::POST, "/v1/sessions", Some(json!({}))).await;
    assert_eq!(create_status, StatusCode::CREATED);
    let sid = created["session"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();
    assert_eq!(
        created["classification"]["description"],
        "Queued in pool — waiting for runner"
    );

    // Register runner and trigger a claim via steer + poll.
    let (reg_status, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-x",
            "capabilities": ["pty", "psi"],
            "lease_ttl_ms": 15000,
            "max_concurrency": 2
        })),
    )
    .await;
    assert_eq!(reg_status, StatusCode::OK);

    // Claim on demand via PTY open (no turn summary yet -> placeholder refreshes to runner-x).
    let router_pty = router.clone();
    let sid_pty = sid.clone();
    let pty_task = tokio::spawn(async move {
        send_json(
            &router_pty,
            Method::POST,
            &format!("/v1/sessions/{sid_pty}/pty/open"),
            Some(json!({ "argv": ["/bin/sh"], "rows": 24, "cols": 80 })),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (poll_status, poll_body) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({ "host_id": "runner-x", "timeout_ms": 1000 })),
    )
    .await;
    assert_eq!(poll_status, StatusCode::OK);
    let op_id = poll_body["work"]["op_id"].as_str().expect("op_id");
    let (res_status, _) = send_json(
        &router,
        Method::POST,
        &format!("/v1/runners/pty-result/{op_id}"),
        Some(json!({ "ok": true, "op": "pty_open", "pid": 42 })),
    )
    .await;
    assert_eq!(res_status, StatusCode::OK);
    let (pty_status, _) = pty_task.await.expect("pty join");
    assert_eq!(pty_status, StatusCode::OK);

    let (_, fetched) = send_json(&router, Method::GET, &format!("/v1/sessions/{sid}"), None).await;
    let desc = fetched["classification"]["description"]
        .as_str()
        .expect("description");
    assert!(
        desc.contains("runner-x") && !desc.contains("unassigned"),
        "expected placeholder to refresh to runner-x, got: {desc}"
    );

    // DELETE /v1/sessions/{id} removes the session and returns 404 on repeat.
    let (del_status, del_body) = send_json(
        &router,
        Method::DELETE,
        &format!("/v1/sessions/{sid}"),
        None,
    )
    .await;
    assert_eq!(del_status, StatusCode::OK, "delete failed: {del_body}");
    assert_eq!(del_body["deleted"], true);
    assert_eq!(del_body["session_id"], sid);

    let (missing_status, _) =
        send_json(&router, Method::GET, &format!("/v1/sessions/{sid}"), None).await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);

    let (del_again, _) = send_json(
        &router,
        Method::DELETE,
        &format!("/v1/sessions/{sid}"),
        None,
    )
    .await;
    assert_eq!(del_again, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn host_pin_blocks_other_runners_and_force_migrates_active_session() {
    let (_tmp, _cp, router) = build_test_router();

    // Register two live runners: runner-a and runner-b.
    for host in ["runner-a", "runner-b"] {
        let (st, _) = send_json(
            &router,
            Method::POST,
            "/v1/runners/register",
            Some(json!({
                "host_id": host,
                "capabilities": ["pty", "steer"],
                "lease_ttl_ms": 15_000,
                "max_concurrency": 4
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // 1. Create a pending session pinned exclusively to runner-a.
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-pinned",
            "pinned_host_id": "runner-a",
            "initial_prompt": "run only on runner-a"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create pinned: {created}");
    assert_eq!(created["session"]["status"], "pending");
    assert_eq!(created["session"]["pinned_host_id"], "runner-a");

    // runner-b polling MUST NOT steal the pinned session.
    let (st, poll_b) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({ "host_id": "runner-b", "timeout_ms": 40 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        poll_b["work"].is_null(),
        "runner-b must not claim session pinned to runner-a: {poll_b}"
    );

    // runner-a polling claims it cleanly.
    let (st, poll_a) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({ "host_id": "runner-a", "timeout_ms": 500 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(poll_a["work"]["kind"], "steer");
    assert_eq!(poll_a["work"]["session_id"], "sess-pinned");
    assert_eq!(poll_a["work"]["epoch"], 1);

    // 2. Pinning an active session on runner-a to runner-b WITHOUT force_migrate returns 409.
    let (st, conflict) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-pinned/pin",
        Some(json!({ "host_id": "runner-b", "force_migrate": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "expected 409: {conflict}");

    // Direct /migrate to runner-b also fails 409 while pinned to runner-a.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-pinned/migrate",
        Some(json!({ "target_host": "runner-b", "reason": "bypass" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 3. Pinning WITH force_migrate=true forces migration to runner-b and fences runner-a.
    let (st, pinned_resp) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-pinned/pin",
        Some(json!({
            "host_id": "runner-b",
            "force_migrate": true,
            "reason": "move_to_gpu"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "force pin failed: {pinned_resp}");
    assert_eq!(pinned_resp["migrated"], true);
    assert_eq!(pinned_resp["session"]["host_id"], "runner-b");
    assert_eq!(pinned_resp["session"]["pinned_host_id"], "runner-b");
    assert_eq!(pinned_resp["session"]["epoch"], 2);
    assert!(pinned_resp["checkpoint_digest"].is_string());

    // Stale runner-a at epoch 1 is immediately fenced with 409 Conflict.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-pinned/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "stale write from runner-a"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Subsequent steering prompt routes to runner-b at epoch 2.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-pinned/steer",
        Some(json!({
            "request_id": "steer-after-force-pin",
            "prompt": "continue on runner-b"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, poll_b2) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({ "host_id": "runner-b", "timeout_ms": 500 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(poll_b2["work"]["kind"], "steer");
    assert_eq!(poll_b2["work"]["epoch"], 2);
    assert_eq!(poll_b2["work"]["request_id"], "steer-after-force-pin");

    // 4. DELETE /v1/sessions/{id}/pin removes the pin cleanly.
    let (st, unpinned) = send_json(
        &router,
        Method::DELETE,
        "/v1/sessions/sess-pinned/pin",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "unpin failed: {unpinned}");
    assert!(unpinned["session"]["pinned_host_id"].is_null());
}

#[tokio::test]
async fn live_stream_chunks_and_tool_deltas_deliver_over_sse_with_epoch_fencing() {
    use http_body_util::BodyExt as _;

    let (_tmp, _cp, router) = build_test_router();

    let (st, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-stream-1",
            "host_id": "uz801-0"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create failed: {created}");

    // Stale epoch is rejected with 409 Conflict.
    let (stale_st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-stream-1/stream",
        Some(json!({
            "epoch": 99,
            "request_id": "req-1",
            "kind": "assistant_text_delta",
            "text": "should fail"
        })),
    )
    .await;
    assert_eq!(stale_st, StatusCode::CONFLICT);

    // Open SSE subscription before publishing live chunks and tool deltas.
    let sse_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/sessions/sess-stream-1/events?since_seq=0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("sse response");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();

    // Publish live assistant token chunk + durable tool_call + tool_result.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-stream-1/stream",
        Some(json!({
            "epoch": 1,
            "request_id": "req-1",
            "kind": "assistant_text_delta",
            "text": "Running date now..."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-stream-1/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "tool_call",
            "summary": "bash: date",
            "artifact_text": "$ date",
            "payload": { "tool": "bash", "request_id": "req-1" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-stream-1/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "tool_result",
            "summary": "bash (ok): Mon Dec 7",
            "artifact_text": "Mon Dec 7 2026",
            "payload": { "tool": "bash", "request_id": "req-1", "is_error": false }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Read SSE frames until we have seen both stream_chunk and tool_result.
    let mut collected = String::new();
    for _ in 0..10 {
        let next = tokio::time::timeout(std::time::Duration::from_secs(2), sse_body.frame())
            .await
            .expect("sse timeout");
        let Some(Ok(frame)) = next else {
            break;
        };
        if let Ok(bytes) = frame.into_data() {
            collected.push_str(&String::from_utf8_lossy(&bytes));
        }
        if collected.contains("event: stream_chunk")
            && collected.contains("Running date now...")
            && collected.contains("tool_call")
            && collected.contains("tool_result")
        {
            break;
        }
    }
    assert!(
        collected.contains("event: stream_chunk") && collected.contains("Running date now..."),
        "expected live stream_chunk in SSE: {collected}"
    );
    assert!(
        collected.contains("event: semantic_delta")
            && collected.contains("tool_call")
            && collected.contains("tool_result"),
        "expected live tool_call and tool_result deltas in SSE: {collected}"
    );
}

#[tokio::test]
async fn driver_lease_handoff_blocks_runner_steer_and_cas_put_roundtrips_blobs() {
    let (_tmp, _cp, router) = build_test_router();

    // 1. Upload binary blob via POST /v1/cas (base64 JSON) and verify GET /v1/cas/{digest}.
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-image-payload-for-phase1";
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, png_bytes);
    let (put_st, put_body) = send_json(
        &router,
        Method::POST,
        "/v1/cas",
        Some(json!({ "base64": b64, "mime_type": "image/png" })),
    )
    .await;
    assert_eq!(put_st, StatusCode::OK, "cas put failed: {put_body}");
    let digest = put_body["digest"].as_str().expect("digest");
    let blob_ref = put_body["blob_ref"].as_str().expect("blob_ref");
    assert_eq!(blob_ref, format!("blob:sha256:{digest}"));
    assert_eq!(put_body["bytes"], png_bytes.len());

    let get_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/cas/{digest}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let got_bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&got_bytes[..], png_bytes);

    // 2. Create session, register runner, acquire external driver lease.
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({ "session_id": "sess-driver-1", "host_id": "uz801-0" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create failed: {created}");

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "uz801-0",
            "capabilities": ["pty", "steer"],
            "lease_ttl_ms": 15_000,
            "max_concurrency": 4
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (acq_st, acq) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-driver-1/driver/acquire",
        Some(json!({
            "driver_id": "omp-framie-1",
            "tool_locality": "remote",
            "lease_ttl_ms": 30_000,
            "force": false
        })),
    )
    .await;
    assert_eq!(acq_st, StatusCode::OK, "acquire failed: {acq}");
    let lease_epoch = acq["lease"]["epoch"].as_u64().expect("epoch");
    assert_eq!(lease_epoch, 2);

    // 3. While external driver holds lease, runner poll must NOT steal queued steers.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-driver-1/steer",
        Some(json!({ "request_id": "s-while-leased", "prompt": "queued prompt" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (poll_st, poll_body) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({ "host_id": "uz801-0", "timeout_ms": 30 })),
    )
    .await;
    assert_eq!(poll_st, StatusCode::OK);
    assert!(
        poll_body["work"].is_null(),
        "runner must not dequeue steer while external driver holds lease: {poll_body}"
    );

    // 4. Checkpoint with canonical blob:sha256: reference + model update.
    let ckpt_line = format!(
        "{{\"type\":\"message\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"data\":\"{blob_ref}\",\"mimeType\":\"image/png\"}}]}}}}\n"
    );
    let (ckpt_st, ckpt_body) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-driver-1/driver/checkpoint",
        Some(json!({
            "driver_id": "omp-framie-1",
            "epoch": lease_epoch,
            "checkpoint_text": ckpt_line,
            "summary": "Analyzed pasted screenshot",
            "model": "claude-opus-5-5"
        })),
    )
    .await;
    assert_eq!(ckpt_st, StatusCode::OK, "checkpoint failed: {ckpt_body}");
    assert!(ckpt_body["checkpoint_cas_digest"].as_str().is_some());

    // 5. Release lease; runner poll immediately receives the queued steer with updated checkpoint.
    let (rel_st, rel_body) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-driver-1/driver/release",
        Some(json!({
            "driver_id": "omp-framie-1",
            "epoch": lease_epoch
        })),
    )
    .await;
    assert_eq!(rel_st, StatusCode::OK, "release failed: {rel_body}");

    let (poll2_st, poll2_body) = send_json(
        &router,
        Method::POST,
        "/v1/runners/poll",
        Some(json!({ "host_id": "uz801-0", "timeout_ms": 50 })),
    )
    .await;
    assert_eq!(poll2_st, StatusCode::OK);
    assert_eq!(poll2_body["work"]["kind"], "steer");
    assert_eq!(
        poll2_body["work"]["checkpoint_cas_digest"],
        ckpt_body["checkpoint_cas_digest"]
    );
}

#[tokio::test]
async fn session_mcp_dispatches_to_runner_and_enforces_trust_policy_and_audit() {
    let (_tmp, _cp, router) = build_test_router();

    // Register a runner with mcp capability and create a session on it.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "uz801-mcp",
            "capabilities": ["pty", "mcp", "steer"],
            "lease_ttl_ms": 30_000,
            "max_concurrency": 4
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-mcp-1",
            "host_id": "uz801-mcp"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Spawn a simulated runner responder for 3 MCP requests: tools/list, host_exec (trusted), host_fs_read (untrusted).
    let runner_router = router.clone();
    let runner_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (pst, poll) = send_json(
                &runner_router,
                Method::POST,
                "/v1/runners/poll",
                Some(json!({ "host_id": "uz801-mcp", "timeout_ms": 2_000 })),
            )
            .await;
            assert_eq!(pst, StatusCode::OK);
            let work = &poll["work"];
            assert_eq!(work["kind"], "pty_op");
            assert_eq!(work["request"]["op"], "mcp");
            let op_id = work["op_id"].as_str().expect("op_id");
            let rpc = &work["request"]["rpc"];
            let rpc_id = rpc["id"].clone();
            let method = rpc["method"].as_str().unwrap_or("");
            let rpc_reply = match method {
                "tools/list" => json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "tools": [
                            { "name": "host_exec", "description": "run command" },
                            { "name": "host_fs_read", "description": "read file" }
                        ]
                    }
                }),
                "tools/call" => {
                    let tool = rpc["params"]["name"].as_str().unwrap_or("");
                    json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("ran {tool} on uz801-mcp") }]
                        }
                    })
                }
                _ => json!({ "jsonrpc": "2.0", "id": rpc_id, "result": {} }),
            };
            let (rst, _) = send_json(
                &runner_router,
                Method::POST,
                &format!("/v1/runners/pty-result/{op_id}"),
                Some(json!({ "ok": true, "rpc": rpc_reply })),
            )
            .await;
            assert_eq!(rst, StatusCode::OK);
        }
    });

    // 1. tools/list succeeds over mTLS control plane.
    let (st, list_resp) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-mcp-1/mcp",
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "tools/list failed: {list_resp}");
    assert_eq!(list_resp["result"]["tools"][0]["name"], "host_exec");

    // 2. tools/call host_exec succeeds in default Trusted mode and records audit + delta.
    let (st, exec_resp) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-mcp-1/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "host_exec", "arguments": { "command": "uname -m" } }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "host_exec failed: {exec_resp}");
    assert_eq!(
        exec_resp["result"]["content"][0]["text"],
        "ran host_exec on uz801-mcp"
    );

    // 3. Switch session trust mode to Untrusted.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/trust-mode",
        Some(json!({
            "scope": { "scope": "session", "target": "sess-mcp-1" },
            "mode": "untrusted"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. Read-only host_fs_read is still allowed in Untrusted mode.
    let (st, read_resp) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-mcp-1/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "host_fs_read", "arguments": { "path": "/etc/hostname" } }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "host_fs_read failed: {read_resp}");
    assert_eq!(
        read_resp["result"]["content"][0]["text"],
        "ran host_fs_read on uz801-mcp"
    );

    // 5. Mutating host_exec is gated in Untrusted mode and creates a pending approval!
    let (st, gated_resp) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-mcp-1/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "host_exec", "arguments": { "command": "rm -rf /tmp/x" } }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gated_resp["error"]["code"], -32001);
    assert!(
        gated_resp["error"]["data"]["approval_id"]
            .as_str()
            .is_some(),
        "expected approval_id in error data: {gated_resp}"
    );

    runner_task.await.expect("runner task");

    // Verify audit log captured mcp_tool_call entries.
    let (st, audit) = send_json(&router, Method::GET, "/v1/audit", None).await;
    assert_eq!(st, StatusCode::OK);
    let entries = audit.as_array().expect("audit array");
    assert!(
        entries
            .iter()
            .any(|e| { e["capability"] == "mcp_tool_call" && e["resource"] == "mcp:host_exec" }),
        "expected mcp:host_exec audit entry: {audit}"
    );
}

#[tokio::test]
async fn driver_acquire_assigns_alive_pinned_host_and_checkpoint_survives_runner_claim_epoch_bump()
{
    let (_tmp, _cp, router) = build_test_router();

    // 1. Create a pending/unassigned session pinned to uz801-0 before runner registers.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-epoch-drift",
            "host_id": "unassigned",
            "pinned_host_id": "uz801-0"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Acquire driver lease while no runner is alive yet (stays unassigned at lease epoch).
    let (st, acq) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-epoch-drift/driver/acquire",
        Some(json!({
            "driver_id": "omp-tab-1",
            "tool_locality": "remote",
            "lease_ttl_ms": 30_000,
            "force": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "acquire failed: {acq}");
    let lease_epoch = acq["lease"]["epoch"].as_u64().expect("lease epoch");

    // 3. Register uz801-0 and trigger runner claim via pending MCP dispatch (bumping session.epoch!).
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "uz801-0",
            "capabilities": ["pty", "mcp", "steer"],
            "lease_ttl_ms": 30_000,
            "max_concurrency": 4
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let runner_router = router.clone();
    let runner_task = tokio::spawn(async move {
        let (pst, poll) = send_json(
            &runner_router,
            Method::POST,
            "/v1/runners/poll",
            Some(json!({ "host_id": "uz801-0", "timeout_ms": 2_000 })),
        )
        .await;
        assert_eq!(pst, StatusCode::OK);
        let op_id = poll["work"]["op_id"].as_str().expect("op_id");
        let (rst, _) = send_json(
            &runner_router,
            Method::POST,
            &format!("/v1/runners/pty-result/{op_id}"),
            Some(json!({
                "ok": true,
                "rpc": { "jsonrpc": "2.0", "id": 1, "result": { "serverInfo": { "name": "vakhta-runner-mcp-uz801-0" } } }
            })),
        )
        .await;
        assert_eq!(rst, StatusCode::OK);
    });

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-epoch-drift/mcp",
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    runner_task.await.expect("runner task");

    // 4. Heartbeat reports updated host_id=uz801-0 and session_epoch > lease_epoch.
    let (st, hb) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-epoch-drift/driver/heartbeat",
        Some(json!({ "driver_id": "omp-tab-1", "epoch": lease_epoch })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "heartbeat failed: {hb}");
    assert_eq!(hb["host_id"], "uz801-0");
    assert!(hb["session_epoch"].as_u64().unwrap() > lease_epoch);

    // 5. Checkpoint with the driver's original lease_epoch MUST succeed despite session_epoch advancing.
    let (st, ckpt) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-epoch-drift/driver/checkpoint",
        Some(json!({
            "driver_id": "omp-tab-1",
            "epoch": lease_epoch,
            "checkpoint_text": "{\"type\":\"session\",\"version\":3}\n",
            "summary": "checkpoint after runner claim",
            "model": "claude-opus-5-5"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "checkpoint failed after claim: {ckpt}");

    // 6. Release lease cleanly.
    let (st, rel) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-epoch-drift/driver/release",
        Some(json!({ "driver_id": "omp-tab-1", "epoch": lease_epoch })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "release failed: {rel}");

    // 7. Pending pinned session acquired while uz801-0 is ALREADY alive immediately assigns uz801-0.
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-instant-assign",
            "host_id": "unassigned",
            "pinned_host_id": "uz801-0"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, acq2) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-instant-assign/driver/acquire",
        Some(json!({
            "driver_id": "omp-tab-2",
            "tool_locality": "remote",
            "lease_ttl_ms": 30_000,
            "force": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "acquire2 failed: {acq2}");
    assert_eq!(acq2["session"]["host_id"], "uz801-0");
}

async fn send_json_as(
    router: &Router,
    method: Method,
    uri: &str,
    spiffe_id: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-spiffe-id", spiffe_id);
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
async fn runner_cert_auto_renewal_policy_and_issuance() {
    assert!(host_matches_auto_renew_pattern("uz801-*", "uz801-0"));
    assert!(host_matches_auto_renew_pattern("uz801-*", "uz801-12"));
    assert!(!host_matches_auto_renew_pattern("uz801-*", "uz801-"));
    assert!(!host_matches_auto_renew_pattern("uz801-*", "uz801"));
    assert!(!host_matches_auto_renew_pattern("uz801-*", "framie"));
    assert!(host_matches_auto_renew_pattern("framie", "framie"));
    assert!(!host_matches_auto_renew_pattern("framie", "framie-2"));

    // Spin up a local mock OpenBao PKI endpoint.
    let mock_bao = axum::Router::new().route(
        "/v1/pki/issue/vakhta-workload",
        axum::routing::post(|| async {
            axum::Json(json!({
                "data": {
                    "certificate": "-----BEGIN CERTIFICATE-----\nMOCKLEAF\n-----END CERTIFICATE-----",
                    "issuing_ca": "-----BEGIN CERTIFICATE-----\nMOCKCA\n-----END CERTIFICATE-----",
                    "private_key": "-----BEGIN EC PRIVATE KEY-----\nMOCKKEY\n-----END EC PRIVATE KEY-----",
                    "expiration": 1_800_000_000u64
                }
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock openbao");
    let addr = listener.local_addr().expect("mock addr");
    let bao_task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_bao).await;
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let options = ControlPlaneOptions {
        openbao: Some(
            OpenBaoClient::new(OpenBaoConfig::new(format!("http://{addr}")))
                .expect("openbao client"),
        ),
        openbao_ephemeral_token: Some("mock-token".to_string()),
        auto_renew_hosts: vec!["uz801-*".to_string()],
        runner_cert_ttl_secs: Some(720 * 3600),
        ..ControlPlaneOptions::default()
    };
    let cp = ControlPlane::open_with_options(snapshot_store, cas, notifier, options)
        .expect("open control plane");
    let router = build_router(cp);

    // Policy endpoint advertises configured hosts and TTL.
    let (st, policy) = send_json(&router, Method::GET, "/v1/runners/auto-renew-policy", None).await;
    assert_eq!(st, StatusCode::OK, "policy failed: {policy}");
    assert_eq!(policy["auto_renew_hosts"], json!(["uz801-*"]));
    assert_eq!(policy["runner_cert_ttl_secs"], json!(720 * 3600));

    // Register both uz801-0 (matches) and framie (does not match).
    for host in ["uz801-0", "framie"] {
        let (st, body) = send_json(
            &router,
            Method::POST,
            "/v1/runners/register",
            Some(json!({
                "host_id": host,
                "capabilities": ["pty", "steer"],
                "lease_ttl_ms": 15_000,
                "max_concurrency": 4
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "register {host} failed: {body}");
    }
    let (st, runners) = send_json(&router, Method::GET, "/v1/runners", None).await;
    assert_eq!(st, StatusCode::OK);
    let list = runners.as_array().expect("runners array");
    let uz = list
        .iter()
        .find(|r| r["host_id"] == "uz801-0")
        .expect("uz801-0");
    let fr = list
        .iter()
        .find(|r| r["host_id"] == "framie")
        .expect("framie");
    assert_eq!(uz["auto_renew_cert"], json!(true));
    assert_eq!(fr["auto_renew_cert"], json!(false));

    // Non-matching host framie is rejected (403).
    let (st, _) = send_json_as(
        &router,
        Method::POST,
        "/v1/runners/renew-cert",
        "spiffe://vakhta.internal/host/framie/session/framie",
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Non-daemon session cert on uz801-0 is rejected (403).
    let (st, _) = send_json_as(
        &router,
        Method::POST,
        "/v1/runners/renew-cert",
        "spiffe://vakhta.internal/host/uz801-0/session/some-agent-session",
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Spoofed host_id in request body is rejected (403).
    let (st, _) = send_json_as(
        &router,
        Method::POST,
        "/v1/runners/renew-cert",
        "spiffe://vakhta.internal/host/uz801-0/session/uz801-0",
        Some(json!({ "host_id": "uz801-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Matching host runner daemon identity succeeds and receives fresh cert bundle.
    let (st, renewed) = send_json_as(
        &router,
        Method::POST,
        "/v1/runners/renew-cert",
        "spiffe://vakhta.internal/host/uz801-0/session/uz801-0",
        Some(json!({ "host_id": "uz801-0" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "renew failed: {renewed}");
    assert_eq!(renewed["host_id"], "uz801-0");
    assert_eq!(
        renewed["spiffe_id"],
        "spiffe://vakhta.internal/host/uz801-0/session/uz801-0"
    );
    assert!(renewed["cert_pem"].as_str().unwrap().contains("MOCKLEAF"));
    assert!(renewed["key_pem"].as_str().unwrap().contains("MOCKKEY"));
    assert_eq!(renewed["not_after_ms"], json!(1_800_000_000_000u64));

    bao_task.abort();
}

#[tokio::test]
async fn list_runners_active_sessions_unions_assigned_active_and_excludes_pending_terminated_halted()
 {
    use vakhta_core::session::{SessionId, SessionState, SessionStatus};
    use vakhta_storage::snapshot::{ControlPlaneSnapshot, SnapshotStore};

    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));

    // Pre-seed four sessions targeting `runner-union` covering every status/flag combination.
    let mut snap = ControlPlaneSnapshot::default();
    let host = HostId::new("runner-union");

    let active_sess = SessionState::new(SessionId::new("sess-active"), host.clone(), 1_000);
    assert_eq!(active_sess.status, SessionStatus::Active);

    let mut pending_sess = SessionState::new(SessionId::new("sess-pending"), host.clone(), 1_000);
    pending_sess.status = SessionStatus::Pending;

    let mut terminated_sess =
        SessionState::new(SessionId::new("sess-terminated"), host.clone(), 1_000);
    terminated_sess.status = SessionStatus::Terminated;

    let mut halted_sess = SessionState::new(SessionId::new("sess-halted"), host.clone(), 1_000);
    halted_sess.status = SessionStatus::Active;
    halted_sess.halted_by_revocation = true;

    for s in [active_sess, pending_sess, terminated_sess, halted_sess] {
        snap.sessions.insert(s.session_id.clone(), s);
    }
    snapshot_store.save(&snap).expect("save seed snapshot");

    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem-cas")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open(snapshot_store, cas, notifier).expect("open control plane");
    let router = build_router(cp);

    let (reg_st, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/register",
        Some(json!({
            "host_id": "runner-union",
            "capabilities": ["pty", "steer"],
            "lease_ttl_ms": 30_000,
            "max_concurrency": 8
        })),
    )
    .await;
    assert_eq!(reg_st, StatusCode::OK);

    // Runner heartbeat explicitly reports an empty active_sessions list.
    let (hb_st, _) = send_json(
        &router,
        Method::POST,
        "/v1/runners/heartbeat",
        Some(json!({
            "host_id": "runner-union",
            "active_sessions": []
        })),
    )
    .await;
    assert_eq!(hb_st, StatusCode::OK);

    let (list_st, runners) = send_json(&router, Method::GET, "/v1/runners", None).await;
    assert_eq!(list_st, StatusCode::OK);
    let view = runners
        .as_array()
        .expect("runners array")
        .iter()
        .find(|r| r["host_id"] == "runner-union")
        .expect("runner-union view");
    let active: Vec<&str> = view["active_sessions"]
        .as_array()
        .expect("active_sessions array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        active,
        vec!["sess-active"],
        "expected only active non-halted session in union, got {active:?}"
    );
}

#[tokio::test]
async fn authorize_session_mcp_allows_steer_only_tab_grant_and_rejects_readonly() {
    let (_dir, _cp, router) = build_test_router();
    let alice = "spiffe://vakhta.internal/human/alice";

    // Create a session owned by Alice.
    let (st, created) = send_json_as(
        &router,
        Method::POST,
        "/v1/sessions",
        alice,
        Some(json!({ "session_id": "sess-mcp-authz" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create session failed: {created}");

    // 1. Tab grant with ONLY `session:steer` (no `session:attach_pty`) must be allowed on /mcp.
    let (st, knock) = send_json_as(
        &router,
        Method::POST,
        "/v1/tab-requests",
        alice,
        Some(json!({
            "requester_name": "Steer-Only Tab",
            "reason": "test steer-only MCP access",
            "requested_permissions": ["session:steer"],
            "session_ids": ["sess-mcp-authz"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "knock failed: {knock}");
    let steer_req_id = knock["request"]["request_id"]
        .as_str()
        .expect("steer request_id");

    let (st, approved) = send_json_as(
        &router,
        Method::POST,
        &format!("/v1/tab-requests/{steer_req_id}/approve"),
        alice,
        Some(json!({ "approver_spiffe_id": alice })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approve failed: {approved}");
    let steer_tab_spiffe = approved["request"]["grant_spiffe_id"]
        .as_str()
        .expect("steer tab spiffe");
    let granted: Vec<&str> = approved["request"]["granted_permissions"]
        .as_array()
        .expect("granted_permissions")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(granted, vec!["session:steer"]);

    let (mcp_ok_st, mcp_ok_body) = send_json_as(
        &router,
        Method::POST,
        "/v1/sessions/sess-mcp-authz/mcp",
        steer_tab_spiffe,
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })),
    )
    .await;
    assert_eq!(
        mcp_ok_st,
        StatusCode::OK,
        "steer-only tab grant should be authorized for /mcp, got: {mcp_ok_body}"
    );

    // 2. Read-only tab grant must be rejected with 403 Forbidden on /mcp.
    let (st, ro_knock) = send_json_as(
        &router,
        Method::POST,
        "/v1/tab-requests",
        alice,
        Some(json!({
            "requester_name": "Read-Only Tab",
            "reason": "test read-only MCP denial",
            "requested_permissions": ["session:list", "session:read_metadata", "session:read_transcript"],
            "session_ids": ["sess-mcp-authz"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "ro knock failed: {ro_knock}");
    let ro_req_id = ro_knock["request"]["request_id"]
        .as_str()
        .expect("ro request_id");

    let (st, ro_approved) = send_json_as(
        &router,
        Method::POST,
        &format!("/v1/tab-requests/{ro_req_id}/approve"),
        alice,
        Some(json!({ "approver_spiffe_id": alice, "read_only": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ro approve failed: {ro_approved}");
    let ro_tab_spiffe = ro_approved["request"]["grant_spiffe_id"]
        .as_str()
        .expect("ro tab spiffe");

    let (mcp_ro_st, mcp_ro_body) = send_json_as(
        &router,
        Method::POST,
        "/v1/sessions/sess-mcp-authz/mcp",
        ro_tab_spiffe,
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })),
    )
    .await;
    assert_eq!(
        mcp_ro_st,
        StatusCode::FORBIDDEN,
        "read-only tab grant must be rejected on /mcp, got: {mcp_ro_body}"
    );
}
