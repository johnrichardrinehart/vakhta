use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use vakhta_control::{
    Authorizer, AuthzDecision, AuthzError, AuthzPolicyState, AuthzRequest, ControlPlane,
    ControlPlaneOptions, RecordingNotifier, build_router,
};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::MemorySnapshotStore;

const ALICE: &str = "spiffe://corp.example/human/alice";
const BOB: &str = "spiffe://corp.example/human/bob";
const CAROL: &str = "spiffe://corp.example/human/carol";
const ADMIN: &str = "spiffe://corp.example/human/admin";

fn build_test_app(options: ControlPlaneOptions) -> (Arc<ControlPlane>, Router) {
    let snap = Arc::new(MemorySnapshotStore);
    let cas_backend: Arc<dyn ObjectStore> = Arc::new(MemoryObjectStore::new("mem"));
    let cas = Arc::new(MultiBackendCas::new(vec![cas_backend], 1));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open_with_options(snap, cas, notifier, options).expect("open cp");
    let app = build_router(Arc::clone(&cp));
    (cp, app)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    spiffe_id: &str,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-spiffe-id", spiffe_id);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = if let Some(val) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(val.to_string()))
            .expect("build req")
    } else {
        builder.body(Body::empty()).expect("build req")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    let val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, val)
}

async fn start_mock_openai_upstream() -> (String, Arc<Mutex<Vec<String>>>) {
    let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let state = Arc::clone(&seen_auth);
    let router = Router::new()
        .route(
            "/v1/chat/completions",
            post(
                |State(seen): State<Arc<Mutex<Vec<String>>>>, headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    seen.lock().expect("lock").push(auth);
                    Json(json!({
                        "id": "chatcmpl-test",
                        "object": "chat.completion",
                        "model": "gpt-4o-mini",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 50}
                    }))
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), seen_auth)
}

#[tokio::test]
async fn multi_user_session_credential_runner_admin_bundle_and_cedar_forbid() {
    let (upstream_url, seen_auth) = start_mock_openai_upstream().await;
    let (_cp, app) = build_test_app(ControlPlaneOptions::default());

    // 1. Alice and Bob each log into their own personal OpenAI credentials.
    let (st, alice_login) = send_json(
        &app,
        Method::POST,
        "/v1/llm/providers/openai/login",
        ALICE,
        &[],
        Some(json!({
            "plugin_kind": "openai",
            "upstream_base_url": format!("{upstream_url}/v1"),
            "secret": "sk-alice-personal-secret",
            "discover_models": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "alice login: {alice_login}");
    assert_eq!(alice_login["credential"]["owner_spiffe_id"], ALICE);
    assert!(
        !alice_login.to_string().contains("sk-alice-personal-secret"),
        "raw secret must never be returned"
    );

    let (st, bob_login) = send_json(
        &app,
        Method::POST,
        "/v1/llm/providers/openai/login",
        BOB,
        &[],
        Some(json!({
            "plugin_kind": "openai",
            "upstream_base_url": format!("{upstream_url}/v1"),
            "secret": "sk-bob-personal-secret",
            "discover_models": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bob login: {bob_login}");
    assert_eq!(bob_login["credential"]["owner_spiffe_id"], BOB);
    let bob_cred_id = bob_login["credential"]["id"]
        .as_str()
        .expect("bob cred id")
        .to_string();

    // Alice only sees her own credential; Bob only sees his own.
    let (st, alice_creds) = send_json(
        &app,
        Method::GET,
        "/v1/llm/providers/openai/credentials",
        ALICE,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alice_creds.as_array().expect("arr").len(), 1);
    assert_eq!(alice_creds[0]["owner_spiffe_id"], ALICE);

    // 2. Alice registers a personal laptop runner; Bob cannot see it or schedule onto it.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/runners/register",
        ALICE,
        &[],
        Some(json!({
            "host_id": "alice-laptop",
            "capabilities": ["pty", "steer"],
            "tenancy": "personal",
            "isolation_tier": "host_process",
            "allow_collaborators": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, bob_runners) = send_json(&app, Method::GET, "/v1/runners", BOB, &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(bob_runners.as_array().expect("arr").is_empty());

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions",
        BOB,
        &[],
        Some(json!({ "session_id": "sess-bob-bad", "host_id": "alice-laptop" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Alice and Bob create isolated sessions on a fleet runner.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions",
        ALICE,
        &[],
        Some(json!({
            "session_id": "sess-alice",
            "host_id": "fleet-1",
            "initial_prompt": "secret-alice-codename-alpha"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions",
        BOB,
        &[],
        Some(json!({
            "session_id": "sess-bob",
            "host_id": "fleet-1",
            "initial_prompt": "secret-bob-codename-beta"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Alice cannot list/read/search Bob's session and vice versa.
    let (st, alice_list) = send_json(&app, Method::GET, "/v1/sessions", ALICE, &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alice_list.as_array().expect("arr").len(), 1);
    assert_eq!(alice_list[0]["session"]["session_id"], "sess-alice");

    let (st, _) = send_json(&app, Method::GET, "/v1/sessions/sess-alice", BOB, &[], None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, bob_search) =
        send_json(&app, Method::GET, "/v1/search?q=codename", BOB, &[], None).await;
    assert_eq!(st, StatusCode::OK);
    let hits = bob_search.as_array().expect("hits");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["delta"]["session_id"], "sess-bob");

    // 4. LLM proxy binds Alice's session strictly to Alice's credential.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/llm/openai/chat/completions",
        ALICE,
        &[("x-vakhta-session-id", "sess-alice")],
        Some(json!({ "model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        seen_auth.lock().expect("lock").as_slice(),
        &["Bearer sk-alice-personal-secret".to_string()]
    );

    // 5. Operator creates an atomic permission bundle `operator_admin` (metadata + revoke + kill,
    //    NO private transcripts, NO steer, NO secret readback) and grants it to ADMIN.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/authz/bundles",
        ADMIN,
        &[],
        Some(json!({
            "name": "operator_admin",
            "description": "Fleet visibility and emergency revoke without private transcripts",
            "actions": [
                "session:list",
                "session:read_metadata",
                "session:terminate",
                "credential:read_metadata",
                "credential:revoke",
                "runner:view",
                "authz:policy_read",
                "authz:policy_manage"
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/authz/grants",
        ADMIN,
        &[],
        Some(json!({
            "principal_spiffe_id": ADMIN,
            "bundle_name": "operator_admin",
            "resource_selector": "*"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Admin sees BOTH sessions in list and can inspect Alice's metadata, with transcripts redacted!
    let (st, admin_list) = send_json(&app, Method::GET, "/v1/sessions", ADMIN, &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(admin_list.as_array().expect("arr").len(), 2);

    let (st, admin_alice) = send_json(
        &app,
        Method::GET,
        "/v1/sessions/sess-alice",
        ADMIN,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(admin_alice["session"]["owner_spiffe_id"], ALICE);
    assert!(
        admin_alice["session"]["deltas"]
            .as_array()
            .expect("deltas")
            .is_empty(),
        "operator_admin without session:read_transcript must not receive private transcript deltas"
    );

    // Admin cannot steer Alice's session.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-alice/steer",
        ADMIN,
        &[],
        Some(json!({ "request_id": "adm-1", "prompt": "hijack" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin sees credential metadata for BOTH employees (zero raw secrets), can revoke Bob's cred,
    // and cannot alter Bob's priority.
    let (st, admin_creds) = send_json(
        &app,
        Method::GET,
        "/v1/llm/providers/openai/credentials",
        ADMIN,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(admin_creds.as_array().expect("arr").len(), 2);
    assert!(!admin_creds.to_string().contains("sk-alice-personal-secret"));
    assert!(!admin_creds.to_string().contains("sk-bob-personal-secret"));

    let (st, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/v1/llm/providers/openai/credentials/{bob_cred_id}"),
        ADMIN,
        &[],
        Some(json!({ "priority": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, revoked_cred) = send_json(
        &app,
        Method::PATCH,
        &format!("/v1/llm/providers/openai/credentials/{bob_cred_id}"),
        ADMIN,
        &[],
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(revoked_cred["enabled"], false);

    // 6. Dynamic Cedar `forbid` policy overrides bundle `permit` on `sess-alice`.
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/v1/authz/policies/protect-alice",
        ADMIN,
        &[],
        Some(json!({
            "description": "Block terminating Alice's protected session",
            "cedar_src": "forbid(principal, action == Action::\"session:terminate\", resource == Resource::\"session:sess-alice\");",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::DELETE,
        "/v1/sessions/sess-alice",
        ADMIN,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Non-admin Bob is denied modifying authz policies once an explicit policy admin exists.
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/v1/authz/policies/bob-escalate",
        BOB,
        &[],
        Some(json!({
            "cedar_src": "permit(principal, action, resource);",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn consent_gated_collaboration_cost_split_per_turn_actor_and_annulment_halts_forks() {
    let (upstream_url, seen_auth) = start_mock_openai_upstream().await;
    let (_cp, app) = build_test_app(ControlPlaneOptions::default());

    // Alice and Bob log in with separate personal credentials.
    for (user, secret) in [(ALICE, "sk-alice-key"), (BOB, "sk-bob-key")] {
        let (st, _) = send_json(
            &app,
            Method::POST,
            "/v1/llm/providers/openai/login",
            user,
            &[],
            Some(json!({
                "plugin_kind": "openai",
                "upstream_base_url": format!("{upstream_url}/v1"),
                "secret": secret,
                "discover_models": false
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Alice creates session S.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions",
        ALICE,
        &[],
        Some(json!({
            "session_id": "sess-collab",
            "host_id": "fleet-1",
            "initial_prompt": "start work"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. Read-only share with Carol: Carol reads transcripts, cannot steer or fork.
    let (st, ro_share) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-collab/shares",
        ALICE,
        &[],
        Some(json!({
            "grantee_spiffe_id": CAROL,
            "mode": "read_only",
            "invite_brief": "Please review progress"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(ro_share["status"], "accepted");

    let (st, carol_view) = send_json(
        &app,
        Method::GET,
        "/v1/sessions/sess-collab",
        CAROL,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        carol_view["session"]["deltas"].as_array().expect("d").len(),
        1
    );

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-collab/steer",
        CAROL,
        &[],
        Some(json!({ "request_id": "c-1", "prompt": "cannot steer" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Collaborative invite to Bob with brief, goal, and per_turn_actor billing (consent-gated!).
    let (st, bob_invite) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-collab/shares",
        ALICE,
        &[],
        Some(json!({
            "grantee_spiffe_id": BOB,
            "mode": "collaborative",
            "invite_brief": "Need help finishing the last 5% of this refactor",
            "invite_goal": "Fix edge-case parser failure",
            "billing_mode": "per_turn_actor",
            "grantee_cost_pct": 100
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(bob_invite["status"], "pending");
    assert_eq!(bob_invite["invite_goal"], "Fix edge-case parser failure");
    let share_id = bob_invite["share_id"]
        .as_str()
        .expect("share_id")
        .to_string();

    // Before Bob accepts, he sees the invite details in /v1/shares/incoming, but CANNOT steer/fork!
    let (st, incoming) = send_json(&app, Method::GET, "/v1/shares/incoming", BOB, &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(incoming.as_array().expect("arr").len(), 1);
    assert_eq!(incoming[0]["billing_mode"], "per_turn_actor");

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-collab/steer",
        BOB,
        &[],
        Some(json!({ "request_id": "b-early", "prompt": "premature" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Bob explicitly accepts the agreement.
    let (st, accepted) = send_json(
        &app,
        Method::POST,
        &format!("/v1/sessions/sess-collab/shares/{share_id}/accept"),
        BOB,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(accepted["status"], "accepted");

    // Now Bob steers sess-collab directly (no fork) and his turn bills BOB's own credential!
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-collab/steer",
        BOB,
        &[],
        Some(json!({ "request_id": "b-1", "prompt": "bob turn" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/llm/openai/chat/completions",
        BOB,
        &[("x-vakhta-session-id", "sess-collab")],
        Some(json!({ "model": "gpt-4o-mini", "messages": [{"role": "user", "content": "bob turn"}] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        seen_auth.lock().expect("lock").last().map(String::as_str),
        Some("Bearer sk-bob-key"),
        "per_turn_actor must charge invoking collaborator Bob's own credential"
    );

    // 3. Bob forks sess-collab -> sess-fork-1 -> sess-fork-2 (Bob owns billing on his forks).
    let (st, f1) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-collab/fork",
        BOB,
        &[],
        Some(json!({ "session_id": "sess-fork-1", "host_id": "fleet-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(f1["session"]["owner_spiffe_id"], BOB);
    assert_eq!(f1["session"]["origin_owner_spiffe_id"], ALICE);
    assert_eq!(f1["session"]["parent_session_id"], "sess-collab");

    let (st, f2) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-fork-1/fork",
        BOB,
        &[],
        Some(json!({ "session_id": "sess-fork-2", "host_id": "fleet-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(f2["session"]["root_session_id"], "sess-collab");

    // 4. Alice unilaterally annuls the agreement: Bob is evicted AND BOTH derived forks halt!
    let (st, revoke_resp) = send_json(
        &app,
        Method::POST,
        &format!("/v1/sessions/sess-collab/shares/{share_id}/revoke"),
        ALICE,
        &[],
        Some(json!({ "reason": "collaboration ended" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(revoke_resp["revoked"], true);
    assert_eq!(
        revoke_resp["halted_forks"],
        json!(["sess-fork-1", "sess-fork-2"])
    );

    // Bob can no longer steer sess-collab OR either halted fork, and LLM calls on halted forks fail!
    for sid in ["sess-collab", "sess-fork-1", "sess-fork-2"] {
        let (st, _) = send_json(
            &app,
            Method::POST,
            &format!("/v1/sessions/{sid}/steer"),
            BOB,
            &[],
            Some(json!({ "request_id": format!("post-revoke-{sid}"), "prompt": "blocked" })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "expected FORBIDDEN steering {sid} after annulment"
        );
    }

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/llm/openai/chat/completions",
        BOB,
        &[("x-vakhta-session-id", "sess-fork-1")],
        Some(
            json!({ "model": "gpt-4o-mini", "messages": [{"role": "user", "content": "blocked"}] }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

struct DenyAllCustomAuthorizer;

impl Authorizer for DenyAllCustomAuthorizer {
    fn engine_name(&self) -> &'static str {
        "custom-deny-all"
    }

    fn authorize(
        &self,
        _req: &AuthzRequest,
        _state: &AuthzPolicyState,
    ) -> Result<AuthzDecision, AuthzError> {
        Ok(AuthzDecision {
            allowed: false,
            reason: "denied by custom swappable authorizer".to_string(),
            matched_policies: vec!["custom:deny-all".to_string()],
        })
    }
}

#[tokio::test]
async fn authorizer_trait_is_cleanly_swappable() {
    let opts = ControlPlaneOptions {
        authorizer: Some(Arc::new(DenyAllCustomAuthorizer)),
        ..Default::default()
    };
    let (_cp, app) = build_test_app(opts);

    let (st, resp) = send_json(
        &app,
        Method::POST,
        "/v1/authz/check",
        ALICE,
        &[],
        Some(json!({
            "action": "session:create",
            "resource": { "kind": "global" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(resp["engine"], "custom-deny-all");
    assert_eq!(resp["decision"]["allowed"], false);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions",
        ALICE,
        &[],
        Some(json!({ "session_id": "blocked-by-custom" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn fractional_cost_split_and_personal_runner_collaborator_guard() {
    let (upstream_url, seen_auth) = start_mock_openai_upstream().await;
    let (_cp, app) = build_test_app(ControlPlaneOptions::default());

    for (user, secret) in [(ALICE, "sk-alice-split"), (BOB, "sk-bob-split")] {
        let (st, _) = send_json(
            &app,
            Method::POST,
            "/v1/llm/providers/openai/login",
            user,
            &[],
            Some(json!({
                "plugin_kind": "openai",
                "upstream_base_url": format!("{upstream_url}/v1"),
                "secret": secret,
                "discover_models": false
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // 1. Personal runner with allow_collaborators=false blocks accepted collaborator from steering.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/runners/register",
        ALICE,
        &[],
        Some(json!({
            "host_id": "alice-workstation",
            "capabilities": ["pty", "steer"],
            "tenancy": "personal",
            "isolation_tier": "host_process",
            "allow_collaborators": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions",
        ALICE,
        &[],
        Some(json!({ "session_id": "sess-laptop", "host_id": "alice-workstation" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, laptop_share) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-laptop/shares",
        ALICE,
        &[],
        Some(json!({
            "grantee_spiffe_id": BOB,
            "mode": "collaborative",
            "billing_mode": "marginal_split",
            "grantee_cost_pct": 50
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let lsid = laptop_share["share_id"].as_str().expect("sid");
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/sessions/sess-laptop/shares/{lsid}/accept"),
        BOB,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Even after accepting, Bob cannot steer a session running on Alice's personal laptop
    // because allow_collaborators == false (Cedar structural forbid wins!).
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-laptop/steer",
        BOB,
        &[],
        Some(json!({ "request_id": "lap-1", "prompt": "blocked on personal laptop" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Fractional entire_session_split (100% grantee = Bob pays) routes upstream via Bob's key.
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/sessions",
        ALICE,
        &[],
        Some(json!({ "session_id": "sess-split", "host_id": "fleet-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, split_invite) = send_json(
        &app,
        Method::POST,
        "/v1/sessions/sess-split/shares",
        ALICE,
        &[],
        Some(json!({
            "grantee_spiffe_id": BOB,
            "mode": "collaborative",
            "invite_brief": "Handing off remaining 5% with full cost transfer",
            "invite_goal": "Complete release notes",
            "billing_mode": "entire_session_split",
            "grantee_cost_pct": 100
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(split_invite["billing_mode"], "entire_session_split");
    assert_eq!(split_invite["grantee_cost_pct"], 100);
    let split_id = split_invite["share_id"].as_str().expect("share_id");

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/sessions/sess-split/shares/{split_id}/accept"),
        BOB,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/llm/openai/chat/completions",
        ALICE,
        &[("x-vakhta-session-id", "sess-split")],
        Some(json!({ "model": "gpt-4o-mini", "messages": [{"role": "user", "content": "split"}] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        seen_auth.lock().expect("lock").last().map(String::as_str),
        Some("Bearer sk-bob-split")
    );
}
