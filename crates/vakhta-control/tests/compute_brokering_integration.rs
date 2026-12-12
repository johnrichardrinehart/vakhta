use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tower::ServiceExt;
use vakhta_control::{
    CloudProviderDriver, ControlPlane, ControlPlaneOptions, EphemeralNebulaCa,
    GceConfidentialDriver, GceDriverConfig, OpenBaoClient, OpenBaoConfig, RecordingNotifier,
    TailscaleBroker, TailscaleBrokerConfig, build_router, reap_expired_compute,
};
use vakhta_core::cloud::{CloudProviderKind, GoldenImageSpec, ImageProvenance};
use vakhta_core::compute_broker::{
    ComputeAuditEvent, ComputeAuditKind, ComputeLeaseTier, ComputeTargetDescriptor,
};
use vakhta_storage::cas::{FsObjectStore, MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::{JsonFileSnapshotStore, MemorySnapshotStore};

const SAMPLE_ED25519_PUB: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestSpawnerKeyForUz801 uz801-0";

async fn json_req(
    router: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    let req = match body {
        Some(val) => builder.body(Body::from(val.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn centralized_compute_brokering_mcp_tailscale_gce_openbao_and_cas_artifacts() {
    // 1. Mock OpenBao SSH CA server.
    let openbao_app = Router::new().route(
        "/v1/ssh/sign/vakhta-ssh",
        post(|Json(body): Json<Value>| async move {
            let principals = body["valid_principals"].as_str().unwrap_or("");
            Json(json!({
                "data": {
                    "signed_key": format!("ssh-ed25519-cert-v01@openssh.com AAAACertFor-{principals}"),
                    "serial_number": format!("ser-{principals}-001")
                }
            }))
        }),
    );
    let bao_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bao_addr = bao_listener.local_addr().unwrap();
    let bao_srv =
        tokio::spawn(async move { axum::serve(bao_listener, openbao_app).await.unwrap() });

    // 2. Mock Tailscale OAuth + ACL + Keys + Devices server.
    #[derive(Default)]
    struct TsState {
        etag: String,
        acl: Value,
        devices: Vec<Value>,
        revoked_keys: Vec<String>,
        deleted_devices: Vec<String>,
    }
    let ts_state = Arc::new(Mutex::new(TsState {
        etag: "\"ts-v1\"".to_string(),
        acl: json!({ "acls": [{ "action": "accept", "src": ["autogroup:member"], "dst": ["*:*"] }] }),
        ..TsState::default()
    }));
    let ts_app = Router::new()
        .route(
            "/api/v2/oauth/token",
            post(|| async { Json(json!({ "access_token": "ts-tok" })) }),
        )
        .route(
            "/api/v2/tailnet/john.ts.net/acl",
            get(|State(st): State<Arc<Mutex<TsState>>>| async move {
                let g = st.lock().unwrap();
                let mut h = HeaderMap::new();
                h.insert("etag", g.etag.parse().unwrap());
                (StatusCode::OK, h, Json(g.acl.clone()))
            })
            .post(
                |State(st): State<Arc<Mutex<TsState>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    assert_eq!(headers.get("if-match").unwrap().to_str().unwrap(), g.etag);
                    g.acl = body;
                    g.etag = format!("\"ts-v{}\"", g.acl["acls"].as_array().unwrap().len() + 10);
                    let mut h = HeaderMap::new();
                    h.insert("etag", g.etag.parse().unwrap());
                    (StatusCode::OK, h, Json(g.acl.clone()))
                },
            ),
        )
        .route(
            "/api/v2/tailnet/john.ts.net/keys",
            post(
                |State(st): State<Arc<Mutex<TsState>>>, Json(body): Json<Value>| async move {
                    let tag = body["capabilities"]["devices"]["create"]["tags"][0]
                        .as_str()
                        .unwrap()
                        .to_string();
                    st.lock()
                        .unwrap()
                        .devices
                        .push(json!({"id": "ts-dev-42", "tags": [tag]}));
                    Json(json!({"id": "ts-key-42", "key": "tskey-auth-ephemeral-42"}))
                },
            ),
        )
        .route(
            "/api/v2/tailnet/john.ts.net/keys/{id}",
            delete(
                |State(st): State<Arc<Mutex<TsState>>>, Path(id): Path<String>| async move {
                    st.lock().unwrap().revoked_keys.push(id);
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/api/v2/tailnet/john.ts.net/devices",
            get(|State(st): State<Arc<Mutex<TsState>>>| async move {
                Json(json!({"devices": st.lock().unwrap().devices.clone()}))
            }),
        )
        .route(
            "/api/v2/device/{id}",
            delete(
                |State(st): State<Arc<Mutex<TsState>>>, Path(id): Path<String>| async move {
                    st.lock().unwrap().deleted_devices.push(id);
                    StatusCode::OK
                },
            ),
        )
        .with_state(ts_state.clone());
    let ts_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ts_addr = ts_listener.local_addr().unwrap();
    let ts_srv = tokio::spawn(async move { axum::serve(ts_listener, ts_app).await.unwrap() });

    // 3. Mock GCE Confidential Compute API server.
    let gce_launched: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let gce_deleted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let gl = gce_launched.clone();
    let gd = gce_deleted.clone();
    let gce_app = Router::new()
        .route(
            "/compute/v1/projects/vakhta-gcp/zones/us-east4-a/instances",
            post(move |Json(body): Json<Value>| {
                let gl = gl.clone();
                async move {
                    let name = body["name"].as_str().unwrap_or("vm").to_string();
                    gl.lock().unwrap().push(body);
                    Json(json!({
                        "name": name,
                        "networkInterfaces": [{ "accessConfigs": [{ "natIP": "34.86.44.55" }] }]
                    }))
                }
            }),
        )
        .route(
            "/compute/v1/projects/vakhta-gcp/zones/us-east4-a/instances/{name}",
            delete(move |Path(name): Path<String>| {
                let gd = gd.clone();
                async move {
                    gd.lock().unwrap().push(name);
                    StatusCode::OK
                }
            }),
        );
    let gce_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gce_addr = gce_listener.local_addr().unwrap();
    let gce_srv = tokio::spawn(async move { axum::serve(gce_listener, gce_app).await.unwrap() });

    // 4. Boot ControlPlane with OpenBao SSH CA, TailscaleBroker, EphemeralNebulaCa, and GCE driver.
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let mut drivers: BTreeMap<CloudProviderKind, Arc<dyn CloudProviderDriver>> = BTreeMap::new();
    drivers.insert(
        CloudProviderKind::Gce,
        Arc::new(
            GceConfidentialDriver::new(GceDriverConfig {
                api_base: format!("http://{gce_addr}"),
                project_id: "vakhta-gcp".to_string(),
                default_zone_suffix: "a".to_string(),
                bearer_token: "gcp-token".to_string(),
                service_account_json: None,
                use_spot_vm: true,
            })
            .unwrap(),
        ),
    );
    let cp = ControlPlane::open_with_options(
        Arc::new(MemorySnapshotStore),
        cas,
        notifier.clone(),
        ControlPlaneOptions {
            openbao: Some(
                OpenBaoClient::new(OpenBaoConfig::new(format!("http://{bao_addr}"))).unwrap(),
            ),
            openbao_ephemeral_token: Some("bao-root".to_string()),
            openbao_ssh_ca_pubkey: Some(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpenBaoCA vakhta-ca".to_string(),
            ),
            tailscale_broker: Some(
                TailscaleBroker::new(TailscaleBrokerConfig {
                    api_base: format!("http://{ts_addr}"),
                    tailnet: "john.ts.net".to_string(),
                    oauth_client_id: "cid".to_string(),
                    oauth_client_secret: "csec".to_string(),
                })
                .unwrap(),
            ),
            nebula_ca: Some(EphemeralNebulaCa::with_test_fallback()),
            cloud_drivers: drivers,
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    let router = build_router(cp.clone());

    // Create a session pinned to uz801-0.
    let (st, sess) = json_req(
        &router,
        "POST",
        "/v1/sessions",
        Some(json!({"session_id": "sess-neocache-audit", "host_id": "uz801-0"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "session: {sess}");

    // Register targets (Tier 0 framie, Tier 1 Tailscale builder, ProdAudit k8s-neocache) & golden GCE image.
    for target in [
        ComputeTargetDescriptor {
            target_id: "framie".to_string(),
            tier: ComputeLeaseTier::Mycelium,
            endpoint: "10.77.0.2".to_string(),
            port: 22,
            arch: "x86_64-linux".to_string(),
            default_principal: "vakhta-builder".to_string(),
            allowed_principals: vec!["vakhta-builder".to_string()],
            host_pubkey: None,
            nix_features: vec!["kvm".to_string(), "big-parallel".to_string()],
            max_jobs: 8,
            enabled: true,
            description: "Framework workstation on Mycelium Nebula".to_string(),
            labels: BTreeMap::new(),
        },
        ComputeTargetDescriptor {
            target_id: "ts-connor-1".to_string(),
            tier: ComputeLeaseTier::Tailscale,
            endpoint: "100.64.0.77".to_string(),
            port: 22,
            arch: "x86_64-linux".to_string(),
            default_principal: "connorbaker".to_string(),
            allowed_principals: vec!["connorbaker".to_string()],
            host_pubkey: None,
            nix_features: vec!["kvm".to_string(), "big-parallel".to_string()],
            max_jobs: 8,
            enabled: true,
            description: "Shared Tailscale builder".to_string(),
            labels: BTreeMap::new(),
        },
        ComputeTargetDescriptor {
            target_id: "k8s-neocache".to_string(),
            tier: ComputeLeaseTier::ProdAudit,
            endpoint: "10.100.0.1".to_string(),
            port: 22,
            arch: "aarch64-linux".to_string(),
            default_principal: "neocache-audit".to_string(),
            allowed_principals: vec!["neocache-audit".to_string(), "root".to_string()],
            host_pubkey: None,
            nix_features: vec![],
            max_jobs: 1,
            enabled: true,
            description: "OCI Ampere production k3s node".to_string(),
            labels: BTreeMap::new(),
        },
    ] {
        let (st, _) = json_req(
            &router,
            "POST",
            "/v1/compute/targets",
            Some(serde_json::to_value(target).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    let (st, _) = json_req(
        &router,
        "POST",
        "/v1/compute/images",
        Some(
            serde_json::to_value(GoldenImageSpec {
                image_id: "gce-cvm-builder-v1".to_string(),
                provider: CloudProviderKind::Gce,
                arch: "x86_64-linux".to_string(),
                description: "Reproducible NixOS AMD SEV-SNP builder".to_string(),
                provider_image_uri: "projects/vakhta-gcp/global/images/vakhta-nixos-cvm-v1"
                    .to_string(),
                provenance: ImageProvenance {
                    image_id: Some("gce-cvm-builder-v1".to_string()),
                    flake_ref: "github:johnrichardrinehart/nix-config/main#gce-cvm-builder"
                        .to_string(),
                    drv_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-gce-cvm.drv".to_string(),
                    toplevel_path: Some(
                        "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-nixos-system".to_string(),
                    ),
                    image_digest: Some("sha256:abcd1234".to_string()),
                    cvm_measurement: Some(
                        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
                            .to_string(),
                    ),
                    custom_nix_expr: None,
                    built_on_tier: Some("mycelium".to_string()),
                },
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 5. MCP vakhta_list_compute returns all targets + golden image.
    let (st, list_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "vakhta_list_compute", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let catalog: Value =
        serde_json::from_str(list_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(catalog["targets"].as_array().unwrap().len(), 3);
    assert_eq!(catalog["golden_images"].as_array().unwrap().len(), 1);

    // 6. Auto-approved read-only neocache-audit lease mints OpenBao SSH CA cert.
    let (st, audit_lease_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vakhta_request_builder_lease",
                "arguments": {
                    "target_id": "k8s-neocache",
                    "ssh_pubkey": SAMPLE_ED25519_PUB,
                    "justification": "Run read-only collect.sh for neocache-prod-audit"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let audit_lease: Value = serde_json::from_str(
        audit_lease_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(audit_lease["status"], "granted");
    assert!(
        audit_lease["signed_ssh_cert"]["signed_key"]
            .as_str()
            .unwrap()
            .contains("neocache-audit")
    );

    // 7. Escalating to root on k8s-neocache requires human approval.
    let (st, root_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vakhta_request_builder_lease",
                "arguments": {
                    "target_id": "k8s-neocache",
                    "ssh_principal": "root",
                    "ssh_pubkey": SAMPLE_ED25519_PUB,
                    "justification": "Need root host diagnostics"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let root_val: Value =
        serde_json::from_str(root_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(root_val["status"], "pending_approval");

    // 8. Tailscale builder requires approval until pre-authorized, then mints + revokes ACL & key with audit.
    let (_, ts_pending_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "vakhta_request_builder_lease",
                "arguments": {
                    "target_id": "ts-connor-1",
                    "ssh_pubkey": SAMPLE_ED25519_PUB,
                    "justification": "Build neocache via shared Tailscale builder"
                }
            }
        })),
    )
    .await;
    let ts_pending: Value = serde_json::from_str(
        ts_pending_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ts_pending["status"], "pending_approval");

    let (st, _) = json_req(
        &router,
        "POST",
        "/v1/compute/sessions/sess-neocache-audit/preapprove-tailscale",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, ts_granted_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "vakhta_request_builder_lease",
                "arguments": {
                    "target_id": "ts-connor-1",
                    "ssh_pubkey": SAMPLE_ED25519_PUB,
                    "justification": "Build neocache via shared Tailscale builder"
                }
            }
        })),
    )
    .await;
    let ts_granted: Value = serde_json::from_str(
        ts_granted_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ts_granted["status"], "granted");
    assert_eq!(ts_granted["tailscale_auth_key"], "tskey-auth-ephemeral-42");
    let ts_lease_id = ts_granted["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Destroy the Tailscale lease via MCP and verify device deletion + ACL removal.
    let (_, destroy_ts_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "vakhta_destroy_compute",
                "arguments": { "lease_id": ts_lease_id, "reason": "build_done" }
            }
        })),
    )
    .await;
    assert_eq!(destroy_ts_res["result"]["isError"], false);
    assert_eq!(ts_state.lock().unwrap().deleted_devices, vec!["ts-dev-42"]);
    assert_eq!(ts_state.lock().unwrap().revoked_keys, vec!["ts-key-42"]);
    assert_eq!(
        ts_state.lock().unwrap().acl["acls"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 9. Provision GCE Confidential VM via MCP -> human approval -> driver launch -> destroy.
    let (_, prov_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "vakhta_provision_compute",
                "arguments": {
                    "provider": "gce",
                    "region": "us-east4",
                    "instance_type": "c3d-standard-8",
                    "image_id": "gce-cvm-builder-v1",
                    "ssh_pubkey": SAMPLE_ED25519_PUB,
                    "ttl_secs": 1800,
                    "estimated_cost_units": 350,
                    "machine_description": "8 vCPU AMD SEV-SNP NixOS builder for neocache cargo/nix check",
                    "justification": "Verify neocache audit fix on remote x86_64 CVM"
                }
            }
        })),
    )
    .await;
    let prov: Value =
        serde_json::from_str(prov_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(prov["status"], "pending_approval");
    let approval_id = prov["approval_id"].as_str().unwrap().to_string();
    let instance_id = prov["instance"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Operator approves -> GCE Confidential driver launches + ephemeral Nebula CA minted.
    let (st, _) = json_req(
        &router,
        "POST",
        &format!("/v1/approvals/{approval_id}/resolve"),
        Some(json!({"approved": true, "actor": "john"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gce_launched.lock().unwrap().len(), 1);
    assert_eq!(
        gce_launched.lock().unwrap()[0]["confidentialInstanceConfig"]["confidentialInstanceType"],
        "SEV_SNP"
    );

    // Store durable patch & audit report artifacts in CAS before destroying VM.
    let (_, art_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "vakhta_store_artifact",
                "arguments": {
                    "name": "0001-neocache-fix.patch",
                    "kind": "git_patch",
                    "repo": "git.sr.ht/~fuzzybear3965/neocache",
                    "content_text": "From deadbeef\nSubject: [PATCH] fix audit finding\n"
                }
            }
        })),
    )
    .await;
    let art: Value =
        serde_json::from_str(art_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let cas_digest = art["cas_digest"].as_str().unwrap();
    assert_eq!(cas_digest.len(), 64);

    let (st, arts_list) = json_req(
        &router,
        "GET",
        "/v1/sessions/sess-neocache-audit/artifacts",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(arts_list.as_array().unwrap().len(), 1);

    // Destroy GCE instance via MCP.
    let (_, destroy_gce_res) = json_req(
        &router,
        "POST",
        "/v1/sessions/sess-neocache-audit/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "vakhta_destroy_compute",
                "arguments": { "instance_id": instance_id, "reason": "patch_stored_in_cas" }
            }
        })),
    )
    .await;
    assert_eq!(destroy_gce_res["result"]["isError"], false);
    assert_eq!(gce_deleted.lock().unwrap().len(), 1);

    // 10. Verify immutable compute audit log recorded every critical event.
    let (st, audit_json) = json_req(&router, "GET", "/v1/compute/audit", None).await;
    assert_eq!(st, StatusCode::OK);
    let events: Vec<ComputeAuditEvent> = serde_json::from_value(audit_json).unwrap();
    let has = |k: ComputeAuditKind| events.iter().any(|e| e.kind == k);
    assert!(has(ComputeAuditKind::OpenBaoSshCertIssued));
    assert!(has(ComputeAuditKind::TailscaleAclRuleCreated));
    assert!(has(ComputeAuditKind::TailscaleAuthKeyCreated));
    assert!(has(ComputeAuditKind::TailscaleDeviceDeleted));
    assert!(has(ComputeAuditKind::TailscaleAuthKeyRevoked));
    assert!(has(ComputeAuditKind::TailscaleAclRuleDestroyed));
    assert!(has(ComputeAuditKind::CloudProvisionRequested));
    assert!(has(ComputeAuditKind::CloudProvisionApproved));
    assert!(has(ComputeAuditKind::EphemeralNebulaCaCreated));
    assert!(has(ComputeAuditKind::CloudInstanceBooted));
    assert!(has(ComputeAuditKind::SessionArtifactStored));
    assert!(has(ComputeAuditKind::EphemeralNebulaOverlayDestroyed));
    assert!(has(ComputeAuditKind::CloudInstanceDestroyed));

    // TTL reaper runs cleanly with nothing left expired.
    let reap = reap_expired_compute(&cp).await;
    assert!(reap.reaped_cloud_instances.is_empty());
    assert!(reap.reaped_leases.is_empty());

    bao_srv.abort();
    ts_srv.abort();
    gce_srv.abort();
}

#[tokio::test]
async fn provider_quotas_enforcement_openbao_hydration_and_terraform_crud() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let store = Arc::new(JsonFileSnapshotStore::new(&state_path));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(
            FsObjectStore::new("local", dir.path().join("cas")).unwrap(),
        )],
        1,
    ));

    // Mock OpenBao server serving SSH CA public key + KV v2 secrets for tailscale, gcp, exedev, nixbuild.
    let bao_app = Router::new()
        .route(
            "/v1/ssh/public_key",
            get(|| async { "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockOpenBaoSshCaKey vakhta-ca\n" }),
        )
        .route(
            "/v1/secret/data/vakhta/tailscale",
            get(|| async {
                Json(json!({
                    "data": {
                        "data": {
                            "tailnet": "example.ts.net",
                            "oauth_client_id": "ts-client-secret-id",
                            "oauth_client_secret": "tskey-client-SUPER-SECRET-TOKEN"
                        }
                    }
                }))
            }),
        )
        .route(
            "/v1/secret/data/vakhta/gcp",
            get(|| async {
                Json(json!({
                    "data": {
                        "data": {
                            "project_id": "vakhta-prod-123",
                            "bearer_token": "ya29.SUPER-SECRET-GCP-TOKEN"
                        }
                    }
                }))
            }),
        )
        .route(
            "/v1/secret/data/vakhta/exedev",
            get(|| async {
                Json(json!({
                    "data": {
                        "data": {
                            "api_token": "exedev-SUPER-SECRET-API-KEY"
                        }
                    }
                }))
            }),
        )
        .route(
            "/v1/secret/data/vakhta/nixbuild",
            get(|| async {
                Json(json!({
                    "data": {
                        "data": {
                            "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER-SECRET-NIXBUILD\n-----END OPENSSH PRIVATE KEY-----"
                        }
                    }
                }))
            }),
        );
    let bao_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bao_addr = bao_listener.local_addr().unwrap();
    let bao_srv = tokio::spawn(async move { axum::serve(bao_listener, bao_app).await.unwrap() });

    let openbao = OpenBaoClient::new(OpenBaoConfig::new(format!("http://{bao_addr}"))).unwrap();
    let opts = ControlPlaneOptions {
        openbao: Some(openbao),
        openbao_ephemeral_token: Some("hvs.mock-root".to_string()),
        ..ControlPlaneOptions::default()
    };

    let cp = ControlPlane::open_with_options(store, cas, Arc::new(RecordingNotifier::new()), opts)
        .unwrap();
    let router = build_router(Arc::clone(&cp));

    // 1. Default quotas are returned for all 6 tiers/providers.
    let (st, quotas_json) = json_req(&router, "GET", "/v1/compute/quotas", None).await;
    assert_eq!(st, StatusCode::OK);
    let quotas = quotas_json.as_array().unwrap();
    for expected in [
        "mycelium",
        "tailscale",
        "nixbuild",
        "gce",
        "exe_dev",
        "prod_audit",
    ] {
        assert!(
            quotas
                .iter()
                .any(|q| q["config"]["provider"] == expected && q["config"]["enabled"] == true),
            "missing default enabled quota for {expected}"
        );
    }

    // 2. Bind all 4 external providers to OpenBao via admin PUT /v1/compute/providers/{provider}.
    for (prov, path, settings) in [
        ("tailscale", "vakhta/tailscale", json!({})),
        (
            "gce",
            "vakhta/gcp",
            json!({ "default_zone_suffix": "b", "use_spot_vm": "true" }),
        ),
        (
            "exe_dev",
            "vakhta/exedev",
            json!({ "api_base": "https://api.exe.dev" }),
        ),
        ("nixbuild", "vakhta/nixbuild", json!({})),
    ] {
        let (st, resp) = json_req(
            &router,
            "PUT",
            &format!("/v1/compute/providers/{prov}"),
            Some(json!({
                "provider": prov,
                "enabled": true,
                "openbao_kv_mount": "secret",
                "openbao_kv_path": path,
                "settings": settings,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "PUT provider {prov} failed: {resp}");
        assert_eq!(
            resp["driver_active"], true,
            "driver not active for {prov}: {resp}"
        );
        assert_eq!(resp["configured_in_openbao"], true);
    }

    // Verify raw secrets NEVER touch state.json on disk.
    let raw_state = std::fs::read_to_string(&state_path).unwrap();
    for secret_needle in [
        "tskey-client-SUPER-SECRET-TOKEN",
        "ya29.SUPER-SECRET-GCP-TOKEN",
        "exedev-SUPER-SECRET-API-KEY",
        "SUPER-SECRET-NIXBUILD",
    ] {
        assert!(
            !raw_state.contains(secret_needle),
            "state.json must never persist secret '{secret_needle}'"
        );
    }

    // 3. Full CRUD on targets and golden images (required by terraform-provider-vakhta).
    let (st, created_target) = json_req(
        &router,
        "PUT",
        "/v1/compute/targets/framie-tf",
        Some(json!({
            "target_id": "framie-tf",
            "tier": "mycelium",
            "endpoint": "10.77.0.2",
            "port": 22,
            "default_principal": "vakhta-builder",
            "allowed_principals": ["vakhta-builder"],
            "arch": "x86_64-linux",
            "ram_mib": 32768,
            "enabled": true,
            "description": "Terraform-managed Tier 0 builder"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(created_target["target_id"], "framie-tf");

    let (st, fetched_target) =
        json_req(&router, "GET", "/v1/compute/targets/framie-tf", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched_target["endpoint"], "10.77.0.2");

    let (st, created_img) = json_req(
        &router,
        "PUT",
        "/v1/compute/images/tf-gce-cvm",
        Some(json!({
            "image_id": "tf-gce-cvm",
            "provider": "gce",
            "arch": "x86_64-linux",
            "description": "Terraform-managed GCE Confidential VM golden image",
            "provider_image_uri": "projects/vakhta-prod-123/global/images/nixos-cvm-v1",
            "provenance": {
                "image_id": "tf-gce-cvm",
                "flake_ref": "git+https://github.com/johnrichardrinehart/vakhta?rev=deadbeef",
                "drv_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-gce.drv",
                "toplevel_path": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-nixos-system",
                "image_digest": "sha256:cccc"
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(created_img["image_id"], "tf-gce-cvm");

    let (st, fetched_img) = json_req(&router, "GET", "/v1/compute/images/tf-gce-cvm", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched_img["provider"], "gce");

    // 4. Tighten mycelium quota to max_concurrent=1, max_ttl_secs=600 and verify hard enforcement.
    let (st, updated_q) = json_req(
        &router,
        "PUT",
        "/v1/compute/quotas/mycelium",
        Some(json!({
            "provider": "mycelium",
            "enabled": true,
            "max_concurrent_leases": 1,
            "max_daily_provisions": 5,
            "max_ttl_secs": 600,
            "daily_budget_usd_cents": 0,
            "monthly_budget_usd_cents": 0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated_q["is_custom"], true);
    assert_eq!(updated_q["config"]["max_concurrent_leases"], 1);

    // Request exceeding max_ttl_secs=600 is rejected with 429 Too Many Requests.
    let (st, ttl_err) = json_req(
        &router,
        "POST",
        "/v1/compute/leases",
        Some(json!({
            "session_id": "sess-quota-test",
            "target_id": "framie-tf",
            "ssh_pubkey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey test@uz801",
            "ttl_secs": 1800,
            "justification": "exceed ttl"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "expected 429: {ttl_err}");

    // Disable mycelium quota -> rejected with 403 Forbidden.
    let (st, _) = json_req(
        &router,
        "PUT",
        "/v1/compute/quotas/mycelium",
        Some(json!({
            "provider": "mycelium",
            "enabled": false,
            "max_concurrent_leases": 1,
            "max_daily_provisions": 5,
            "max_ttl_secs": 600,
            "daily_budget_usd_cents": 0,
            "monthly_budget_usd_cents": 0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, dis_err) = json_req(
        &router,
        "POST",
        "/v1/compute/leases",
        Some(json!({
            "session_id": "sess-quota-test",
            "target_id": "framie-tf",
            "ssh_pubkey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey test@uz801",
            "ttl_secs": 300,
            "justification": "disabled check"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "expected 403: {dis_err}");

    // Reset quota back to default -> is_custom becomes false.
    let (st, reset_q) = json_req(&router, "DELETE", "/v1/compute/quotas/mycelium", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reset_q["is_custom"], false);
    assert_eq!(reset_q["config"]["enabled"], true);

    // Delete target & golden image cleanly.
    let (st, _) = json_req(&router, "DELETE", "/v1/compute/targets/framie-tf", None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = json_req(&router, "GET", "/v1/compute/targets/framie-tf", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = json_req(&router, "DELETE", "/v1/compute/images/tf-gce-cvm", None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = json_req(&router, "GET", "/v1/compute/images/tf-gce-cvm", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Audit log recorded QuotaUpdated, QuotaExceeded, and ProviderConfigured.
    let (st, audit_json) = json_req(&router, "GET", "/v1/compute/audit", None).await;
    assert_eq!(st, StatusCode::OK);
    let events: Vec<ComputeAuditEvent> = serde_json::from_value(audit_json).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == ComputeAuditKind::QuotaUpdated)
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == ComputeAuditKind::QuotaExceeded)
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == ComputeAuditKind::ProviderConfigured)
    );

    bao_srv.abort();
}
