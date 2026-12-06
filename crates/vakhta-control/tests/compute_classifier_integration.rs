use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vakhta_control::{
    AwakeableState, ClassifierRulesView, ControlPlane, DeepSearchHit, NixBuildGrant,
    RecordingNotifier, build_router,
};
use vakhta_core::broker::{ApprovalRequest, ApprovalStatus, AuditEntry, Capability};
use vakhta_core::compute::{
    AttestationStatus, ComputeHost, ComputeTier, ConfidentialityLevel, IsolationKind,
    IsolationLaunchSpec, PlacementDecision, WorkloadSpec,
};
use vakhta_core::session::{HostId, SessionId};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::pg::TurnDigestSearchHit;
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

fn new_test_control_plane(
    dir: &tempfile::TempDir,
) -> (Arc<ControlPlane>, Arc<RecordingNotifier>, Router) {
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("s3-cas-test")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open(snapshot_store, cas, notifier.clone()).expect("open cp");
    let router = build_router(cp.clone());
    (cp, notifier, router)
}

#[tokio::test]
async fn event_driven_classifier_learns_human_rules_and_preserves_sticky_overrides() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_cp, _notifier, router) = new_test_control_plane(&dir);

    // 1. Session creation auto-classifies from repo_locator + initial_paths.
    let (status, created) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-auto-1",
            "host_id": "framie",
            "repo_locator": "https://github.com/johnrichardrinehart/vakhta.git",
            "initial_paths": ["crates/vakhta-storage/src/pg.rs"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["classification"]["group"], "vakhta");
    assert_eq!(created["classification"]["facet"], "storage");

    // 2. Append a delta that shifts repository and changes summary -> auto-reclassifies.
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-auto-1/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "Harden OpenBao SPIFFE certificate policy",
            "payload": {
                "repo_locator": "github.com/johnrichardrinehart/nix-config",
                "paths": ["nixos-modules/openbao/default.nix"]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, after_shift) =
        send_json(&router, Method::GET, "/v1/sessions/sess-auto-1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after_shift["classification"]["group"], "nix-config");
    assert_eq!(after_shift["classification"]["facet"], "security");

    // 3. Human overrides classification, recording correction memory + deterministic learned rules.
    let (status, overridden) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-auto-1/override",
        Some(json!({
            "group": "platform-security",
            "facet": "pki",
            "overridden_by": "john",
            "context_snippet": "path_prefix:nixos-modules/openbao repo:github.com/johnrichardrinehart/nix-config"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overridden["group"], "platform-security");
    assert_eq!(overridden["facet"], "pki");

    // 4. Subsequent turn deltas with different paths/repo NEVER overwrite sticky human overrides.
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-auto-1/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "Benchmark zig driver latency on uz801",
            "payload": {
                "repo_locator": "github.com/johnrichardrinehart/unrelated-bench",
                "paths": ["bench/zig-hillclimb/main.zig"]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, after_delta2) =
        send_json(&router, Method::GET, "/v1/sessions/sess-auto-1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after_delta2["classification"]["group"], "platform-security");
    assert_eq!(after_delta2["classification"]["facet"], "pki");
    assert_eq!(after_delta2["has_human_overrides"], true);
    assert_eq!(
        after_delta2["classification"]["description"],
        "Benchmark zig driver latency on uz801"
    );

    // 5. Inspect GET /v1/classifier/rules to confirm learned rules + correction examples exist.
    let (status, rules_val) = send_json(&router, Method::GET, "/v1/classifier/rules", None).await;
    assert_eq!(status, StatusCode::OK);
    let rules_view: ClassifierRulesView =
        serde_json::from_value(rules_val).expect("decode rules view");
    assert_eq!(rules_view.corrections.len(), 1);
    assert!(rules_view.learned_rules.iter().any(|r| r.signal_key
        == "repo:github.com/johnrichardrinehart/nix-config"
        && r.group == "platform-security"
        && r.facet == "pki"));

    // 6. A brand-new session touching the same repo/path automatically inherits the learned rule!
    let (status, created2) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-auto-2",
            "host_id": "framie",
            "repo_locator": "github.com/johnrichardrinehart/nix-config",
            "initial_paths": ["nixos-modules/openbao/pki.nix"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created2["classification"]["group"], "platform-security");
    assert_eq!(created2["classification"]["facet"], "pki");
    assert_eq!(created2["has_human_overrides"], false);
}

#[tokio::test]
async fn deep_cas_transcript_search_finds_cas_only_token_while_shallow_search_skips_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_cp, _notifier, router) = new_test_control_plane(&dir);

    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/sessions",
        Some(json!({
            "session_id": "sess-search",
            "host_id": "host-search"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let long_transcript = format!(
        "{} DIAGNOSTIC_TRACE: CAS_ONLY_NEEDLE_7742 occurred during WAL replay on shard-09 {}",
        "prefix padding log line ".repeat(12),
        "trailing context log line ".repeat(12)
    );
    let (status, delta_val) = send_json(
        &router,
        Method::POST,
        "/v1/sessions/sess-search/deltas",
        Some(json!({
            "epoch": 1,
            "kind": "turn_digest",
            "summary": "Completed routine checkpoint verification",
            "artifact_text": long_transcript,
            "payload": {}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let expected_digest = delta_val["cas_digest"]
        .as_str()
        .expect("cas_digest stored")
        .to_string();

    // Shallow search (deep=false) inspects digests only and must NOT match the CAS-only token.
    let (status, shallow_val) = send_json(
        &router,
        Method::GET,
        "/v1/search?q=cas_only_needle_7742%20shard&deep=false",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let shallow_hits: Vec<TurnDigestSearchHit> =
        serde_json::from_value(shallow_val).expect("decode shallow hits");
    assert!(shallow_hits.is_empty());

    // Deep search (deep=true) fetches archived CAS bytes, matches case-insensitively, and returns snippet.
    let (status, deep_val) = send_json(
        &router,
        Method::GET,
        "/v1/search?q=cas_only_needle_7742%20shard&deep=true",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let deep_hits: Vec<DeepSearchHit> = serde_json::from_value(deep_val).expect("decode deep hits");
    assert_eq!(deep_hits.len(), 1);
    assert_eq!(deep_hits[0].session_id, SessionId::new("sess-search"));
    assert_eq!(deep_hits[0].seq, 1);
    assert_eq!(deep_hits[0].source, "cas_artifact");
    assert_eq!(
        deep_hits[0].cas_digest.as_deref(),
        Some(expected_digest.as_str())
    );
    assert!(deep_hits[0].snippet.contains("CAS_ONLY_NEEDLE_7742"));
    assert!(deep_hits[0].snippet.len() <= 180);

    // Combined deep search also returns digest hits cleanly.
    let (status, digest_deep_val) = send_json(
        &router,
        Method::GET,
        "/v1/search?q=routine%20checkpoint&deep=true",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let digest_deep_hits: Vec<DeepSearchHit> =
        serde_json::from_value(digest_deep_val).expect("decode combined hits");
    assert!(digest_deep_hits.iter().any(|h| h.source == "digest"));
}

#[tokio::test]
async fn compute_scheduler_enforces_confidentiality_edge_and_non_nested_vm_invariants() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_cp, _notifier, router) = new_test_control_plane(&dir);

    // Register only NonConfidentialCloud + unverified ConfidentialCloud first.
    let plain_cloud = ComputeHost {
        host_id: HostId::new("cloud-hetzner-1"),
        tier: ComputeTier::NonConfidentialCloud,
        isolation: IsolationKind::LuksTangFiltered,
        arch: "x86_64-linux".to_string(),
        ram_mib: 65_536,
        cpu_cores: 16,
        healthy: true,
        attestation: AttestationStatus::NotApplicable,
        allow_heavy_builds: true,
        labels: BTreeMap::new(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/hosts",
        Some(serde_json::to_value(&plain_cloud).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let unverified_cvm = ComputeHost {
        host_id: HostId::new("cvm-unverified-1"),
        tier: ComputeTier::ConfidentialCloud,
        isolation: IsolationKind::SevSnpTdxCvm,
        arch: "x86_64-linux".to_string(),
        ram_mib: 32_768,
        cpu_cores: 8,
        healthy: true,
        attestation: AttestationStatus::Unverified,
        allow_heavy_builds: true,
        labels: BTreeMap::new(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/hosts",
        Some(serde_json::to_value(&unverified_cvm).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Confidential workload MUST be rejected when only plain cloud + unverified CVM exist.
    let confidential_spec = WorkloadSpec {
        session_id: SessionId::new("sess-conf-1"),
        confidentiality: ConfidentialityLevel::Confidential,
        required_arch: Some("x86_64-linux".to_string()),
        min_ram_mib: 4_096,
        needs_heavy_build: true,
        driver_only: false,
        workspace_path: "/work/private-repo".to_string(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/schedule",
        Some(serde_json::to_value(&confidential_spec).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Register a verified SEV-SNP CVM -> Confidential workload now lands on verified CVM.
    let verified_cvm = ComputeHost {
        host_id: HostId::new("cvm-sev-verified-1"),
        tier: ComputeTier::ConfidentialCloud,
        isolation: IsolationKind::SevSnpTdxCvm,
        arch: "x86_64-linux".to_string(),
        ram_mib: 32_768,
        cpu_cores: 8,
        healthy: true,
        attestation: AttestationStatus::Verified {
            technology: "AMD SEV-SNP".to_string(),
            measurement: "sha384:998877665544".to_string(),
            attested_at_ms: 1_700_000_000_000,
        },
        allow_heavy_builds: true,
        labels: BTreeMap::new(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/hosts",
        Some(serde_json::to_value(&verified_cvm).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, placed_cvm_val) = send_json(
        &router,
        Method::POST,
        "/v1/compute/schedule",
        Some(serde_json::to_value(&confidential_spec).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let placed_cvm: PlacementDecision =
        serde_json::from_value(placed_cvm_val).expect("decode placement");
    assert_eq!(placed_cvm.host_id, HostId::new("cvm-sev-verified-1"));
    assert!(matches!(
        placed_cvm.launch_spec,
        IsolationLaunchSpec::SevSnpTdxCvm {
            verify_attestation_before_unseal: true,
            ..
        }
    ));

    // Register OwnedVm: nested KVM is rejected; NamespaceCgroupLandlock is accepted and ranked above CVM.
    let invalid_vm = ComputeHost {
        host_id: HostId::new("owned-vm-nested"),
        tier: ComputeTier::OwnedVm,
        isolation: IsolationKind::IncusMicroVm,
        arch: "x86_64-linux".to_string(),
        ram_mib: 16_384,
        cpu_cores: 8,
        healthy: true,
        attestation: AttestationStatus::NotApplicable,
        allow_heavy_builds: true,
        labels: BTreeMap::new(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/hosts",
        Some(serde_json::to_value(&invalid_vm).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let owned_vm = ComputeHost {
        host_id: HostId::new("owned-vm-1"),
        tier: ComputeTier::OwnedVm,
        isolation: IsolationKind::NamespaceCgroupLandlock,
        arch: "x86_64-linux".to_string(),
        ram_mib: 16_384,
        cpu_cores: 8,
        healthy: true,
        attestation: AttestationStatus::NotApplicable,
        allow_heavy_builds: true,
        labels: BTreeMap::new(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/hosts",
        Some(serde_json::to_value(&owned_vm).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, placed_vm_val) = send_json(
        &router,
        Method::POST,
        "/v1/compute/schedule",
        Some(serde_json::to_value(&confidential_spec).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let placed_vm: PlacementDecision =
        serde_json::from_value(placed_vm_val).expect("decode vm placement");
    assert_eq!(placed_vm.host_id, HostId::new("owned-vm-1"));
    assert_eq!(placed_vm.isolation, IsolationKind::NamespaceCgroupLandlock);
    assert!(matches!(
        placed_vm.launch_spec,
        IsolationLaunchSpec::NamespaceCgroupLandlock {
            nested_kvm_forbidden: true,
            ..
        }
    ));

    // Register MyceliumBareMetal -> ranked highest for Confidential heavy workloads.
    let bare_metal = ComputeHost {
        host_id: HostId::new("desktop-mycelium"),
        tier: ComputeTier::MyceliumBareMetal,
        isolation: IsolationKind::IncusMicroVm,
        arch: "x86_64-linux".to_string(),
        ram_mib: 65_536,
        cpu_cores: 16,
        healthy: true,
        attestation: AttestationStatus::NotApplicable,
        allow_heavy_builds: true,
        labels: BTreeMap::new(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/hosts",
        Some(serde_json::to_value(&bare_metal).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, placed_bm_val) = send_json(
        &router,
        Method::POST,
        "/v1/compute/schedule",
        Some(serde_json::to_value(&confidential_spec).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let placed_bm: PlacementDecision =
        serde_json::from_value(placed_bm_val).expect("decode bm placement");
    assert_eq!(placed_bm.host_id, HostId::new("desktop-mycelium"));
    assert!(matches!(
        placed_bm.launch_spec,
        IsolationLaunchSpec::IncusMicroVm { .. }
    ));

    // Register ConstrainedEdge (uz801) on aarch64-linux -> refuses heavy builds, accepts driver_only.
    let uz801 = ComputeHost {
        host_id: HostId::new("uz801-0"),
        tier: ComputeTier::ConstrainedEdge,
        isolation: IsolationKind::TmpfsStaticDriver,
        arch: "aarch64-linux".to_string(),
        ram_mib: 400,
        cpu_cores: 4,
        healthy: true,
        attestation: AttestationStatus::NotApplicable,
        allow_heavy_builds: false,
        labels: BTreeMap::new(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/hosts",
        Some(serde_json::to_value(&uz801).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let edge_heavy = WorkloadSpec {
        session_id: SessionId::new("sess-edge-heavy"),
        confidentiality: ConfidentialityLevel::Public,
        required_arch: Some("aarch64-linux".to_string()),
        min_ram_mib: 128,
        needs_heavy_build: true,
        driver_only: false,
        workspace_path: "/work/heavy".to_string(),
    };
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/compute/schedule",
        Some(serde_json::to_value(&edge_heavy).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let edge_driver = WorkloadSpec {
        session_id: SessionId::new("sess-edge-driver"),
        confidentiality: ConfidentialityLevel::Confidential,
        required_arch: Some("aarch64-linux".to_string()),
        min_ram_mib: 64,
        needs_heavy_build: false,
        driver_only: true,
        workspace_path: "/run/vakhta".to_string(),
    };
    let (status, placed_edge_val) = send_json(
        &router,
        Method::POST,
        "/v1/compute/schedule",
        Some(serde_json::to_value(&edge_driver).expect("json")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let placed_edge: PlacementDecision =
        serde_json::from_value(placed_edge_val).expect("decode edge placement");
    assert_eq!(placed_edge.host_id, HostId::new("uz801-0"));
    assert_eq!(placed_edge.tier, ComputeTier::ConstrainedEdge);
    assert!(matches!(
        placed_edge.launch_spec,
        IsolationLaunchSpec::TmpfsStaticDriver {
            emmc_io_forbidden: true,
            ..
        }
    ));

    // GET /v1/compute/hosts lists all registered valid hosts.
    let (status, hosts_val) = send_json(&router, Method::GET, "/v1/compute/hosts", None).await;
    assert_eq!(status, StatusCode::OK);
    let hosts: Vec<ComputeHost> = serde_json::from_value(hosts_val).expect("decode hosts");
    assert_eq!(hosts.len(), 6);
}

#[tokio::test]
async fn nixbuild_provider_enforces_allowlist_budget_audit_and_untrusted_approval_gate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cp, notifier, router) = new_test_control_plane(&dir);

    // 1. Reject forbidden --impure flag.
    let (status, err_impure) = send_json(
        &router,
        Method::POST,
        "/v1/providers/nixbuild/submit",
        Some(json!({
            "request_id": "nb-impure-1",
            "host_id": "framie",
            "session_id": "sess-nb",
            "flake_ref": "github:johnrichardrinehart/vakhta",
            "attr": ".#packages.x86_64-linux.vakhta-driver",
            "target_system": "x86_64-linux",
            "extra_flags": ["--impure"],
            "justification": "attempt impure remote build",
            "estimated_cost_units": 100
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err_impure["error"]
            .as_str()
            .unwrap_or_default()
            .contains("--impure")
    );

    // 2. Reject disallowed attr prefix.
    let (status, err_attr) = send_json(
        &router,
        Method::POST,
        "/v1/providers/nixbuild/submit",
        Some(json!({
            "request_id": "nb-bad-attr-1",
            "host_id": "framie",
            "session_id": "sess-nb",
            "flake_ref": "github:johnrichardrinehart/vakhta",
            "attr": ".#nixosConfigurations.prod.config.system.build.toplevel",
            "target_system": "x86_64-linux",
            "extra_flags": [],
            "justification": "disallowed attr prefix",
            "estimated_cost_units": 100
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        err_attr["error"]
            .as_str()
            .unwrap_or_default()
            .contains("allowlisted prefix")
    );

    // 3. Trusted mode within budget grants short-lived SSH-cert builder spec + decrements budget + audits.
    let (status, grant_val) = send_json(
        &router,
        Method::POST,
        "/v1/providers/nixbuild/submit",
        Some(json!({
            "request_id": "nb-ok-1",
            "deployment": "prod-us",
            "host_id": "framie",
            "session_id": "sess-nb",
            "flake_ref": "github:johnrichardrinehart/vakhta",
            "attr": ".#checks.aarch64-linux.driver-test",
            "target_system": "aarch64-linux",
            "extra_flags": ["--print-build-logs"],
            "justification": "verify aarch64 static driver build",
            "estimated_cost_units": 350
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let grant: NixBuildGrant = serde_json::from_value(grant_val).expect("decode grant");
    assert_eq!(grant.status, "granted");
    assert!(grant.lease_id.starts_with("openbao-lease-"));
    assert!(
        grant
            .nix_builder_spec
            .starts_with("ssh://eu.nixbuild.net aarch64-linux - ")
    );
    assert_eq!(grant.ssh_auth_mode, "openbao_ephemeral_ssh_cert");
    assert_eq!(grant.charged_cost_units, 350);
    assert_eq!(grant.remaining_session_budget, 10_000 - 350);

    let (status, audit_val) = send_json(&router, Method::GET, "/v1/audit", None).await;
    assert_eq!(status, StatusCode::OK);
    let audits: Vec<AuditEntry> = serde_json::from_value(audit_val).expect("decode audits");
    assert!(
        audits
            .iter()
            .any(|a| a.capability == Capability::NixBuild && a.decision.starts_with("allow:"))
    );

    // 4. Flip session to Untrusted mode -> nixbuild returns 202 PendingApproval with Restate awakeable + notification!
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/trust-mode",
        Some(json!({
            "scope": { "scope": "session", "target": "sess-nb" },
            "mode": "untrusted"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, pending_val) = send_json(
        &router,
        Method::POST,
        "/v1/providers/nixbuild/submit",
        Some(json!({
            "request_id": "nb-untrusted-2",
            "deployment": "prod-us",
            "host_id": "framie",
            "session_id": "sess-nb",
            "flake_ref": "github:johnrichardrinehart/vakhta",
            "attr": ".#packages.x86_64-linux.vakhta-driver",
            "target_system": "x86_64-linux",
            "extra_flags": [],
            "justification": "build under untrusted session",
            "estimated_cost_units": 200
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let approval: ApprovalRequest =
        serde_json::from_value(pending_val).expect("decode pending approval");
    assert_eq!(approval.request.request_id, "nb-untrusted-2");
    assert_eq!(approval.request.capability, Capability::NixBuild);
    assert_eq!(approval.status, ApprovalStatus::Pending);
    assert!(approval.awakeable_id.starts_with("restate-awk-"));

    // Confirm Restate awakeable is registered as Pending and notifier received the alert.
    let awk_record = cp
        .restate()
        .get(&approval.awakeable_id)
        .expect("awakeable registered");
    assert!(matches!(awk_record, AwakeableState::Pending { .. }));

    let notifs = notifier.notifications();
    assert_eq!(notifs.len(), 1);
    assert_eq!(notifs[0].approval_id, approval.approval_id);
    assert_eq!(notifs[0].awakeable_id, approval.awakeable_id);
    assert_eq!(notifs[0].capability, Capability::NixBuild);

    // Human approves the pending request -> unblocks Restate awakeable cleanly.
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
    let resolved: ApprovalRequest =
        serde_json::from_value(resolved_val).expect("decode resolved approval");
    assert!(matches!(resolved.status, ApprovalStatus::Approved { .. }));
    let awk_after = cp
        .restate()
        .get(&approval.awakeable_id)
        .expect("awakeable after resolve");
    assert!(matches!(awk_after, AwakeableState::Resolved { .. }));
}
