use std::net::TcpListener as StdTcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::BodyExt;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519, SanType};
use reqwest::Client;
use serde_json::{Value, json};
use tower::ServiceExt;
use vakhta_control::{
    ControlPlane, ControlPlaneOptions, OpenBaoClient, OpenBaoConfig, RecordingNotifier,
    SignedSshCert, SignedX509Cert, build_router,
};
use vakhta_core::broker::{AuditEntry, BrokerDecision, Capability};
use vakhta_core::identity::{CertTtlPolicy, HardwareKeyKind};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::MemorySnapshotStore;
use x509_parser::pem::parse_x509_pem;

struct EphemeralOpenBao {
    child: Child,
    address: String,
    ephemeral_root_token: String,
    _home_dir: tempfile::TempDir,
}

impl EphemeralOpenBao {
    fn find_binary() -> Option<&'static str> {
        for bin in ["bao", "openbao"] {
            let ok = Command::new(bin)
                .arg("version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                return Some(bin);
            }
        }
        None
    }

    async fn start() -> Option<Self> {
        let bin = match Self::find_binary() {
            Some(b) => b,
            None => {
                eprintln!("skipping openbao_integration: bao/openbao not found on PATH");
                return None;
            }
        };

        let port = {
            let listener = StdTcpListener::bind("127.0.0.1:0").expect("reserve local port");
            listener.local_addr().expect("local addr").port()
        };
        let listen_addr = format!("127.0.0.1:{port}");
        let address = format!("http://{listen_addr}");
        let ephemeral_root_token = format!("vakhta-dev-ephemeral-{port}");
        let home_dir = tempfile::tempdir().expect("home tempdir");

        let child = Command::new(bin)
            .arg("server")
            .arg("-dev")
            .arg(format!("-dev-listen-address={listen_addr}"))
            .arg(format!("-dev-root-token-id={ephemeral_root_token}"))
            .arg("-dev-no-store-token")
            .env("HOME", home_dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn openbao dev server");

        let instance = Self {
            child,
            address: address.clone(),
            ephemeral_root_token,
            _home_dir: home_dir,
        };

        let client = OpenBaoClient::new(OpenBaoConfig::new(address)).expect("openbao client");
        for _ in 0..80 {
            if let Ok(health) = client.health().await {
                if health.initialized && !health.sealed {
                    return Some(instance);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "timed out waiting for openbao dev server on {}",
            instance.address
        );
    }

    async fn api_post(&self, path: &str, body: Value) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::new();
        let url = format!("{}{path}", self.address);
        let resp = http
            .post(&url)
            .header("X-Vault-Token", &self.ephemeral_root_token)
            .json(&body)
            .send()
            .await
            .expect("openbao setup post");
        assert!(
            resp.status().is_success(),
            "openbao setup POST {path} failed ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }

    async fn configure_pki_and_ssh(&self) {
        // Enable PKI secrets engine and generate an internal ephemeral root CA.
        self.api_post("/v1/sys/mounts/pki", json!({ "type": "pki" }))
            .await;
        self.api_post("/v1/sys/mounts/pki/tune", json!({ "max_lease_ttl": "24h" }))
            .await;
        self.api_post(
            "/v1/pki/root/generate/internal",
            json!({
                "common_name": "vakhta.internal",
                "ttl": "24h"
            }),
        )
        .await;
        self.api_post(
            "/v1/pki/roles/vakhta-workload",
            json!({
                "key_type": "any",
                "allowed_domains": ["vakhta.internal"],
                "allow_subdomains": true,
                "allowed_uri_sans": ["spiffe://vakhta.internal/*"],
                "max_ttl": "1h",
                "ttl": "15m"
            }),
        )
        .await;

        // Enable SSH secrets engine, initialize CA key, and configure short-lived user role.
        self.api_post("/v1/sys/mounts/ssh", json!({ "type": "ssh" }))
            .await;
        self.api_post("/v1/ssh/config/ca", json!({ "generate_signing_key": true }))
            .await;
        self.api_post(
            "/v1/ssh/roles/vakhta-ssh",
            json!({
                "key_type": "ca",
                "allow_user_certificates": true,
                "allowed_users": "*",
                "default_user": "session-sess-1",
                "max_ttl": "30m",
                "ttl": "10m"
            }),
        )
        .await;
    }
}

impl Drop for EphemeralOpenBao {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn generate_ephemeral_csr_and_ssh_pubkey(spiffe_uri: &str) -> (String, String) {
    let key_pair = KeyPair::generate_for(&PKCS_ED25519).expect("generate ephemeral Ed25519 key");

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "sess-1.host-1.vakhta.internal");
    params.subject_alt_names = vec![SanType::URI(
        spiffe_uri.try_into().expect("valid SPIFFE URI SAN"),
    )];
    let csr_pem = params
        .serialize_request(&key_pair)
        .expect("serialize CSR")
        .pem()
        .expect("encode CSR PEM");

    // Encode raw 32-byte Ed25519 public key into OpenSSH wire format (`ssh-ed25519 <base64>`).
    let raw_pub = key_pair.public_key_raw();
    let algo = b"ssh-ed25519";
    let mut wire = Vec::with_capacity(4 + algo.len() + 4 + raw_pub.len());
    wire.extend_from_slice(&(algo.len() as u32).to_be_bytes());
    wire.extend_from_slice(algo);
    wire.extend_from_slice(&(raw_pub.len() as u32).to_be_bytes());
    wire.extend_from_slice(raw_pub);
    let ssh_pubkey = format!("ssh-ed25519 {} ephemeral@vakhta", BASE64.encode(wire));

    (csr_pem, ssh_pubkey)
}

async fn send_req(
    router: &Router,
    method: Method,
    uri: &str,
    spiffe_header: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(spiffe) = spiffe_header {
        builder = builder.header("x-spiffe-id", spiffe);
    }
    let req_body = if let Some(val) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&val).expect("encode json"))
    } else {
        Body::empty()
    };
    let resp = router
        .clone()
        .oneshot(builder.body(req_body).expect("build request"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = resp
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
async fn openbao_mints_short_lived_x509_and_ssh_certs_enforcing_spiffe_ttl_and_audit() {
    let Some(bao) = EphemeralOpenBao::start().await else {
        return;
    };
    bao.configure_pki_and_ssh().await;

    let mut cfg = OpenBaoConfig::new(&bao.address);
    cfg.ttl_policy = CertTtlPolicy {
        default_x509_ttl_secs: 600,
        max_x509_ttl_secs: 1_800,
        default_ssh_ttl_secs: 300,
        max_ssh_ttl_secs: 900,
        clock_skew_tolerance_secs: 60,
    };
    let openbao_client = OpenBaoClient::new(cfg).expect("openbao client");
    let health = openbao_client.health().await.expect("openbao health");
    assert!(health.initialized && !health.sealed);

    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem")) as Arc<dyn ObjectStore>],
        1,
    ));
    let cp = ControlPlane::open_with_options(
        Arc::new(MemorySnapshotStore),
        cas,
        Arc::new(RecordingNotifier::new()),
        ControlPlaneOptions {
            openbao: Some(openbao_client),
            openbao_ephemeral_token: Some(bao.ephemeral_root_token.clone()),
            require_spiffe_auth: true,
            ..ControlPlaneOptions::default()
        },
    )
    .expect("open control plane");
    let router = build_router(cp);

    let spiffe_id = "spiffe://vakhta.internal/host/host-1/session/sess-1";
    let (csr_pem, ssh_pubkey) = generate_ephemeral_csr_and_ssh_pubkey(spiffe_id);

    // 1. Long-lived certificate request (24h) MUST be rejected by short-lived policy.
    let (status, _) = send_req(
        &router,
        Method::POST,
        "/v1/certs/sign-csr",
        Some(spiffe_id),
        Some(json!({
            "csr_pem": csr_pem,
            "metadata": {
                "key_kind": HardwareKeyKind::Tpm2,
                "spiffe_id": spiffe_id,
                "requested_ttl_secs": 86_400
            },
            "justification": "attempt long-lived cert"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 2. Spoofed X-SPIFFE-ID header MUST be rejected with 403 Forbidden.
    let (status, _) = send_req(
        &router,
        Method::POST,
        "/v1/certs/sign-csr",
        Some("spiffe://vakhta.internal/host/host-2/session/sess-evil"),
        Some(json!({
            "csr_pem": csr_pem,
            "metadata": {
                "key_kind": HardwareKeyKind::Fido2Piv,
                "spiffe_id": spiffe_id,
                "requested_ttl_secs": 300
            },
            "justification": "impersonation attempt"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 3. Valid short-lived CSR (300s) mints a real OpenBao X.509 certificate.
    let (status, cert_val) = send_req(
        &router,
        Method::POST,
        "/v1/certs/sign-csr",
        Some(spiffe_id),
        Some(json!({
            "csr_pem": csr_pem,
            "metadata": {
                "key_kind": HardwareKeyKind::SpireAttested,
                "spiffe_id": spiffe_id,
                "requested_ttl_secs": 300
            },
            "justification": "rotate workload mTLS SVID"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "expected 200 OK, got {cert_val}");
    let signed_x509: SignedX509Cert =
        serde_json::from_value(cert_val).expect("decode SignedX509Cert");
    assert_eq!(signed_x509.spiffe_id, spiffe_id);
    assert!(!signed_x509.serial_number.is_empty());
    assert!(
        signed_x509.ttl_secs <= 360,
        "minted X.509 TTL {}s exceeds short-lived bound",
        signed_x509.ttl_secs
    );

    // Parse the returned PEM independently to confirm real X.509 validity and SPIFFE URI SAN.
    let (_, pem_block) = parse_x509_pem(signed_x509.certificate_pem.as_bytes()).expect("parse PEM");
    let x509 = pem_block.parse_x509().expect("parse X.509 DER");
    let span = x509.validity().not_after.timestamp() - x509.validity().not_before.timestamp();
    assert!(span > 0 && span <= 360, "unexpected X.509 span: {span}s");
    let san_ext = x509
        .subject_alternative_name()
        .expect("parse SAN ext")
        .expect("SAN extension present");
    assert!(
        san_ext.value.general_names.iter().any(
            |gn| matches!(gn, x509_parser::extensions::GeneralName::URI(u) if *u == spiffe_id)
        ),
        "minted X.509 certificate must carry the SPIFFE URI SAN"
    );

    // 4. Valid short-lived SSH public key request (300s) mints a real OpenSSH user cert.
    let (status, ssh_val) = send_req(
        &router,
        Method::POST,
        "/v1/certs/sign-ssh",
        Some(spiffe_id),
        Some(json!({
            "public_key": ssh_pubkey,
            "metadata": {
                "key_kind": HardwareKeyKind::Fido2Piv,
                "spiffe_id": spiffe_id,
                "requested_ttl_secs": 300
            },
            "valid_principals": ["session-sess-1"],
            "justification": "ephemeral SSH session hop"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "expected 200 OK, got {ssh_val}");
    let signed_ssh: SignedSshCert = serde_json::from_value(ssh_val).expect("decode SignedSshCert");
    assert!(
        signed_ssh
            .signed_key
            .starts_with("ssh-ed25519-cert-v01@openssh.com "),
        "unexpected SSH cert: {}",
        signed_ssh.signed_key
    );
    assert_eq!(signed_ssh.ttl_secs, 300);

    // 5. Capability requests enforce SPIFFE identity matching and record audit trail.
    let (unauth_status, _) = send_req(
        &router,
        Method::POST,
        "/v1/capabilities/request",
        None,
        Some(json!({
            "request_id": "cap-missing-spiffe",
            "deployment": "prod",
            "host_id": "host-1",
            "session_id": "sess-1",
            "capability": "git_read",
            "resource": "repo/vakhta",
            "justification": "read repo",
            "estimated_cost_units": 5
        })),
    )
    .await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

    let (spoof_status, _) = send_req(
        &router,
        Method::POST,
        "/v1/capabilities/request",
        Some("spiffe://vakhta.internal/host/host-9/session/sess-9"),
        Some(json!({
            "request_id": "cap-spoof-spiffe",
            "deployment": "prod",
            "host_id": "host-1",
            "session_id": "sess-1",
            "capability": "git_read",
            "resource": "repo/vakhta",
            "justification": "spoofed read",
            "estimated_cost_units": 5
        })),
    )
    .await;
    assert_eq!(spoof_status, StatusCode::FORBIDDEN);

    let (ok_status, cap_val) = send_req(
        &router,
        Method::POST,
        "/v1/capabilities/request",
        Some(spiffe_id),
        Some(json!({
            "request_id": "cap-valid-spiffe",
            "deployment": "prod",
            "host_id": "host-1",
            "session_id": "sess-1",
            "capability": "git_read",
            "resource": "repo/vakhta",
            "justification": "read repo with SPIFFE SVID",
            "estimated_cost_units": 5
        })),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    let cap_decision: BrokerDecision = serde_json::from_value(cap_val).expect("decode decision");
    assert!(matches!(cap_decision, BrokerDecision::Allow { .. }));

    // 6. Confirm the Capability Broker audited the X.509 cert, SSH cert, and capability grant.
    let (audit_status, audit_val) = send_req(&router, Method::GET, "/v1/audit", None, None).await;
    assert_eq!(audit_status, StatusCode::OK);
    let audit: Vec<AuditEntry> = serde_json::from_value(audit_val).expect("decode audit");
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[0].capability, Capability::CertSign);
    assert!(audit[0].resource.starts_with("x509:"));
    assert_eq!(audit[1].capability, Capability::CertSign);
    assert!(audit[1].resource.starts_with("ssh:"));
    assert_eq!(audit[2].capability, Capability::GitRead);
}
