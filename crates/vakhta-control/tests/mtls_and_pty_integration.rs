use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, SanType,
};
use reqwest::{Client, StatusCode};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use vakhta_control::{
    ControlPlane, ControlPlaneOptions, MtlsServerConfig, RecordingNotifier, build_router,
    serve_mtls,
};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::JsonFileSnapshotStore;

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn resolve_runner_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("VAKHTA_RUNNER_BIN") {
        let pb = PathBuf::from(path);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(target_profile_dir) = exe.parent().and_then(Path::parent) {
            let candidate = target_profile_dir.join("vakhta-runner");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn resolve_cli_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("VAKHTA_CLI_BIN") {
        let pb = PathBuf::from(path);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(target_profile_dir) = exe.parent().and_then(Path::parent) {
            let candidate = target_profile_dir.join("vakhta");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

async fn wait_for_runner_online(client: &Client, base_url: &str, host_id: &str) {
    for _ in 0..150 {
        if let Ok(resp) = client.get(format!("{base_url}/v1/runners")).send().await {
            if let Ok(val) = resp.json::<Value>().await {
                if val
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|r| r["host_id"] == json!(host_id)))
                {
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("vakhta-runner '{host_id}' did not register in time");
}

struct GeneratedPki {
    ca_cert_path: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
    human_cert_path: PathBuf,
    human_key_path: PathBuf,
    guest_cert_path: PathBuf,
    guest_key_path: PathBuf,
}

fn generate_test_pki(dir: &Path) -> GeneratedPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("ca key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "vakhta-test-ca");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).expect("sign ca");

    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("server key");
    let mut server_params = CertificateParams::default();
    server_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    server_params.subject_alt_names = vec![
        SanType::DnsName("localhost".to_string().try_into().expect("dns san")),
        SanType::IpAddress("127.0.0.1".parse::<IpAddr>().expect("ip")),
    ];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("sign server cert");

    let issue_client = |cn: &str, spiffe_uri: &str| -> (Certificate, KeyPair) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("client key");
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.subject_alt_names = vec![SanType::URI(
            spiffe_uri.to_string().try_into().expect("uri san"),
        )];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params
            .signed_by(&key, &ca_cert, &ca_key)
            .expect("sign client cert");
        (cert, key)
    };

    let (human_cert, human_key) = issue_client("john", "spiffe://vakhta.internal/human/john");
    let (guest_cert, guest_key) =
        issue_client("browser-1", "spiffe://vakhta.internal/guest/browser-1");

    let ca_cert_path = dir.join("ca.pem");
    let server_cert_path = dir.join("server.pem");
    let server_key_path = dir.join("server.key");
    let human_cert_path = dir.join("human.pem");
    let human_key_path = dir.join("human.key");
    let guest_cert_path = dir.join("guest.pem");
    let guest_key_path = dir.join("guest.key");

    fs::write(&ca_cert_path, ca_cert.pem()).expect("write ca.pem");
    fs::write(&server_cert_path, server_cert.pem()).expect("write server.pem");
    fs::write(&server_key_path, server_key.serialize_pem()).expect("write server.key");
    fs::write(&human_cert_path, human_cert.pem()).expect("write human.pem");
    fs::write(&human_key_path, human_key.serialize_pem()).expect("write human.key");
    fs::write(&guest_cert_path, guest_cert.pem()).expect("write guest.pem");
    fs::write(&guest_key_path, guest_key.serialize_pem()).expect("write guest.key");

    GeneratedPki {
        ca_cert_path,
        server_cert_path,
        server_key_path,
        human_cert_path,
        human_key_path,
        guest_cert_path,
        guest_key_path,
    }
}

fn build_tls_client(ca_path: &Path, client_pair: Option<(&Path, &Path)>) -> Client {
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(ca_path).expect("read ca pem") {
        roots.add(item.expect("ca der")).expect("add root");
    }
    let provider = Arc::new(vakhta_control::pq_p384_crypto_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots);
    let mut tls_cfg = if let Some((cert_path, key_path)) = client_pair {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .expect("read client cert")
            .map(|item| item.expect("client der"))
            .collect();
        let key = PrivateKeyDer::from_pem_file(key_path).expect("read client key");
        builder
            .with_client_auth_cert(certs, key)
            .expect("client auth cert")
    } else {
        builder.with_no_client_auth()
    };
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(Duration::from_secs(15))
        .build()
        .expect("build reqwest tls client")
}

#[tokio::test]
async fn mtls_spiffe_anti_spoofing_live_pty_proxy_and_cli_roundtrip() {
    let runner_bin = resolve_runner_bin()
        .expect("vakhta-runner binary not found; build vakhta-runner or set VAKHTA_RUNNER_BIN");

    let dir = tempfile::tempdir().expect("tempdir");
    let pki = generate_test_pki(dir.path());

    // 1. Start live mTLS vakhtad server with mtls_enforced=true.
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem-cas")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let options = ControlPlaneOptions {
        mtls_enforced: true,
        ..ControlPlaneOptions::default()
    };
    let cp = ControlPlane::open_with_options(snapshot_store, cas, notifier, options)
        .expect("open control plane");
    let router = build_router(cp);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls listener");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("https://{addr}");

    let mtls_cfg = MtlsServerConfig {
        cert_path: pki.server_cert_path.clone(),
        key_path: pki.server_key_path.clone(),
        client_ca_path: Some(pki.ca_cert_path.clone()),
    };
    let server_handle = tokio::spawn(async move {
        serve_mtls(listener, router, mtls_cfg)
            .await
            .expect("serve mtls");
    });

    let anon_client = build_tls_client(&pki.ca_cert_path, None);
    let human_client = build_tls_client(
        &pki.ca_cert_path,
        Some((&pki.human_cert_path, &pki.human_key_path)),
    );
    let guest_client = build_tls_client(
        &pki.ca_cert_path,
        Some((&pki.guest_cert_path, &pki.guest_key_path)),
    );

    // 2. Spawn live vakhta-runner over mTLS to host multi-session PTYs.
    let mut runner = ChildGuard(Some(
        Command::new(&runner_bin)
            .arg("--server")
            .arg(&base_url)
            .arg("--tls-ca")
            .arg(&pki.ca_cert_path)
            .arg("--tls-cert")
            .arg(&pki.human_cert_path)
            .arg("--tls-key")
            .arg(&pki.human_key_path)
            .arg("--host-id")
            .arg("uz801-edge-1")
            .arg("--no-llm-proxy")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vakhta-runner daemon"),
    ));
    wait_for_runner_online(&human_client, &base_url, "uz801-edge-1").await;

    // Proof 1: /healthz returns 200 OK over TLS even without a client cert.
    let health = anon_client
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .expect("GET /healthz");
    assert_eq!(health.status(), StatusCode::OK);
    let health_json: Value = health.json().await.expect("decode healthz");
    assert_eq!(health_json["status"], json!("ok"));

    // Proof 1b: a classical-only client restricted to P-256 / X25519 (below P-384 / PQ floor)
    // is rejected at TLS handshake.
    let mut weak_roots = RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(&pki.ca_cert_path).expect("read ca pem") {
        weak_roots.add(item.expect("ca der")).expect("add root");
    }
    let mut weak_provider = rustls::crypto::aws_lc_rs::default_provider();
    weak_provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ];
    let weak_tls = ClientConfig::builder_with_provider(Arc::new(weak_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("weak tls13")
        .with_root_certificates(weak_roots)
        .with_no_client_auth();
    let weak_client = Client::builder()
        .use_preconfigured_tls(weak_tls)
        .timeout(Duration::from_secs(5))
        .build()
        .expect("weak client");
    assert!(
        weak_client
            .get(format!("{base_url}/healthz"))
            .send()
            .await
            .is_err(),
        "expected classical-only P-256/X25519 TLS client to be rejected"
    );

    // Proof 2: /v1/sessions without a client cert returns 401 Unauthorized.
    let unauth = anon_client
        .get(format!("{base_url}/v1/sessions"))
        .header("x-spiffe-id", "spiffe://vakhta.internal/human/john")
        .send()
        .await
        .expect("GET /v1/sessions unauthenticated");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Proof 4a: human/john client creates a session (201 Created).
    let create = human_client
        .post(format!("{base_url}/v1/sessions"))
        .json(&json!({
            "session_id": "sess-mtls-pty",
            "host_id": "uz801-edge-1"
        }))
        .send()
        .await
        .expect("POST /v1/sessions");
    assert_eq!(create.status(), StatusCode::CREATED);

    // Proof 3: guest/browser-1 cert sending spoofed X-SPIFFE-ID: human/john is STILL
    // treated as guest/browser-1 and rejected 403 step_up_required on steer and pty/open!
    let spoofed_steer = guest_client
        .post(format!("{base_url}/v1/sessions/sess-mtls-pty/steer"))
        .header("x-spiffe-id", "spiffe://vakhta.internal/human/john")
        .json(&json!({
            "request_id": "spoof-steer-1",
            "prompt": "attempt spoofed steer"
        }))
        .send()
        .await
        .expect("spoofed steer");
    assert_eq!(spoofed_steer.status(), StatusCode::FORBIDDEN);
    let spoofed_steer_body: Value = spoofed_steer.json().await.expect("decode spoofed steer");
    let err_msg = spoofed_steer_body["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("step_up_required") && err_msg.contains("guest/browser-1"),
        "expected guest/browser-1 step_up_required, got: {spoofed_steer_body}"
    );

    let spoofed_pty = guest_client
        .post(format!("{base_url}/v1/sessions/sess-mtls-pty/pty/open"))
        .header("x-spiffe-id", "spiffe://vakhta.internal/human/john")
        .json(&json!({
            "argv": ["/bin/sh", "-c", "echo pwned"],
            "rows": 24,
            "cols": 80
        }))
        .send()
        .await
        .expect("spoofed pty/open");
    assert_eq!(spoofed_pty.status(), StatusCode::FORBIDDEN);
    let spoofed_pty_body: Value = spoofed_pty.json().await.expect("decode spoofed pty");
    let pty_err_msg = spoofed_pty_body["error"].as_str().unwrap_or("");
    assert!(
        pty_err_msg.contains("step_up_required") && pty_err_msg.contains("guest/browser-1"),
        "expected guest/browser-1 step_up_required on pty/open, got: {spoofed_pty_body}"
    );

    // Guest creates a step-up challenge for itself, then tries to self-verify while spoofing
    // X-SPIFFE-ID: human/john and approver_spiffe_id: human/john -> must still fail with 403.
    let challenge_resp = guest_client
        .post(format!("{base_url}/v1/stepup/challenge"))
        .json(&json!({
            "action": "steer_session",
            "resource": "sess-mtls-pty"
        }))
        .send()
        .await
        .expect("POST stepup/challenge");
    assert_eq!(challenge_resp.status(), StatusCode::CREATED);
    let challenge: Value = challenge_resp.json().await.expect("decode challenge");
    let challenge_id = challenge["challenge_id"].as_str().expect("challenge_id");

    let spoofed_verify = guest_client
        .post(format!("{base_url}/v1/stepup/{challenge_id}/verify"))
        .header("x-spiffe-id", "spiffe://vakhta.internal/human/john")
        .json(&json!({
            "approver_spiffe_id": "spiffe://vakhta.internal/human/john",
            "method": "hardware_fido2_assertion"
        }))
        .send()
        .await
        .expect("POST spoofed stepup/verify");
    assert_eq!(spoofed_verify.status(), StatusCode::FORBIDDEN);
    let spoofed_verify_body: Value = spoofed_verify.json().await.expect("decode spoofed verify");
    assert!(
        spoofed_verify_body["error"]
            .as_str()
            .unwrap_or("")
            .contains("guest/browser-1"),
        "expected guest/browser-1 rejection on spoofed verify, got: {spoofed_verify_body}"
    );

    // Proof 4b: human/john opens live raw PTY, writes input, reads output, resizes, closes,
    // and verifies ToolCall / ToolResult deltas are recorded on the session.
    let pty_open_resp = human_client
        .post(format!("{base_url}/v1/sessions/sess-mtls-pty/pty/open"))
        .json(&json!({
            "argv": [
                "/bin/sh",
                "-c",
                "printf 'mtls-pty-ready\\n'; read x; printf 'got:%s\\n' \"$x\""
            ],
            "rows": 24,
            "cols": 80
        }))
        .send()
        .await
        .expect("POST pty/open");
    assert_eq!(pty_open_resp.status(), StatusCode::OK);
    let pty_open: Value = pty_open_resp.json().await.expect("decode pty/open");

    let sandbox_no_ptmx = pty_open["ok"] == json!(false)
        && pty_open["error"]
            .as_str()
            .is_some_and(|e| e.contains("posix_openpt") || e.contains("OpenPtmxFailed"))
        && std::env::var_os("NIX_BUILD_TOP").is_some();

    if !sandbox_no_ptmx {
        assert_eq!(
            pty_open["ok"],
            json!(true),
            "pty/open failed unexpectedly: {pty_open}"
        );
        assert!(pty_open["pid"].as_i64().unwrap_or(0) > 0);

        let pty_resize: Value = human_client
            .post(format!("{base_url}/v1/sessions/sess-mtls-pty/pty/resize"))
            .json(&json!({ "rows": 40, "cols": 120 }))
            .send()
            .await
            .expect("POST pty/resize")
            .json()
            .await
            .expect("decode pty/resize");
        assert_eq!(pty_resize["ok"], json!(true));
        assert_eq!(pty_resize["rows"], json!(40));
        assert_eq!(pty_resize["cols"], json!(120));

        let mut captured = String::new();
        for _ in 0..25 {
            let chunk: Value = human_client
                .post(format!("{base_url}/v1/sessions/sess-mtls-pty/pty/read"))
                .json(&json!({ "timeout_ms": 150 }))
                .send()
                .await
                .expect("POST pty/read")
                .json()
                .await
                .expect("decode pty/read");
            assert_eq!(chunk["ok"], json!(true));
            captured.push_str(chunk["data"].as_str().unwrap_or(""));
            if captured.contains("mtls-pty-ready") {
                break;
            }
        }
        assert!(
            captured.contains("mtls-pty-ready"),
            "expected mtls-pty-ready in PTY output, got: {captured:?}"
        );

        let pty_write: Value = human_client
            .post(format!("{base_url}/v1/sessions/sess-mtls-pty/pty/write"))
            .json(&json!({ "data": "hello-mycelium\n" }))
            .send()
            .await
            .expect("POST pty/write")
            .json()
            .await
            .expect("decode pty/write");
        assert_eq!(pty_write["ok"], json!(true));
        assert_eq!(pty_write["written"], json!(15));

        let mut saw_exit = false;
        for _ in 0..25 {
            let chunk: Value = human_client
                .post(format!("{base_url}/v1/sessions/sess-mtls-pty/pty/read"))
                .json(&json!({ "timeout_ms": 150 }))
                .send()
                .await
                .expect("POST pty/read after write")
                .json()
                .await
                .expect("decode pty/read after write");
            assert_eq!(chunk["ok"], json!(true));
            captured.push_str(chunk["data"].as_str().unwrap_or(""));
            if chunk["exited"] == json!(true) {
                saw_exit = true;
            }
            if captured.contains("got:hello-mycelium") && saw_exit {
                break;
            }
        }
        assert!(
            captured.contains("got:hello-mycelium"),
            "expected got:hello-mycelium in PTY output, got: {captured:?}"
        );
        assert!(saw_exit, "expected PTY process to exit cleanly");

        let pty_close: Value = human_client
            .post(format!("{base_url}/v1/sessions/sess-mtls-pty/pty/close"))
            .send()
            .await
            .expect("POST pty/close")
            .json()
            .await
            .expect("decode pty/close");
        assert_eq!(pty_close["ok"], json!(true));

        let sess: Value = human_client
            .get(format!("{base_url}/v1/sessions/sess-mtls-pty"))
            .send()
            .await
            .expect("GET session")
            .json()
            .await
            .expect("decode session");
        let deltas = sess["session"]["deltas"].as_array().expect("deltas array");
        assert!(
            deltas.iter().any(|d| d["kind"] == json!("tool_call")
                && d["payload"]["op"] == json!("pty_open")),
            "expected ToolCall pty_open delta, got: {deltas:?}"
        );
        assert!(
            deltas
                .iter()
                .any(|d| d["kind"] == json!("tool_result")
                    && d["payload"]["op"] == json!("pty_close")),
            "expected ToolResult pty_close delta, got: {deltas:?}"
        );
    }

    // Proof 5: Run actual `vakhta` CLI binary against the live mTLS server.
    let cli_bin = resolve_cli_bin()
        .expect("vakhta CLI binary not found; build vakhta-cli or set VAKHTA_CLI_BIN");

    let base_url_cli = base_url.clone();
    let ca_cli = pki.ca_cert_path.clone();
    let cert_cli = pki.human_cert_path.clone();
    let key_cli = pki.human_key_path.clone();
    let cli_bin_sessions = cli_bin.clone();
    let sessions_out = tokio::task::spawn_blocking(move || {
        Command::new(&cli_bin_sessions)
            .arg("--server")
            .arg(&base_url_cli)
            .arg("--tls-ca")
            .arg(&ca_cli)
            .arg("--tls-cert")
            .arg(&cert_cli)
            .arg("--tls-key")
            .arg(&key_cli)
            .arg("sessions")
            .arg("--json")
            .output()
            .expect("run vakhta sessions --json")
    })
    .await
    .expect("join cli sessions task");

    assert!(
        sessions_out.status.success(),
        "vakhta sessions --json failed: stderr={}",
        String::from_utf8_lossy(&sessions_out.stderr)
    );
    let cli_sessions: Value =
        serde_json::from_slice(&sessions_out.stdout).expect("parse vakhta sessions --json output");
    let arr = cli_sessions.as_array().expect("sessions JSON array");
    assert!(
        arr.iter()
            .any(|item| item["session"]["session_id"] == json!("sess-mtls-pty")),
        "expected sess-mtls-pty in CLI sessions JSON, got: {cli_sessions}"
    );

    let base_url_text = base_url.clone();
    let ca_text = pki.ca_cert_path.clone();
    let cert_text = pki.human_cert_path.clone();
    let key_text = pki.human_key_path.clone();
    let cli_bin_text = cli_bin.clone();
    let sessions_text_out = tokio::task::spawn_blocking(move || {
        Command::new(&cli_bin_text)
            .arg("--server")
            .arg(&base_url_text)
            .arg("--tls-ca")
            .arg(&ca_text)
            .arg("--tls-cert")
            .arg(&cert_text)
            .arg("--tls-key")
            .arg(&key_text)
            .arg("sessions")
            .output()
            .expect("run vakhta sessions")
    })
    .await
    .expect("join cli sessions text task");
    assert!(sessions_text_out.status.success());
    assert!(
        String::from_utf8_lossy(&sessions_text_out.stdout).contains("sess-mtls-pty"),
        "expected sess-mtls-pty in grouped CLI output"
    );

    if !sandbox_no_ptmx {
        let base_url_pty = base_url.clone();
        let ca_pty = pki.ca_cert_path.clone();
        let cert_pty = pki.human_cert_path.clone();
        let key_pty = pki.human_key_path.clone();
        let pty_cli_out = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || {
                // Keep stdin piped and open (without --read-only) to prove the
                // CLI exits promptly on remote PTY EOF instead of hanging on stdin.
                let mut child = Command::new(&cli_bin)
                    .arg("--server")
                    .arg(&base_url_pty)
                    .arg("--tls-ca")
                    .arg(&ca_pty)
                    .arg("--tls-cert")
                    .arg(&cert_pty)
                    .arg("--tls-key")
                    .arg(&key_pty)
                    .arg("attach")
                    .arg("sess-mtls-pty")
                    .arg("--pty")
                    .arg("--cmd")
                    .arg("printf 'cli-mtls-pty-ok\\n'")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn vakhta attach --pty");
                let _open_stdin = child.stdin.take();
                child
                    .wait_with_output()
                    .expect("wait for vakhta attach --pty")
            }),
        )
        .await
        .expect("vakhta attach --pty timed out waiting on open stdin")
        .expect("join cli attach --pty task");
        assert!(
            pty_cli_out.status.success(),
            "vakhta attach --pty failed: stderr={}",
            String::from_utf8_lossy(&pty_cli_out.stderr)
        );
        let pty_stdout = String::from_utf8_lossy(&pty_cli_out.stdout);
        assert!(
            pty_stdout.contains("cli-mtls-pty-ok"),
            "expected cli-mtls-pty-ok in CLI PTY stdout, got: {pty_stdout:?}"
        );
    }

    // Cleanly shut down vakhta-runner daemon and server.
    if let Some(mut child) = runner.0.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    server_handle.abort();
}
