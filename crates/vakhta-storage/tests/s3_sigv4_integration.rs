use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::any;
use tokio::net::TcpListener;
use vakhta_storage::cas::{MultiBackendCas, ObjectStore, S3BackendConfig, StorageError};
use vakhta_storage::s3::{
    S3Credentials, S3ObjectStore, SigV4Headers, SigV4Request, verify_s3_signature,
};

#[derive(Clone)]
struct MockS3State {
    region: String,
    creds: S3Credentials,
    available: Arc<AtomicBool>,
    corrupt_reads: Arc<AtomicBool>,
    objects: Arc<RwLock<BTreeMap<String, Vec<u8>>>>,
    verified_requests: Arc<RwLock<Vec<String>>>,
}

impl MockS3State {
    fn new(region: &str, creds: S3Credentials) -> Self {
        Self {
            region: region.to_string(),
            creds,
            available: Arc::new(AtomicBool::new(true)),
            corrupt_reads: Arc::new(AtomicBool::new(false)),
            objects: Arc::new(RwLock::new(BTreeMap::new())),
            verified_requests: Arc::new(RwLock::new(Vec::new())),
        }
    }
}

async fn handle_s3(
    State(state): State<MockS3State>,
    method: Method,
    Path(rest): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Bytes) {
    if !state.available.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Bytes::from_static(b"simulated backend outage"),
        );
    }

    let canonical_uri = format!("/{rest}");
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let content_sha = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let sig_req = SigV4Request {
        method: method.as_str(),
        canonical_uri: &canonical_uri,
        canonical_query: "",
        host,
        region: &state.region,
        payload: &body,
    };
    let sig_headers = SigV4Headers {
        host: host.to_string(),
        amz_date: amz_date.to_string(),
        content_sha256: content_sha.to_string(),
        authorization: auth.to_string(),
        security_token: headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string),
    };
    if let Err(err) = verify_s3_signature(&sig_req, &sig_headers, &state.creds) {
        return (StatusCode::FORBIDDEN, Bytes::from(err));
    }

    state.verified_requests.write().expect("lock").push(format!(
        "{} {}",
        method.as_str(),
        canonical_uri
    ));

    match method {
        Method::PUT => {
            state
                .objects
                .write()
                .expect("lock")
                .insert(canonical_uri, body.to_vec());
            (StatusCode::OK, Bytes::new())
        }
        Method::GET => {
            let guard = state.objects.read().expect("lock");
            match guard.get(&canonical_uri) {
                Some(data) => {
                    if state.corrupt_reads.load(Ordering::SeqCst) {
                        let mut bad = data.clone();
                        if let Some(first) = bad.first_mut() {
                            *first ^= 0xff;
                        }
                        (StatusCode::OK, Bytes::from(bad))
                    } else {
                        (StatusCode::OK, Bytes::from(data.clone()))
                    }
                }
                None => (StatusCode::NOT_FOUND, Bytes::from_static(b"NoSuchKey")),
            }
        }
        Method::HEAD => {
            let exists = state
                .objects
                .read()
                .expect("lock")
                .contains_key(&canonical_uri);
            if exists {
                (StatusCode::OK, Bytes::new())
            } else {
                (StatusCode::NOT_FOUND, Bytes::new())
            }
        }
        Method::DELETE => {
            let removed = state
                .objects
                .write()
                .expect("lock")
                .remove(&canonical_uri)
                .is_some();
            if removed {
                (StatusCode::NO_CONTENT, Bytes::new())
            } else {
                (StatusCode::NOT_FOUND, Bytes::new())
            }
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, Bytes::new()),
    }
}

async fn spawn_mock_s3(state: MockS3State) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/{*rest}", any(handle_s3))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock s3");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_sigv4_fanout_failover_corruption_detection_and_tombstone_scrub() {
    let creds_primary = S3Credentials {
        access_key_id: "VAKHTA_PRIMARY_KEY".to_string(),
        secret_access_key: "primary-ephemeral-secret-key".to_string(),
        session_token: Some("sts-primary-token".to_string()),
    };
    let creds_secondary = S3Credentials {
        access_key_id: "VAKHTA_SECONDARY_KEY".to_string(),
        secret_access_key: "secondary-ephemeral-secret-key".to_string(),
        session_token: None,
    };

    let state_primary = MockS3State::new("us-west-004", creds_primary.clone());
    let state_secondary = MockS3State::new("auto", creds_secondary.clone());

    let (ep_primary, h1) = spawn_mock_s3(state_primary.clone()).await;
    let (ep_secondary, h2) = spawn_mock_s3(state_secondary.clone()).await;

    let primary_store = Arc::new(
        S3ObjectStore::new(
            S3BackendConfig {
                name: "b2-primary".to_string(),
                endpoint: ep_primary,
                bucket: "vakhta-cas".to_string(),
                region: "us-west-004".to_string(),
                key_prefix: "prod".to_string(),
            },
            creds_primary,
        )
        .expect("primary S3 store"),
    );
    let secondary_store = Arc::new(
        S3ObjectStore::new(
            S3BackendConfig {
                name: "r2-secondary".to_string(),
                endpoint: ep_secondary,
                bucket: "vakhta-cas-replica".to_string(),
                region: "auto".to_string(),
                key_prefix: String::new(),
            },
            creds_secondary,
        )
        .expect("secondary S3 store"),
    );

    let cas = MultiBackendCas::new(
        vec![
            primary_store.clone() as Arc<dyn ObjectStore>,
            secondary_store.clone() as Arc<dyn ObjectStore>,
        ],
        1,
    );

    // 1. SigV4-signed PUT fan-out to both backends.
    let payload = b"vakhta immutable checkpoint bytes across B2 and R2";
    let report = cas.put(payload).expect("cas put succeeds");
    assert_eq!(report.written_backends, vec!["b2-primary", "r2-secondary"]);
    assert!(report.failed_backends.is_empty());
    assert!(
        primary_store
            .exists(&report.digest)
            .expect("primary exists")
    );
    assert!(
        secondary_store
            .exists(&report.digest)
            .expect("secondary exists")
    );

    // 2. Primary outage -> clean read failover to secondary.
    state_primary.available.store(false, Ordering::SeqCst);
    let failover_bytes = cas.get(&report.digest).expect("failover read succeeds");
    assert_eq!(failover_bytes, payload);

    // 3. Corruption on primary -> SHA-256 verification fails over to clean secondary.
    state_primary.available.store(true, Ordering::SeqCst);
    state_primary.corrupt_reads.store(true, Ordering::SeqCst);
    let healed_bytes = cas
        .get(&report.digest)
        .expect("corruption on primary fails over to secondary");
    assert_eq!(healed_bytes, payload);

    // 4. Corruption on BOTH backends -> IntegrityMismatch error.
    state_secondary.corrupt_reads.store(true, Ordering::SeqCst);
    let err = cas
        .get(&report.digest)
        .expect_err("all corrupted backends must fail SHA-256 verification");
    assert!(matches!(err, StorageError::IntegrityMismatch { .. }));

    // 5. Tombstone + scrub deletes from both S3 backends via SigV4 DELETE.
    state_primary.corrupt_reads.store(false, Ordering::SeqCst);
    state_secondary.corrupt_reads.store(false, Ordering::SeqCst);
    let scrub = cas
        .tombstone_and_scrub(&report.digest)
        .expect("scrub succeeds");
    assert_eq!(scrub.scrubbed_backends, vec!["b2-primary", "r2-secondary"]);
    assert!(!primary_store.exists(&report.digest).expect("primary gone"));
    assert!(
        !secondary_store
            .exists(&report.digest)
            .expect("secondary gone")
    );
    assert!(matches!(
        cas.get(&report.digest),
        Err(StorageError::Tombstoned(_))
    ));

    // Confirm both endpoints cryptographically verified SigV4 headers for PUT/HEAD/GET/DELETE.
    assert!(
        state_primary
            .verified_requests
            .read()
            .expect("lock")
            .iter()
            .any(|r| r.starts_with("PUT /vakhta-cas/prod/objects/"))
    );
    assert!(
        state_secondary
            .verified_requests
            .read()
            .expect("lock")
            .iter()
            .any(|r| r.starts_with("DELETE /vakhta-cas-replica/objects/"))
    );

    h1.abort();
    h2.abort();
}
