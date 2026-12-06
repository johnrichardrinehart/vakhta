use std::fmt::Write as _;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use reqwest::{Client, Method, StatusCode, Url};
use sha2::Sha256;

use crate::cas::{ObjectStore, S3BackendConfig, StorageError, sha256_hex, validate_digest};

type HmacSha256 = Hmac<Sha256>;

/// Credentials used for AWS Signature Version 4 request signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

/// Signed SigV4 HTTP headers attached to an S3 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Headers {
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub authorization: String,
    pub security_token: Option<String>,
}

/// Format Unix epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
#[must_use]
pub fn format_amz_utc(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil-from-days algorithm (UTC Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Canonical request components signed or verified under AWS SigV4.
#[derive(Debug, Clone, Copy)]
pub struct SigV4Request<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub host: &'a str,
    pub region: &'a str,
    pub payload: &'a [u8],
}

/// Compute AWS Signature Version 4 headers for an S3 request.
#[must_use]
pub fn sign_s3_request(
    req: &SigV4Request<'_>,
    creds: &S3Credentials,
    unix_secs: u64,
) -> SigV4Headers {
    let (date_stamp, amz_date) = format_amz_utc(unix_secs);
    let content_sha256 = sha256_hex(req.payload);

    let (canonical_headers, signed_headers) = match &creds.session_token {
        Some(token) => (
            format!(
                "host:{}\nx-amz-content-sha256:{content_sha256}\nx-amz-date:{amz_date}\nx-amz-security-token:{token}\n",
                req.host
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        ),
        None => (
            format!(
                "host:{}\nx-amz-content-sha256:{content_sha256}\nx-amz-date:{amz_date}\n",
                req.host
            ),
            "host;x-amz-content-sha256;x-amz-date",
        ),
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{content_sha256}",
        req.method, req.canonical_uri, req.canonical_query
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", req.region);
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, req.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    SigV4Headers {
        host: req.host.to_string(),
        amz_date,
        content_sha256,
        authorization,
        security_token: creds.session_token.clone(),
    }
}

/// Verify an incoming SigV4 `Authorization` header against expected credentials and payload.
pub fn verify_s3_signature(
    req: &SigV4Request<'_>,
    headers: &SigV4Headers,
    creds: &S3Credentials,
) -> Result<(), String> {
    let actual_payload_hash = sha256_hex(req.payload);
    if headers.content_sha256 != actual_payload_hash {
        return Err(format!(
            "payload SHA-256 mismatch: header={}, actual={actual_payload_hash}",
            headers.content_sha256
        ));
    }
    if headers.amz_date.len() < 8 {
        return Err(format!("invalid x-amz-date: {}", headers.amz_date));
    }
    let date_stamp = &headers.amz_date[0..8];

    let (canonical_headers, signed_headers) = match &creds.session_token {
        Some(token) => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{token}\n",
                req.host, headers.content_sha256, headers.amz_date
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        ),
        None => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                req.host, headers.content_sha256, headers.amz_date
            ),
            "host;x-amz-content-sha256;x-amz-date",
        ),
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        req.method, req.canonical_uri, req.canonical_query, headers.content_sha256
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{credential_scope}\n{canonical_hash}",
        headers.amz_date
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, req.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let expected_auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={expected_sig}",
        creds.access_key_id
    );

    if headers.authorization != expected_auth {
        return Err(format!(
            "SigV4 authorization mismatch: expected {expected_auth}, got {}",
            headers.authorization
        ));
    }
    Ok(())
}

enum WorkerRequest {
    Put {
        digest: String,
        bytes: Vec<u8>,
        reply: mpsc::Sender<Result<(), StorageError>>,
    },
    Get {
        digest: String,
        reply: mpsc::Sender<Result<Vec<u8>, StorageError>>,
    },
    Delete {
        digest: String,
        reply: mpsc::Sender<Result<bool, StorageError>>,
    },
    Exists {
        digest: String,
        reply: mpsc::Sender<Result<bool, StorageError>>,
    },
    Shutdown,
}

#[derive(Debug, Clone)]
struct S3AsyncCore {
    config: S3BackendConfig,
    creds: S3Credentials,
    client: Client,
    endpoint_base: String,
    host_header: String,
}

impl S3AsyncCore {
    fn new(config: S3BackendConfig, creds: S3Credentials) -> Result<Self, StorageError> {
        let parsed = Url::parse(&config.endpoint).map_err(|err| {
            StorageError::Http(format!("invalid S3 endpoint '{}': {err}", config.endpoint))
        })?;
        let host = parsed.host_str().ok_or_else(|| {
            StorageError::Http(format!("S3 endpoint missing host: {}", config.endpoint))
        })?;
        let host_header = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let endpoint_base = config.endpoint.trim_end_matches('/').to_string();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| StorageError::Http(format!("build reqwest client: {err}")))?;

        Ok(Self {
            config,
            creds,
            client,
            endpoint_base,
            host_header,
        })
    }

    fn canonical_uri(&self, digest: &str) -> Result<String, StorageError> {
        validate_digest(digest)?;
        let prefix = self.config.key_prefix.trim_matches('/');
        let key = if prefix.is_empty() {
            format!("objects/{}/{digest}", &digest[0..2])
        } else {
            format!("{prefix}/objects/{}/{digest}", &digest[0..2])
        };
        Ok(format!("/{}/{key}", self.config.bucket.trim_matches('/')))
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    async fn send_signed(
        &self,
        method: Method,
        digest: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, StorageError> {
        let canonical_uri = self.canonical_uri(digest)?;
        let url = format!("{}{canonical_uri}", self.endpoint_base);
        let sig_req = SigV4Request {
            method: method.as_str(),
            canonical_uri: &canonical_uri,
            canonical_query: "",
            host: &self.host_header,
            region: &self.config.region,
            payload: &body,
        };
        let sig = sign_s3_request(&sig_req, &self.creds, Self::now_secs());

        let mut req = self
            .client
            .request(method, &url)
            .header("host", &sig.host)
            .header("x-amz-date", &sig.amz_date)
            .header("x-amz-content-sha256", &sig.content_sha256)
            .header("authorization", &sig.authorization);
        if let Some(ref token) = sig.security_token {
            req = req.header("x-amz-security-token", token);
        }
        if !body.is_empty() {
            req = req.body(body);
        }

        req.send()
            .await
            .map_err(|err| StorageError::BackendUnavailable {
                backend: self.config.name.clone(),
                message: err.to_string(),
            })
    }

    async fn put_object(&self, digest: &str, bytes: &[u8]) -> Result<(), StorageError> {
        let resp = self
            .send_signed(Method::PUT, digest, bytes.to_vec())
            .await?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        Err(StorageError::BackendUnavailable {
            backend: self.config.name.clone(),
            message: format!("S3 PUT failed with HTTP {status}: {text}"),
        })
    }

    async fn get_object(&self, digest: &str) -> Result<Vec<u8>, StorageError> {
        let resp = self.send_signed(Method::GET, digest, Vec::new()).await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound(digest.to_string()));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(StorageError::BackendUnavailable {
                backend: self.config.name.clone(),
                message: format!("S3 GET failed with HTTP {status}: {text}"),
            });
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|err| StorageError::BackendUnavailable {
                backend: self.config.name.clone(),
                message: format!("S3 GET body read failed: {err}"),
            })
    }

    async fn delete_object(&self, digest: &str) -> Result<bool, StorageError> {
        let resp = self.send_signed(Method::DELETE, digest, Vec::new()).await?;
        match resp.status() {
            StatusCode::NOT_FOUND => Ok(false),
            status if status.is_success() => Ok(true),
            status => {
                let text = resp.text().await.unwrap_or_default();
                Err(StorageError::BackendUnavailable {
                    backend: self.config.name.clone(),
                    message: format!("S3 DELETE failed with HTTP {status}: {text}"),
                })
            }
        }
    }

    async fn exists(&self, digest: &str) -> Result<bool, StorageError> {
        let resp = self.send_signed(Method::HEAD, digest, Vec::new()).await?;
        match resp.status() {
            StatusCode::NOT_FOUND => Ok(false),
            status if status.is_success() => Ok(true),
            status => Err(StorageError::BackendUnavailable {
                backend: self.config.name.clone(),
                message: format!("S3 HEAD failed with HTTP {status}"),
            }),
        }
    }
}

/// Pure-Rust AWS SigV4 S3-compatible `ObjectStore` for B2, R2, MinIO, Garage, and AWS S3.
///
/// Sync `ObjectStore` trait calls execute on an isolated worker thread so callers inside an active
/// Tokio runtime never trigger nested-runtime panics.
pub struct S3ObjectStore {
    core: Arc<S3AsyncCore>,
    worker_tx: Mutex<Option<mpsc::Sender<WorkerRequest>>>,
    worker_thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for S3ObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3ObjectStore")
            .field("name", &self.core.config.name)
            .field("endpoint", &self.core.config.endpoint)
            .field("bucket", &self.core.config.bucket)
            .field("region", &self.core.config.region)
            .finish()
    }
}

impl S3ObjectStore {
    /// Construct a new SigV4 S3 object store for `config` and `creds`.
    pub fn new(config: S3BackendConfig, creds: S3Credentials) -> Result<Self, StorageError> {
        let core = Arc::new(S3AsyncCore::new(config, creds)?);
        let (tx, rx) = mpsc::channel::<WorkerRequest>();
        let worker_core = core.clone();

        let handle = std::thread::Builder::new()
            .name(format!("vakhta-s3-{}", core.config.name))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build S3 worker runtime");
                while let Ok(req) = rx.recv() {
                    match req {
                        WorkerRequest::Put {
                            digest,
                            bytes,
                            reply,
                        } => {
                            let res = rt.block_on(worker_core.put_object(&digest, &bytes));
                            let _ = reply.send(res);
                        }
                        WorkerRequest::Get { digest, reply } => {
                            let res = rt.block_on(worker_core.get_object(&digest));
                            let _ = reply.send(res);
                        }
                        WorkerRequest::Delete { digest, reply } => {
                            let res = rt.block_on(worker_core.delete_object(&digest));
                            let _ = reply.send(res);
                        }
                        WorkerRequest::Exists { digest, reply } => {
                            let res = rt.block_on(worker_core.exists(&digest));
                            let _ = reply.send(res);
                        }
                        WorkerRequest::Shutdown => break,
                    }
                }
            })
            .map_err(StorageError::Io)?;

        Ok(Self {
            core,
            worker_tx: Mutex::new(Some(tx)),
            worker_thread: Mutex::new(Some(handle)),
        })
    }

    /// Return the backend configuration descriptor.
    #[must_use]
    pub fn config(&self) -> &S3BackendConfig {
        &self.core.config
    }

    /// Async SigV4 PUT under content-addressed `digest`.
    pub async fn put_object_async(&self, digest: &str, bytes: &[u8]) -> Result<(), StorageError> {
        self.core.put_object(digest, bytes).await
    }

    /// Async SigV4 GET for `digest`.
    pub async fn get_object_async(&self, digest: &str) -> Result<Vec<u8>, StorageError> {
        self.core.get_object(digest).await
    }

    /// Async SigV4 DELETE for `digest`.
    pub async fn delete_object_async(&self, digest: &str) -> Result<bool, StorageError> {
        self.core.delete_object(digest).await
    }

    /// Async SigV4 HEAD existence probe for `digest`.
    pub async fn exists_async(&self, digest: &str) -> Result<bool, StorageError> {
        self.core.exists(digest).await
    }

    fn send_worker(&self, req: WorkerRequest) -> Result<(), StorageError> {
        let guard = self.worker_tx.lock().expect("lock poisoned");
        let tx = guard
            .as_ref()
            .ok_or_else(|| StorageError::BackendUnavailable {
                backend: self.core.config.name.clone(),
                message: "S3 worker shut down".to_string(),
            })?;
        tx.send(req).map_err(|_| StorageError::BackendUnavailable {
            backend: self.core.config.name.clone(),
            message: "S3 worker channel closed".to_string(),
        })
    }
}

impl Drop for S3ObjectStore {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.worker_tx.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(WorkerRequest::Shutdown);
            }
        }
        if let Ok(mut guard) = self.worker_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

impl ObjectStore for S3ObjectStore {
    fn name(&self) -> &str {
        &self.core.config.name
    }

    fn put_object(&self, digest: &str, bytes: &[u8]) -> Result<(), StorageError> {
        validate_digest(digest)?;
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_worker(WorkerRequest::Put {
            digest: digest.to_string(),
            bytes: bytes.to_vec(),
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StorageError::BackendUnavailable {
                backend: self.core.config.name.clone(),
                message: "S3 worker dropped reply".to_string(),
            })?
    }

    fn get_object(&self, digest: &str) -> Result<Vec<u8>, StorageError> {
        validate_digest(digest)?;
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_worker(WorkerRequest::Get {
            digest: digest.to_string(),
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StorageError::BackendUnavailable {
                backend: self.core.config.name.clone(),
                message: "S3 worker dropped reply".to_string(),
            })?
    }

    fn delete_object(&self, digest: &str) -> Result<bool, StorageError> {
        validate_digest(digest)?;
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_worker(WorkerRequest::Delete {
            digest: digest.to_string(),
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StorageError::BackendUnavailable {
                backend: self.core.config.name.clone(),
                message: "S3 worker dropped reply".to_string(),
            })?
    }

    fn exists(&self, digest: &str) -> Result<bool, StorageError> {
        validate_digest(digest)?;
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_worker(WorkerRequest::Exists {
            digest: digest.to_string(),
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StorageError::BackendUnavailable {
                backend: self.core.config.name.clone(),
                message: "S3 worker dropped reply".to_string(),
            })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_amz_timestamps_accurately() {
        assert_eq!(
            format_amz_utc(0),
            ("19700101".to_string(), "19700101T000000Z".to_string())
        );
        // 2013-05-24T00:00:00Z (AWS SigV4 test vector timestamp).
        assert_eq!(
            format_amz_utc(1_369_353_600),
            ("20130524".to_string(), "20130524T000000Z".to_string())
        );
    }

    #[test]
    fn signs_and_verifies_sigv4_headers_roundtrip() {
        let creds = S3Credentials {
            access_key_id: "AKIAEXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: Some("ephemeral-sts-token".to_string()),
        };
        let payload = b"immutable cas payload";
        let req = SigV4Request {
            method: "PUT",
            canonical_uri: "/vakhta-cas/objects/ab/abcdef",
            canonical_query: "",
            host: "127.0.0.1:9000",
            region: "us-east-1",
            payload,
        };
        let headers = sign_s3_request(&req, &creds, 1_700_000_000);
        assert!(headers.authorization.starts_with("AWS4-HMAC-SHA256 "));
        verify_s3_signature(&req, &headers, &creds).expect("valid SigV4 signature verifies");

        let tampered_req = SigV4Request {
            payload: b"tampered payload",
            ..req
        };
        assert!(verify_s3_signature(&tampered_req, &headers, &creds).is_err());
    }
}
