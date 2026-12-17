use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use vakhta_core::identity::{CertTtlPolicy, HardwareCsrMetadata, IdentityError, SpiffeIdentity};
use x509_parser::pem::parse_x509_pem;

/// Errors returned by OpenBao PKI, SSH CA, and SPIFFE JWT-SVID exchange operations.
#[derive(Debug, Error)]
pub enum OpenBaoError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("invalid OpenBao configuration: {0}")]
    InvalidConfig(String),
    #[error("OpenBao HTTP error: {0}")]
    Http(String),
    #[error("OpenBao API returned HTTP {status}: {body}")]
    Api { status: u16, body: String },
    #[error("invalid CSR or certificate payload: {0}")]
    InvalidCertificate(String),
    #[error("ephemeral OpenBao token or SPIFFE JWT-SVID is required")]
    AuthRequired,
}

/// Configuration for the OpenBao PKI, SSH CA, and SPIFFE JWT auth mounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenBaoConfig {
    pub address: String,
    #[serde(default = "default_pki_mount")]
    pub pki_mount: String,
    #[serde(default = "default_pki_role")]
    pub pki_role: String,
    #[serde(default = "default_ssh_mount")]
    pub ssh_mount: String,
    #[serde(default = "default_ssh_role")]
    pub ssh_role: String,
    #[serde(default = "default_jwt_mount")]
    pub jwt_auth_mount: String,
    #[serde(default = "default_jwt_role")]
    pub jwt_auth_role: String,
    #[serde(default)]
    pub ttl_policy: CertTtlPolicy,
}

fn default_pki_mount() -> String {
    "pki".to_string()
}

fn default_pki_role() -> String {
    "vakhta-workload".to_string()
}

fn default_ssh_mount() -> String {
    "ssh".to_string()
}

fn default_ssh_role() -> String {
    "vakhta-ssh".to_string()
}

fn default_jwt_mount() -> String {
    "jwt".to_string()
}

fn default_jwt_role() -> String {
    "vakhta-spiffe".to_string()
}

impl OpenBaoConfig {
    #[must_use]
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            pki_mount: default_pki_mount(),
            pki_role: default_pki_role(),
            ssh_mount: default_ssh_mount(),
            ssh_role: default_ssh_role(),
            jwt_auth_mount: default_jwt_mount(),
            jwt_auth_role: default_jwt_role(),
            ttl_policy: CertTtlPolicy::default(),
        }
    }
}

/// OpenBao `/v1/sys/health` status payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenBaoHealth {
    pub initialized: bool,
    pub sealed: bool,
    pub standby: bool,
    #[serde(default)]
    pub version: String,
}

/// Short-lived scoped OpenBao auth lease obtained by exchanging a SPIFFE JWT-SVID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenBaoAuthLease {
    pub client_token: String,
    pub lease_duration_secs: u64,
    #[serde(default)]
    pub policies: Vec<String>,
}

/// Fresh workload client certificate bundle issued by OpenBao PKI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedClientCert {
    pub cert_chain_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
    pub expiration_secs: Option<u64>,
}

/// Request to sign a hardware-backed PKCS#10 CSR into a short-lived X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignCsrRequest {
    pub csr_pem: String,
    pub metadata: HardwareCsrMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_name: Option<String>,
}

/// Signed short-lived X.509 certificate returned by OpenBao PKI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedX509Cert {
    pub certificate_pem: String,
    pub issuing_ca_pem: String,
    pub serial_number: String,
    pub spiffe_id: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub ttl_secs: u64,
}

/// Request to sign an SSH public key into a short-lived OpenSSH user certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignSshRequest {
    pub public_key: String,
    pub metadata: HardwareCsrMetadata,
    #[serde(default)]
    pub valid_principals: Vec<String>,
}

/// Signed short-lived OpenSSH certificate returned by OpenBao SSH CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSshCert {
    pub signed_key: String,
    pub serial_number: String,
    pub spiffe_id: String,
    pub ttl_secs: u64,
}

/// HTTP client for OpenBao PKI, SSH CA, and SPIFFE JWT-SVID login.
#[derive(Debug, Clone)]
pub struct OpenBaoClient {
    config: OpenBaoConfig,
    base_url: String,
    http: Client,
}

impl OpenBaoClient {
    /// Construct an `OpenBaoClient` for `config`.
    pub fn new(config: OpenBaoConfig) -> Result<Self, OpenBaoError> {
        let base_url = config.address.trim().trim_end_matches('/').to_string();
        if base_url.is_empty()
            || (!base_url.starts_with("http://") && !base_url.starts_with("https://"))
        {
            return Err(OpenBaoError::InvalidConfig(format!(
                "OpenBao address must start with http:// or https://: {}",
                config.address
            )));
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        Ok(Self {
            config,
            base_url,
            http,
        })
    }

    /// Return the active certificate TTL policy enforced by this client.
    #[must_use]
    pub fn ttl_policy(&self) -> CertTtlPolicy {
        self.config.ttl_policy
    }

    /// Return the normalized OpenBao base URL.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.base_url
    }

    /// Query OpenBao `/v1/sys/health`.
    pub async fn health(&self) -> Result<OpenBaoHealth, OpenBaoError> {
        let url = format!("{}/v1/sys/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        if !matches!(status, 200 | 429 | 472 | 473 | 501 | 503) {
            return Err(OpenBaoError::Api { status, body });
        }
        serde_json::from_str(&body)
            .map_err(|err| OpenBaoError::Http(format!("decode OpenBao health: {err}")))
    }

    /// Exchange a SPIFFE JWT-SVID at `/v1/auth/{jwt_auth_mount}/login` for a short-lived scoped token.
    pub async fn login_spiffe_jwt(&self, jwt_svid: &str) -> Result<OpenBaoAuthLease, OpenBaoError> {
        if jwt_svid.trim().is_empty() {
            return Err(OpenBaoError::AuthRequired);
        }
        let url = format!(
            "{}/v1/auth/{}/login",
            self.base_url,
            self.config.jwt_auth_mount.trim_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "role": self.config.jwt_auth_role,
                "jwt": jwt_svid,
            }))
            .send()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(OpenBaoError::Api {
                status: status.as_u16(),
                body,
            });
        }
        let val: Value = serde_json::from_str(&body)
            .map_err(|err| OpenBaoError::Http(format!("decode JWT login response: {err}")))?;
        let auth = &val["auth"];
        let client_token = auth["client_token"]
            .as_str()
            .ok_or_else(|| OpenBaoError::Http("missing auth.client_token".to_string()))?
            .to_string();
        let lease_duration_secs = auth["lease_duration"].as_u64().unwrap_or(0);
        let policies = auth["policies"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        Ok(OpenBaoAuthLease {
            client_token,
            lease_duration_secs,
            policies,
        })
    }

    /// Sign a PKCS#10 CSR via `/v1/{pki_mount}/sign/{pki_role}` with strict short-lived TTL checks.
    pub async fn sign_pki_csr(
        &self,
        token: &str,
        req: &SignCsrRequest,
    ) -> Result<SignedX509Cert, OpenBaoError> {
        if token.trim().is_empty() {
            return Err(OpenBaoError::AuthRequired);
        }
        let identity = SpiffeIdentity::parse(&req.metadata.spiffe_id)?;
        let requested_ttl = self
            .config
            .ttl_policy
            .validate_x509_ttl(Some(req.metadata.requested_ttl_secs))?;
        if !req.csr_pem.contains("-----BEGIN CERTIFICATE REQUEST-----") {
            return Err(OpenBaoError::InvalidCertificate(
                "csr_pem must contain a PEM-encoded PKCS#10 CSR".to_string(),
            ));
        }

        let common_name = req
            .common_name
            .clone()
            .unwrap_or_else(|| identity.common_name());
        let url = format!(
            "{}/v1/{}/sign/{}",
            self.base_url,
            self.config.pki_mount.trim_matches('/'),
            self.config.pki_role.trim_matches('/')
        );

        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", token)
            .json(&json!({
                "csr": req.csr_pem,
                "common_name": common_name,
                "uri_sans": identity.to_uri(),
                "ttl": format!("{requested_ttl}s"),
            }))
            .send()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(OpenBaoError::Api {
                status: status.as_u16(),
                body,
            });
        }

        let val: Value = serde_json::from_str(&body)
            .map_err(|err| OpenBaoError::Http(format!("decode PKI sign response: {err}")))?;
        let data = &val["data"];
        let certificate_pem = data["certificate"]
            .as_str()
            .ok_or_else(|| {
                OpenBaoError::InvalidCertificate("missing data.certificate".to_string())
            })?
            .to_string();
        let issuing_ca_pem = data["issuing_ca"].as_str().unwrap_or_default().to_string();
        let serial_number = data["serial_number"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        // Parse the minted X.509 certificate and enforce short-lived validity window bounds.
        let (_, pem_block) = parse_x509_pem(certificate_pem.as_bytes()).map_err(|err| {
            OpenBaoError::InvalidCertificate(format!("parse signed cert PEM: {err}"))
        })?;
        let x509 = pem_block.parse_x509().map_err(|err| {
            OpenBaoError::InvalidCertificate(format!("parse signed X.509 DER: {err}"))
        })?;
        let not_before_unix = x509.validity().not_before.timestamp();
        let not_after_unix = x509.validity().not_after.timestamp();
        let actual_ttl = self.config.ttl_policy.verify_minted_x509_lifetime(
            not_before_unix,
            not_after_unix,
            requested_ttl,
        )?;

        Ok(SignedX509Cert {
            certificate_pem,
            issuing_ca_pem,
            serial_number,
            spiffe_id: identity.to_uri(),
            not_before_unix,
            not_after_unix,
            ttl_secs: actual_ttl,
        })
    }

    /// Issue a fresh workload client certificate + private key pair from `/v1/{pki_mount}/issue/{pki_role}`.
    pub async fn issue_workload_client_cert(
        &self,
        token: &str,
        spiffe_id: &str,
        ttl_secs: u64,
        ip_sans: Option<&str>,
    ) -> Result<IssuedClientCert, OpenBaoError> {
        if token.trim().is_empty() {
            return Err(OpenBaoError::AuthRequired);
        }
        let identity = SpiffeIdentity::parse(spiffe_id)?;
        let url = format!(
            "{}/v1/{}/issue/{}",
            self.base_url,
            self.config.pki_mount.trim_matches('/'),
            self.config.pki_role.trim_matches('/')
        );
        let mut payload = json!({
            "common_name": identity.common_name(),
            "uri_sans": identity.to_uri(),
            "ttl": format!("{ttl_secs}s"),
        });
        if let Some(ips) = ip_sans.map(str::trim).filter(|s| !s.is_empty()) {
            payload["ip_sans"] = Value::String(ips.to_string());
        }
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", token)
            .json(&payload)
            .send()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(OpenBaoError::Api {
                status: status.as_u16(),
                body,
            });
        }
        let val: Value = serde_json::from_str(&body)
            .map_err(|err| OpenBaoError::Http(format!("decode PKI issue response: {err}")))?;
        let data = &val["data"];
        let cert = data["certificate"]
            .as_str()
            .ok_or_else(|| OpenBaoError::InvalidCertificate("missing data.certificate".into()))?;
        let ca = data["issuing_ca"].as_str().unwrap_or("");
        let key = data["private_key"]
            .as_str()
            .ok_or_else(|| OpenBaoError::InvalidCertificate("missing data.private_key".into()))?;
        let expiration_secs = data["expiration"].as_u64();
        let full_chain = if ca.is_empty() {
            format!("{cert}\n")
        } else {
            format!("{cert}\n{ca}\n")
        };
        let ca_pem = if ca.is_empty() {
            String::new()
        } else {
            format!("{ca}\n")
        };
        Ok(IssuedClientCert {
            cert_chain_pem: full_chain,
            key_pem: format!("{key}\n"),
            ca_pem,
            expiration_secs,
        })
    }

    /// Issue a fresh ephemeral client certificate + private key pair from `/v1/{pki_mount}/issue/{pki_role}`.
    ///
    /// Used for short-lived approved tabnet sandbox shells (`spiffe://.../guest/tab-<id>`).
    pub async fn issue_ephemeral_client_cert(
        &self,
        token: &str,
        spiffe_id: &str,
        ttl_secs: u64,
    ) -> Result<(String, String), OpenBaoError> {
        let issued = self
            .issue_workload_client_cert(token, spiffe_id, ttl_secs, Some("127.0.0.1"))
            .await?;
        Ok((issued.cert_chain_pem, issued.key_pem))
    }

    /// Fetch the OpenSSH public key of the configured OpenBao SSH CA (`/v1/{ssh_mount}/public_key`).
    pub async fn read_ssh_ca_public_key(&self) -> Result<String, OpenBaoError> {
        let url = format!(
            "{}/v1/{}/public_key",
            self.base_url,
            self.config.ssh_mount.trim_matches('/')
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(OpenBaoError::Api {
                status: status.as_u16(),
                body,
            });
        }
        let trimmed = body.trim().to_string();
        if trimmed.is_empty() {
            return Err(OpenBaoError::InvalidCertificate(
                "empty OpenBao SSH CA public key".into(),
            ));
        }
        Ok(trimmed)
    }

    /// Sign an OpenSSH public key via `/v1/{ssh_mount}/sign/{ssh_role}` with short-lived TTL bounds.
    pub async fn sign_ssh_public_key(
        &self,
        token: &str,
        req: &SignSshRequest,
    ) -> Result<SignedSshCert, OpenBaoError> {
        if token.trim().is_empty() {
            return Err(OpenBaoError::AuthRequired);
        }
        let identity = SpiffeIdentity::parse(&req.metadata.spiffe_id)?;
        let requested_ttl = self
            .config
            .ttl_policy
            .validate_ssh_ttl(Some(req.metadata.requested_ttl_secs))?;
        if !req.public_key.trim().starts_with("ssh-") {
            return Err(OpenBaoError::InvalidCertificate(
                "public_key must be an OpenSSH public key".to_string(),
            ));
        }

        let principals = if req.valid_principals.is_empty() {
            identity.ssh_principal()
        } else {
            req.valid_principals.join(",")
        };

        let url = format!(
            "{}/v1/{}/sign/{}",
            self.base_url,
            self.config.ssh_mount.trim_matches('/'),
            self.config.ssh_role.trim_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", token)
            .json(&json!({
                "public_key": req.public_key,
                "valid_principals": principals,
                "cert_type": "user",
                "ttl": format!("{requested_ttl}s"),
            }))
            .send()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(OpenBaoError::Api {
                status: status.as_u16(),
                body,
            });
        }

        let val: Value = serde_json::from_str(&body)
            .map_err(|err| OpenBaoError::Http(format!("decode SSH sign response: {err}")))?;
        let data = &val["data"];
        let signed_key = data["signed_key"]
            .as_str()
            .ok_or_else(|| OpenBaoError::InvalidCertificate("missing data.signed_key".to_string()))?
            .to_string();
        if !signed_key.contains("-cert-v01@openssh.com") {
            return Err(OpenBaoError::InvalidCertificate(
                "OpenBao returned unexpected SSH certificate format".to_string(),
            ));
        }
        let serial_number = data["serial_number"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        Ok(SignedSshCert {
            signed_key,
            serial_number,
            spiffe_id: identity.to_uri(),
            ttl_secs: requested_ttl,
        })
    }

    /// Read a KV v2 secret object from `/v1/{mount}/data/{path}` and return its `data.data` map.
    pub async fn read_kv_v2_data(
        &self,
        token: &str,
        mount: &str,
        path: &str,
    ) -> Result<serde_json::Map<String, Value>, OpenBaoError> {
        if token.trim().is_empty() {
            return Err(OpenBaoError::AuthRequired);
        }
        let clean_mount = mount.trim().trim_matches('/');
        let clean_path = path.trim().trim_matches('/');
        if clean_mount.is_empty() || clean_path.is_empty() {
            return Err(OpenBaoError::InvalidConfig(
                "OpenBao KV mount and path must be non-empty".to_string(),
            ));
        }
        let url = format!("{}/v1/{clean_mount}/data/{clean_path}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header("X-Vault-Token", token)
            .send()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| OpenBaoError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(OpenBaoError::Api {
                status: status.as_u16(),
                body,
            });
        }
        let val: Value = serde_json::from_str(&body)
            .map_err(|err| OpenBaoError::Http(format!("decode OpenBao KV v2 response: {err}")))?;
        val.get("data")
            .and_then(|outer| outer.get("data"))
            .and_then(Value::as_object)
            .cloned()
            .ok_or_else(|| {
                OpenBaoError::Http(format!(
                    "OpenBao KV v2 response at {clean_mount}/{clean_path} missing data.data object"
                ))
            })
    }
}
