use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use reqwest::Client;
use rustls::SignatureScheme;
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::Mutex;
use vakhta_core::cloud::{CloudInstance, CloudProviderKind, ImageProvenance};
use vakhta_core::compute::ConfidentialityLevel;

use crate::nebula_ca::EphemeralNebulaPeerBundle;

/// Errors returned by external cloud provider launch/teardown drivers.
#[derive(Debug, Error)]
pub enum CloudDriverError {
    #[error("invalid cloud driver configuration: {0}")]
    InvalidConfig(String),
    #[error("cloud provider HTTP error: {0}")]
    Http(String),
    #[error("cloud provider API returned HTTP {status}: {body}")]
    Api { status: u16, body: String },
    #[error("cloud provider unsupported: {0}")]
    UnsupportedProvider(CloudProviderKind),
}

/// Concrete launch input passed from `vakhtad` to a `CloudProviderDriver` after human approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudLaunchRequest {
    pub instance: CloudInstance,
    pub provenance: ImageProvenance,
    pub provider_image_uri: String,
    pub spawner_ssh_pubkey: Option<String>,
    pub openbao_ssh_ca_pubkey: Option<String>,
    pub worker_nebula: Option<EphemeralNebulaPeerBundle>,
    pub ttl_secs: u64,
}

/// Result returned by a `CloudProviderDriver` once the cloud VM/microVM has been created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudLaunchResponse {
    pub provider_instance_id: String,
    pub public_ip: Option<String>,
    pub ssh_port: u16,
    pub ssh_user: String,
}

/// Pluggable async cloud compute driver implemented for GCE Confidential VMs and `exe.dev`.
pub trait CloudProviderDriver: Send + Sync {
    fn provider_kind(&self) -> CloudProviderKind;

    fn launch<'a>(
        &'a self,
        req: &'a CloudLaunchRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CloudLaunchResponse, CloudDriverError>> + Send + 'a>>;

    fn destroy<'a>(
        &'a self,
        region: &'a str,
        provider_instance_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), CloudDriverError>> + Send + 'a>>;
}

/// Build reproducible cloud-init user-data configuring ephemeral Nebula, OpenBao SSH CA,
/// spawner Ed25519 key, neocache substituter, and a hard TTL self-poweroff timer.
#[must_use]
pub fn render_reproducible_cloud_init(req: &CloudLaunchRequest) -> String {
    let mut write_files = Vec::new();
    let mut runcmd = Vec::new();

    if let Some(ref ca_pub) = req.openbao_ssh_ca_pubkey {
        write_files.push(json!({
            "path": "/etc/ssh/vakhta_user_ca.pub",
            "permissions": "0644",
            "content": format!("{}\n", ca_pub.trim()),
        }));
        write_files.push(json!({
            "path": "/etc/ssh/sshd_config.d/90-vakhta-ca.conf",
            "permissions": "0644",
            "content": "TrustedUserCAKeys /etc/ssh/vakhta_user_ca.pub\nPasswordAuthentication no\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n",
        }));
        runcmd.push("systemctl reload sshd || systemctl reload ssh || true".to_string());
    }

    if let Some(ref pubkey) = req.spawner_ssh_pubkey {
        write_files.push(json!({
            "path": "/etc/vakhta-spawner-authorized-key.pub",
            "permissions": "0644",
            "content": format!("{}\n", pubkey.trim()),
        }));
        runcmd.push(
            "mkdir -p /root/.ssh && chmod 700 /root/.ssh && cat /etc/vakhta-spawner-authorized-key.pub >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys"
                .to_string(),
        );
    }

    if let Some(ref neb) = req.worker_nebula {
        write_files.push(json!({
            "path": "/etc/vakhta-nebula/ca.crt",
            "permissions": "0644",
            "content": neb.ca_crt_pem,
        }));
        write_files.push(json!({
            "path": "/etc/vakhta-nebula/host.crt",
            "permissions": "0644",
            "content": neb.host_crt_pem,
        }));
        write_files.push(json!({
            "path": "/etc/vakhta-nebula/host.key",
            "permissions": "0600",
            "content": neb.host_key_pem,
        }));
        write_files.push(json!({
            "path": "/etc/vakhta-nebula/config.yml",
            "permissions": "0600",
            "content": neb.config_yaml,
        }));
        runcmd.push(
            "if command -v nebula >/dev/null 2>&1; then nohup nebula -config /etc/vakhta-nebula/config.yml >/var/log/vakhta-nebula.log 2>&1 & fi"
                .to_string(),
        );
    }

    // Hard fail-safe TTL self-shutdown inside the guest in addition to vakhtad's cloud reaper.
    let bounded_ttl = req.ttl_secs.clamp(60, 4 * 3600);
    write_files.push(json!({
        "path": "/etc/systemd/system/vakhta-ttl-poweroff.timer",
        "permissions": "0644",
        "content": format!(
            "[Unit]\nDescription=Vakhta ephemeral VM hard TTL poweroff\n\n[Timer]\nOnBootSec={bounded_ttl}s\nUnit=poweroff.target\n\n[Install]\nWantedBy=timers.target\n"
        ),
    }));
    runcmd.push(
        "systemctl daemon-reload && systemctl enable --now vakhta-ttl-poweroff.timer || true"
            .to_string(),
    );

    // Record reproducible provenance marker on-guest for verification.
    write_files.push(json!({
        "path": "/etc/vakhta-provenance.json",
        "permissions": "0644",
        "content": serde_json::to_string_pretty(&req.provenance).unwrap_or_default(),
    }));

    let doc = json!({
        "write_files": write_files,
        "runcmd": runcmd,
    });
    format!(
        "#cloud-config\n{}\n",
        serde_json::to_string_pretty(&doc).unwrap_or_default()
    )
}

/// Configuration for the Google Compute Engine (GCE) Confidential Computing driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GceDriverConfig {
    #[serde(default = "default_gce_api_base")]
    pub api_base: String,
    pub project_id: String,
    #[serde(default = "default_gce_zone_suffix")]
    pub default_zone_suffix: String,
    /// Pre-minted or static OAuth2 access token (optional when `service_account_json` is provided).
    #[serde(default)]
    pub bearer_token: String,
    /// Optional raw GCP Service Account JSON key used to mint short-lived OAuth2 tokens via RS256 JWT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_json: Option<String>,
    #[serde(default = "default_true")]
    pub use_spot_vm: bool,
}

#[derive(Debug, Deserialize)]
struct GcpServiceAccountKey {
    client_email: String,
    private_key: String,
    #[serde(default = "default_gcp_token_uri")]
    token_uri: String,
}

fn default_gcp_token_uri() -> String {
    "https://oauth2.googleapis.com/token".to_string()
}

fn default_gce_api_base() -> String {
    "https://compute.googleapis.com".to_string()
}

fn default_gce_zone_suffix() -> String {
    "a".to_string()
}

const fn default_true() -> bool {
    true
}

/// Google Compute Engine Confidential VM (AMD SEV-SNP / Intel TDX) driver.
#[derive(Debug, Clone)]
pub struct GceConfidentialDriver {
    config: GceDriverConfig,
    base_url: String,
    http: Client,
    cached_token: Arc<Mutex<Option<(String, Instant)>>>,
}

impl GceConfidentialDriver {
    pub fn new(config: GceDriverConfig) -> Result<Self, CloudDriverError> {
        let base_url = config.api_base.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() || config.project_id.trim().is_empty() {
            return Err(CloudDriverError::InvalidConfig(
                "api_base and project_id are required for GCE driver".to_string(),
            ));
        }
        if config.bearer_token.trim().is_empty()
            && config
                .service_account_json
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(CloudDriverError::InvalidConfig(
                "GCE driver requires either bearer_token or service_account_json".to_string(),
            ));
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| CloudDriverError::Http(err.to_string()))?;
        Ok(Self {
            config,
            base_url,
            http,
            cached_token: Arc::new(Mutex::new(None)),
        })
    }

    async fn resolve_bearer_token(&self) -> Result<String, CloudDriverError> {
        if !self.config.bearer_token.trim().is_empty() {
            return Ok(self.config.bearer_token.clone());
        }
        let raw_sa = self.config.service_account_json.as_deref().ok_or_else(|| {
            CloudDriverError::InvalidConfig("missing service_account_json".into())
        })?;
        {
            let guard = self.cached_token.lock().await;
            if let Some((ref tok, exp)) = *guard {
                if Instant::now() < exp {
                    return Ok(tok.clone());
                }
            }
        }
        let sa: GcpServiceAccountKey = serde_json::from_str(raw_sa).map_err(|err| {
            CloudDriverError::InvalidConfig(format!("parse GCP service_account_json: {err}"))
        })?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "iss": sa.client_email,
                "scope": "https://www.googleapis.com/auth/compute",
                "aud": sa.token_uri,
                "iat": now_secs,
                "exp": now_secs + 3600,
            }))
            .map_err(|err| CloudDriverError::InvalidConfig(err.to_string()))?,
        );
        let signing_input = format!("{header}.{claims}");
        let key_der = PrivateKeyDer::from_pem_slice(sa.private_key.as_bytes()).map_err(|err| {
            CloudDriverError::InvalidConfig(format!("parse GCP SA private_key PEM: {err}"))
        })?;
        let signing_key =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der).map_err(|err| {
                CloudDriverError::InvalidConfig(format!("load GCP SA RSA key: {err}"))
            })?;
        let signer = signing_key
            .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
            .ok_or_else(|| {
                CloudDriverError::InvalidConfig("GCP SA key does not support RS256".into())
            })?;
        let sig = signer.sign(signing_input.as_bytes()).map_err(|err| {
            CloudDriverError::InvalidConfig(format!("sign GCP OAuth2 JWT assertion: {err}"))
        })?;
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        let assertion = format!("{signing_input}.{sig_b64}");
        let resp = self
            .http
            .post(&sa.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|err| CloudDriverError::Http(err.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| CloudDriverError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(CloudDriverError::Api {
                status: status.as_u16(),
                body,
            });
        }
        let val: Value = serde_json::from_str(&body)
            .map_err(|err| CloudDriverError::Http(format!("decode GCP OAuth2 response: {err}")))?;
        let token = val["access_token"]
            .as_str()
            .ok_or_else(|| {
                CloudDriverError::Http("GCP OAuth2 response missing access_token".into())
            })?
            .to_string();
        let expires_in = val["expires_in"]
            .as_u64()
            .unwrap_or(3600)
            .saturating_sub(120);
        let mut guard = self.cached_token.lock().await;
        *guard = Some((
            token.clone(),
            Instant::now() + Duration::from_secs(expires_in.max(60)),
        ));
        Ok(token)
    }

    fn resolve_zone(&self, region: &str) -> String {
        let trimmed = region.trim();
        // If caller passed a concrete zone (e.g. us-east4-a), keep it; otherwise append default suffix.
        if trimmed.matches('-').count() >= 2 {
            trimmed.to_string()
        } else {
            format!("{trimmed}-{}", self.config.default_zone_suffix)
        }
    }

    /// Build the GCE `instances.insert` JSON body with SEV-SNP / TDX Confidential Computing,
    /// reproducible `.drv` labels, and cloud-init metadata.
    #[must_use]
    pub fn build_insert_payload(&self, req: &CloudLaunchRequest) -> Value {
        let zone = self.resolve_zone(&req.instance.region);
        let vm_name = format!("vakhta-{}", req.instance.instance_id);
        let drv_hash = req
            .provenance
            .drv_path
            .strip_prefix("/nix/store/")
            .and_then(|s| s.split('-').next())
            .unwrap_or("unknown")
            .chars()
            .take(32)
            .collect::<String>()
            .to_ascii_lowercase();
        let cvm_type = if req.instance.instance_type.starts_with("c3-") {
            "TDX"
        } else {
            "SEV_SNP"
        };
        let is_confidential = req.instance.confidentiality == ConfidentialityLevel::Confidential;
        let user_data = render_reproducible_cloud_init(req);

        let mut body = json!({
            "name": vm_name,
            "machineType": format!("zones/{zone}/machineTypes/{}", req.instance.instance_type),
            "disks": [{
                "boot": true,
                "autoDelete": true,
                "initializeParams": {
                    "sourceImage": req.provider_image_uri,
                    "diskSizeGb": "100",
                }
            }],
            "networkInterfaces": [{
                "network": "global/networks/default",
                "accessConfigs": [{
                    "name": "External NAT",
                    "type": "ONE_TO_ONE_NAT"
                }]
            }],
            "scheduling": {
                "onHostMaintenance": "TERMINATE",
                "automaticRestart": false,
                "provisioningModel": if self.config.use_spot_vm { "SPOT" } else { "STANDARD" }
            },
            "labels": {
                "vakhta-instance-id": sanitize_gce_label(&req.instance.instance_id),
                "vakhta-session-id": sanitize_gce_label(req.instance.session_id.as_str()),
                "vakhta-drv-hash": sanitize_gce_label(&drv_hash),
                "vakhta-expires-at": req.instance.expires_at_ms.to_string(),
            },
            "metadata": {
                "items": [
                    { "key": "user-data", "value": user_data },
                    { "key": "vakhta-flake-ref", "value": req.provenance.flake_ref },
                    { "key": "vakhta-drv-path", "value": req.provenance.drv_path },
                ]
            }
        });

        if is_confidential {
            body["confidentialInstanceConfig"] = json!({
                "enableConfidentialCompute": true,
                "confidentialInstanceType": cvm_type,
            });
            body["shieldedInstanceConfig"] = json!({
                "enableSecureBoot": true,
                "enableVtpm": true,
                "enableIntegrityMonitoring": true,
            });
        }
        body
    }
}

impl CloudProviderDriver for GceConfidentialDriver {
    fn provider_kind(&self) -> CloudProviderKind {
        CloudProviderKind::Gce
    }

    fn launch<'a>(
        &'a self,
        req: &'a CloudLaunchRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CloudLaunchResponse, CloudDriverError>> + Send + 'a>>
    {
        Box::pin(async move {
            let zone = self.resolve_zone(&req.instance.region);
            let payload = self.build_insert_payload(req);
            let vm_name = payload["name"].as_str().unwrap_or("vakhta-vm").to_string();
            let url = format!(
                "{}/compute/v1/projects/{}/zones/{zone}/instances",
                self.base_url, self.config.project_id
            );
            let token = self.resolve_bearer_token().await?;
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&token)
                .json(&payload)
                .send()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            let status = resp.status();
            let body = resp
                .text()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            if !status.is_success() {
                return Err(CloudDriverError::Api {
                    status: status.as_u16(),
                    body,
                });
            }
            let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let public_ip = parsed
                .get("networkInterfaces")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|ni| ni.get("accessConfigs"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|ac| ac.get("natIP"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .or_else(|| {
                    parsed
                        .get("natIP")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                });
            Ok(CloudLaunchResponse {
                provider_instance_id: vm_name,
                public_ip,
                ssh_port: 22,
                ssh_user: "vakhta-builder".to_string(),
            })
        })
    }

    fn destroy<'a>(
        &'a self,
        region: &'a str,
        provider_instance_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), CloudDriverError>> + Send + 'a>> {
        Box::pin(async move {
            let zone = self.resolve_zone(region);
            let url = format!(
                "{}/compute/v1/projects/{}/zones/{zone}/instances/{provider_instance_id}",
                self.base_url, self.config.project_id
            );
            let token = self.resolve_bearer_token().await?;
            let resp = self
                .http
                .delete(&url)
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 {
                return Ok(());
            }
            let body = resp
                .text()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            Err(CloudDriverError::Api {
                status: status.as_u16(),
                body,
            })
        })
    }
}

/// Configuration for the `exe.dev` NixOS OCI microVM driver (extending `exe.dev-nixos`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExeDevDriverConfig {
    pub api_base: String,
    pub bearer_token: String,
    #[serde(default = "default_exedev_image")]
    pub default_image_uri: String,
}

fn default_exedev_image() -> String {
    "ghcr.io/johnrichardrinehart/exe.dev-nixos:latest".to_string()
}

/// `exe.dev` NixOS microVM driver launching reproducible OCI images with ephemeral SSH + Nebula.
#[derive(Debug, Clone)]
pub struct ExeDevDriver {
    config: ExeDevDriverConfig,
    base_url: String,
    http: Client,
}

impl ExeDevDriver {
    pub fn new(config: ExeDevDriverConfig) -> Result<Self, CloudDriverError> {
        let base_url = config.api_base.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(CloudDriverError::InvalidConfig(
                "api_base is required for exe.dev driver".to_string(),
            ));
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| CloudDriverError::Http(err.to_string()))?;
        Ok(Self {
            config,
            base_url,
            http,
        })
    }
}

impl CloudProviderDriver for ExeDevDriver {
    fn provider_kind(&self) -> CloudProviderKind {
        CloudProviderKind::ExeDev
    }

    fn launch<'a>(
        &'a self,
        req: &'a CloudLaunchRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CloudLaunchResponse, CloudDriverError>> + Send + 'a>>
    {
        Box::pin(async move {
            let image = if req.provider_image_uri.trim().is_empty() {
                self.config.default_image_uri.as_str()
            } else {
                req.provider_image_uri.as_str()
            };
            let vm_name = format!("vakhta-{}", req.instance.instance_id);
            let url = format!("{}/v1/vms", self.base_url);
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&self.config.bearer_token)
                .json(&json!({
                    "name": vm_name,
                    "image": image,
                    "region": req.instance.region,
                    "instance_type": req.instance.instance_type,
                    "ttl_secs": req.ttl_secs,
                    "authorized_keys": req.spawner_ssh_pubkey.as_deref().map(|k| vec![k]).unwrap_or_default(),
                    "provenance": req.provenance,
                    "cloud_init": render_reproducible_cloud_init(req),
                }))
                .send()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            let status = resp.status();
            let body = resp
                .text()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            if !status.is_success() {
                return Err(CloudDriverError::Api {
                    status: status.as_u16(),
                    body,
                });
            }
            let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let id = parsed
                .get("id")
                .or_else(|| parsed.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(&vm_name)
                .to_string();
            let public_ip = parsed
                .get("public_ip")
                .or_else(|| parsed.get("host"))
                .and_then(Value::as_str)
                .map(ToString::to_string);
            Ok(CloudLaunchResponse {
                provider_instance_id: id,
                public_ip,
                ssh_port: 22,
                ssh_user: "exedev".to_string(),
            })
        })
    }

    fn destroy<'a>(
        &'a self,
        _region: &'a str,
        provider_instance_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), CloudDriverError>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("{}/v1/vms/{provider_instance_id}", self.base_url);
            let resp = self
                .http
                .delete(&url)
                .bearer_auth(&self.config.bearer_token)
                .send()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 {
                return Ok(());
            }
            let body = resp
                .text()
                .await
                .map_err(|err| CloudDriverError::Http(err.to_string()))?;
            Err(CloudDriverError::Api {
                status: status.as_u16(),
                body,
            })
        })
    }
}

fn sanitize_gce_label(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' {
                c
            } else if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    out.trim_matches('-').to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::routing::{delete, post};
    use axum::{Json, Router};
    use vakhta_core::cloud::{CloudProvisionSpec, CloudRegistry};
    use vakhta_core::session::SessionId;

    use crate::nebula_ca::EphemeralNebulaCa;

    use super::*;

    #[tokio::test]
    async fn gce_confidential_driver_sends_sev_snp_provenance_and_destroys_cleanly() {
        let seen_insert: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let seen_delete: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let ins = seen_insert.clone();
        let del = seen_delete.clone();
        let app =
            Router::new()
                .route(
                    "/compute/v1/projects/vakhta-proj/zones/us-east4-a/instances",
                    post(move |Json(body): Json<Value>| {
                        let ins = ins.clone();
                        async move {
                            *ins.lock().unwrap() = Some(body);
                            Json(json!({
                                "name": "vakhta-cld-000001",
                                "networkInterfaces": [{
                                    "accessConfigs": [{ "natIP": "34.86.99.10" }]
                                }]
                            }))
                        }
                    }),
                )
                .route(
                    "/compute/v1/projects/vakhta-proj/zones/us-east4-a/instances/{name}",
                    delete(
                        move |Path(name): Path<String>,
                              State(del): State<Arc<Mutex<Vec<String>>>>| async move {
                            del.lock().unwrap().push(name);
                            StatusCode::OK
                        },
                    )
                    .with_state(del),
                );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut reg = CloudRegistry::default();
        let prov = ImageProvenance {
            image_id: Some("gce-cvm-builder".to_string()),
            flake_ref: "github:johnrichardrinehart/nix-config/main#gce-cvm-builder".to_string(),
            drv_path: "/nix/store/11111111111111111111111111111111-gce-cvm.drv".to_string(),
            toplevel_path: Some(
                "/nix/store/22222222222222222222222222222222-nixos-system".to_string(),
            ),
            image_digest: Some("sha256:cafebabe".to_string()),
            cvm_measurement: Some("a1b2c3d4".to_string()),
            custom_nix_expr: None,
            built_on_tier: Some("mycelium".to_string()),
        };
        let inst = reg
            .create_pending(
                &CloudProvisionSpec {
                    provider: CloudProviderKind::Gce,
                    region: "us-east4".to_string(),
                    instance_type: "c3d-standard-8".to_string(),
                    session_id: SessionId::new("sess-neo"),
                    host_id: None,
                    confidentiality: ConfidentialityLevel::Confidential,
                    ttl_ms: Some(1_800_000),
                    estimated_cost_units: 300,
                    image_provenance: Some(prov.clone()),
                    spawner_ssh_pubkey: Some(
                        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey uz801-0".to_string(),
                    ),
                    machine_description: Some("8 vCPU AMD SEV-SNP NixOS builder".to_string()),
                },
                "apr-000001",
                1000,
            )
            .expect("pending");

        let mesh = EphemeralNebulaCa::with_test_fallback()
            .mint_session_mesh("sess-neo", &inst.instance_id, None, 1800, 1000)
            .expect("mesh");

        let driver = GceConfidentialDriver::new(GceDriverConfig {
            api_base: format!("http://{addr}"),
            project_id: "vakhta-proj".to_string(),
            default_zone_suffix: "a".to_string(),
            bearer_token: "gcp-tok".to_string(),
            service_account_json: None,
            use_spot_vm: true,
        })
        .expect("driver");

        let resp = driver
            .launch(&CloudLaunchRequest {
                instance: inst.clone(),
                provenance: prov,
                provider_image_uri: "projects/vakhta-proj/global/images/vakhta-nixos-cvm-v1"
                    .to_string(),
                spawner_ssh_pubkey: Some(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey uz801-0".to_string(),
                ),
                openbao_ssh_ca_pubkey: Some(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpenBaoCA vakhta-ca".to_string(),
                ),
                worker_nebula: Some(mesh.worker),
                ttl_secs: 1800,
            })
            .await
            .expect("launch");

        assert_eq!(resp.provider_instance_id, "vakhta-cld-000001");
        assert_eq!(resp.public_ip.as_deref(), Some("34.86.99.10"));

        let payload = seen_insert.lock().unwrap().clone().expect("insert payload");
        assert_eq!(
            payload["confidentialInstanceConfig"]["confidentialInstanceType"],
            "SEV_SNP"
        );
        assert_eq!(payload["scheduling"]["provisioningModel"], "SPOT");
        assert_eq!(
            payload["labels"]["vakhta-drv-hash"],
            "11111111111111111111111111111111"
        );
        let user_data = payload["metadata"]["items"][0]["value"].as_str().unwrap();
        assert!(user_data.contains("TrustedUserCAKeys /etc/ssh/vakhta_user_ca.pub"));
        assert!(user_data.contains("mlkem768x25519-sha256"));
        assert!(user_data.contains("OnBootSec=1800s"));
        assert!(user_data.contains("/etc/vakhta-nebula/config.yml"));

        driver
            .destroy("us-east4", &resp.provider_instance_id)
            .await
            .expect("destroy");
        assert_eq!(
            *seen_delete.lock().unwrap(),
            vec!["vakhta-cld-000001".to_string()]
        );

        srv.abort();
    }
}
