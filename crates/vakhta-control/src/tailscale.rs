use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default Tailscale API v2 base URL.
pub const DEFAULT_TAILSCALE_API_BASE: &str = "https://api.tailscale.com";

/// Maximum ephemeral Tailscale auth key lifetime (1 hour).
pub const MAX_TAILSCALE_KEY_TTL_SECS: u64 = 3600;

/// Configuration for the audited Tailscale OAuth + ACL broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleBrokerConfig {
    #[serde(default = "default_tailscale_api_base")]
    pub api_base: String,
    pub tailnet: String,
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
}

fn default_tailscale_api_base() -> String {
    DEFAULT_TAILSCALE_API_BASE.to_string()
}

/// Errors produced by Tailscale OAuth, ACL mutation, and ephemeral key/device lifecycle operations.
#[derive(Debug, Error)]
pub enum TailscaleBrokerError {
    #[error("invalid Tailscale broker configuration: {0}")]
    InvalidConfig(String),
    #[error("Tailscale HTTP error: {0}")]
    Http(String),
    #[error("Tailscale API returned HTTP {status}: {body}")]
    Api { status: u16, body: String },
    #[error("unexpected Tailscale API payload: {0}")]
    Decode(String),
}

/// Issued ephemeral Tailscale lease bundle returned to the spawning host for `netns_S`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleSessionLease {
    pub key_id: String,
    pub auth_key: String,
    pub session_tag: String,
    pub acl_rule_id: String,
    pub allowed_destinations: Vec<String>,
    pub expires_at_secs: u64,
    pub acl_create_audit: Value,
    pub key_create_audit: Value,
}

/// Audit summary returned after revoking an ephemeral Tailscale lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleRevokeReport {
    pub session_tag: String,
    pub key_id: String,
    pub deleted_device_ids: Vec<String>,
    pub key_revoked: bool,
    pub acl_destroy_audit: Value,
}

/// Audited Tailscale API v2 client for per-session ephemeral auth keys and host-scoped ACL rules.
#[derive(Debug, Clone)]
pub struct TailscaleBroker {
    config: TailscaleBrokerConfig,
    base_url: String,
    http: Client,
}

impl TailscaleBroker {
    /// Construct a `TailscaleBroker` for `config`.
    pub fn new(config: TailscaleBrokerConfig) -> Result<Self, TailscaleBrokerError> {
        let base_url = config.api_base.trim().trim_end_matches('/').to_string();
        if base_url.is_empty()
            || (!base_url.starts_with("http://") && !base_url.starts_with("https://"))
        {
            return Err(TailscaleBrokerError::InvalidConfig(format!(
                "api_base must start with http:// or https://: {}",
                config.api_base
            )));
        }
        if config.tailnet.trim().is_empty()
            || config.oauth_client_id.trim().is_empty()
            || config.oauth_client_secret.trim().is_empty()
        {
            return Err(TailscaleBrokerError::InvalidConfig(
                "tailnet, oauth_client_id, and oauth_client_secret are required".to_string(),
            ));
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        Ok(Self {
            config,
            base_url,
            http,
        })
    }

    /// Derive a deterministic, valid Tailscale tag (`tag:vakhta-s-<8hex>`) for `(session_id, nonce)`.
    #[must_use]
    pub fn session_tag(session_id: &str, lease_nonce: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(session_id.as_bytes());
        hasher.update(b"|");
        hasher.update(lease_nonce.as_bytes());
        let digest = hasher.finalize();
        format!(
            "tag:vakhta-s-{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3]
        )
    }

    async fn fetch_access_token(&self) -> Result<String, TailscaleBrokerError> {
        let url = format!("{}/api/v2/oauth/token", self.base_url);
        let resp = self
            .http
            .post(&url)
            .basic_auth(
                &self.config.oauth_client_id,
                Some(&self.config.oauth_client_secret),
            )
            .form(&[("grant_type", "client_credentials")])
            .send()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(TailscaleBrokerError::Api {
                status: status.as_u16(),
                body,
            });
        }
        let val: Value = serde_json::from_str(&body)
            .map_err(|err| TailscaleBrokerError::Decode(err.to_string()))?;
        val.get("access_token")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| TailscaleBrokerError::Decode("missing access_token".to_string()))
    }

    /// Create a scoped ACL rule allowing `session_tag` -> `allowed_destinations` (e.g. `100.x.y.z:22`)
    /// and mint a single-use ephemeral pre-authorized auth key bound to `session_tag`.
    pub async fn create_session_lease(
        &self,
        session_id: &str,
        lease_nonce: &str,
        allowed_destinations: &[String],
        ttl_secs: u64,
    ) -> Result<TailscaleSessionLease, TailscaleBrokerError> {
        if allowed_destinations.is_empty() {
            return Err(TailscaleBrokerError::InvalidConfig(
                "at least one allowed destination IP:port is required".to_string(),
            ));
        }
        let bounded_ttl = ttl_secs.clamp(60, MAX_TAILSCALE_KEY_TTL_SECS);
        let token = self.fetch_access_token().await?;
        let session_tag = Self::session_tag(session_id, lease_nonce);
        let acl_rule_id = format!("acl-{session_tag}");

        // 1. Fetch current Tailscale ACL policy + ETag and append a host-scoped rule.
        let acl_url = format!(
            "{}/api/v2/tailnet/{}/acl",
            self.base_url, self.config.tailnet
        );
        let get_resp = self
            .http
            .get(&acl_url)
            .bearer_auth(&token)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        let get_status = get_resp.status();
        let old_etag = get_resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let get_body = get_resp
            .text()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        if !get_status.is_success() {
            return Err(TailscaleBrokerError::Api {
                status: get_status.as_u16(),
                body: get_body,
            });
        }
        let mut policy: Value = serde_json::from_str(&get_body)
            .map_err(|err| TailscaleBrokerError::Decode(format!("parse ACL JSON: {err}")))?;

        let new_rule = json!({
            "action": "accept",
            "src": [session_tag.clone()],
            "dst": allowed_destinations,
        });
        let acls = policy
            .as_object_mut()
            .ok_or_else(|| TailscaleBrokerError::Decode("ACL root must be an object".to_string()))?
            .entry("acls")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| {
                TailscaleBrokerError::Decode("ACL 'acls' must be an array".to_string())
            })?;
        acls.push(new_rule.clone());

        let mut post_req = self
            .http
            .post(&acl_url)
            .bearer_auth(&token)
            .header("Content-Type", "application/json")
            .json(&policy);
        if !old_etag.is_empty() {
            post_req = post_req.header("If-Match", &old_etag);
        }
        let post_resp = post_req
            .send()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        let post_status = post_resp.status();
        let new_etag = post_resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let post_body = post_resp
            .text()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        if !post_status.is_success() {
            return Err(TailscaleBrokerError::Api {
                status: post_status.as_u16(),
                body: post_body,
            });
        }

        let acl_create_audit = json!({
            "tailnet": self.config.tailnet,
            "acl_rule_id": acl_rule_id,
            "session_tag": session_tag,
            "old_etag": old_etag,
            "new_etag": new_etag,
            "added_rule": new_rule,
        });

        // 2. Mint single-use, ephemeral, preauthorized auth key bound exclusively to `session_tag`.
        let keys_url = format!(
            "{}/api/v2/tailnet/{}/keys",
            self.base_url, self.config.tailnet
        );
        let key_resp = self
            .http
            .post(&keys_url)
            .bearer_auth(&token)
            .json(&json!({
                "capabilities": {
                    "devices": {
                        "create": {
                            "reusable": false,
                            "ephemeral": true,
                            "preauthorized": true,
                            "tags": [session_tag.clone()],
                        }
                    }
                },
                "expirySeconds": bounded_ttl,
                "description": format!("vakhta ephemeral lease for session {session_id}"),
            }))
            .send()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        let key_status = key_resp.status();
        let key_body = key_resp
            .text()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        if !key_status.is_success() {
            return Err(TailscaleBrokerError::Api {
                status: key_status.as_u16(),
                body: key_body,
            });
        }
        let key_val: Value = serde_json::from_str(&key_body)
            .map_err(|err| TailscaleBrokerError::Decode(format!("parse key JSON: {err}")))?;
        let key_id = key_val
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| TailscaleBrokerError::Decode("missing key id".to_string()))?
            .to_string();
        let auth_key = key_val
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| TailscaleBrokerError::Decode("missing auth key secret".to_string()))?
            .to_string();

        let key_create_audit = json!({
            "tailnet": self.config.tailnet,
            "key_id": key_id,
            "session_tag": session_tag,
            "ephemeral": true,
            "reusable": false,
            "preauthorized": true,
            "expiry_seconds": bounded_ttl,
        });

        Ok(TailscaleSessionLease {
            key_id,
            auth_key,
            session_tag,
            acl_rule_id,
            allowed_destinations: allowed_destinations.to_vec(),
            expires_at_secs: bounded_ttl,
            acl_create_audit,
            key_create_audit,
        })
    }

    /// Delete any ephemeral Tailscale device tagged `session_tag`, revoke `key_id`, and remove the
    /// session's ACL rule with `If-Match` optimistic concurrency.
    pub async fn revoke_session_lease(
        &self,
        session_tag: &str,
        key_id: &str,
    ) -> Result<TailscaleRevokeReport, TailscaleBrokerError> {
        let token = self.fetch_access_token().await?;

        // 1. Delete matching ephemeral devices.
        let mut deleted_device_ids = Vec::new();
        let devices_url = format!(
            "{}/api/v2/tailnet/{}/devices",
            self.base_url, self.config.tailnet
        );
        let dev_resp = self
            .http
            .get(&devices_url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        if dev_resp.status().is_success() {
            let body = dev_resp
                .text()
                .await
                .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
            if let Ok(val) = serde_json::from_str::<Value>(&body) {
                if let Some(devices) = val.get("devices").and_then(Value::as_array) {
                    for dev in devices {
                        let has_tag =
                            dev.get("tags")
                                .and_then(Value::as_array)
                                .is_some_and(|tags| {
                                    tags.iter().any(|t| t.as_str() == Some(session_tag))
                                });
                        if has_tag {
                            if let Some(id) = dev.get("id").and_then(Value::as_str) {
                                let del_url = format!("{}/api/v2/device/{id}", self.base_url);
                                let del_resp = self
                                    .http
                                    .delete(&del_url)
                                    .bearer_auth(&token)
                                    .send()
                                    .await
                                    .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
                                if del_resp.status().is_success()
                                    || del_resp.status().as_u16() == 404
                                {
                                    deleted_device_ids.push(id.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Revoke the auth key.
        let key_del_url = format!(
            "{}/api/v2/tailnet/{}/keys/{key_id}",
            self.base_url, self.config.tailnet
        );
        let key_del = self
            .http
            .delete(&key_del_url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        let key_revoked = key_del.status().is_success() || key_del.status().as_u16() == 404;

        // 3. Remove the session ACL rule with If-Match ETag check.
        let acl_url = format!(
            "{}/api/v2/tailnet/{}/acl",
            self.base_url, self.config.tailnet
        );
        let get_resp = self
            .http
            .get(&acl_url)
            .bearer_auth(&token)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        let old_etag = get_resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let get_status = get_resp.status();
        let get_body = get_resp
            .text()
            .await
            .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
        if !get_status.is_success() {
            return Err(TailscaleBrokerError::Api {
                status: get_status.as_u16(),
                body: get_body,
            });
        }
        let mut policy: Value = serde_json::from_str(&get_body)
            .map_err(|err| TailscaleBrokerError::Decode(format!("parse ACL JSON: {err}")))?;
        let mut removed_rules = Vec::new();
        if let Some(acls) = policy.get_mut("acls").and_then(Value::as_array_mut) {
            let mut kept = Vec::with_capacity(acls.len());
            for rule in acls.drain(..) {
                let matches_tag = rule
                    .get("src")
                    .and_then(Value::as_array)
                    .is_some_and(|src| src.len() == 1 && src[0].as_str() == Some(session_tag));
                if matches_tag {
                    removed_rules.push(rule);
                } else {
                    kept.push(rule);
                }
            }
            *acls = kept;
        }

        let mut new_etag = old_etag.clone();
        if !removed_rules.is_empty() {
            let mut post_req = self
                .http
                .post(&acl_url)
                .bearer_auth(&token)
                .header("Content-Type", "application/json")
                .json(&policy);
            if !old_etag.is_empty() {
                post_req = post_req.header("If-Match", &old_etag);
            }
            let post_resp = post_req
                .send()
                .await
                .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
            let post_status = post_resp.status();
            new_etag = post_resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let post_body = post_resp
                .text()
                .await
                .map_err(|err| TailscaleBrokerError::Http(err.to_string()))?;
            if !post_status.is_success() {
                return Err(TailscaleBrokerError::Api {
                    status: post_status.as_u16(),
                    body: post_body,
                });
            }
        }

        let acl_destroy_audit = json!({
            "tailnet": self.config.tailnet,
            "session_tag": session_tag,
            "old_etag": old_etag,
            "new_etag": new_etag,
            "removed_rules": removed_rules,
        });

        Ok(TailscaleRevokeReport {
            session_tag: session_tag.to_string(),
            key_id: key_id.to_string(),
            deleted_device_ids,
            key_revoked,
            acl_destroy_audit,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};

    use super::*;

    #[derive(Default)]
    struct MockTailscaleState {
        etag: String,
        acl: Value,
        devices: Vec<Value>,
        revoked_keys: Vec<String>,
        deleted_devices: Vec<String>,
    }

    #[tokio::test]
    async fn tailscale_broker_audits_acl_and_key_create_and_destroy() {
        let state = Arc::new(Mutex::new(MockTailscaleState {
            etag: "\"v1\"".to_string(),
            acl: json!({
                "acls": [
                    { "action": "accept", "src": ["autogroup:member"], "dst": ["*:*"] }
                ]
            }),
            devices: Vec::new(),
            revoked_keys: Vec::new(),
            deleted_devices: Vec::new(),
        }));

        let app = Router::new()
            .route(
                "/api/v2/oauth/token",
                post(|| async { Json(json!({ "access_token": "ts-oauth-tok" })) }),
            )
            .route(
                "/api/v2/tailnet/example.ts.net/acl",
                get(|State(st): State<Arc<Mutex<MockTailscaleState>>>| async move {
                    let g = st.lock().unwrap();
                    let mut headers = HeaderMap::new();
                    headers.insert("etag", g.etag.parse().unwrap());
                    (StatusCode::OK, headers, Json(g.acl.clone()))
                })
                .post(
                    |State(st): State<Arc<Mutex<MockTailscaleState>>>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let mut g = st.lock().unwrap();
                        let if_match = headers
                            .get("if-match")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if if_match != g.etag {
                            return (
                                StatusCode::PRECONDITION_FAILED,
                                HeaderMap::new(),
                                Json(json!({"message": "etag mismatch"})),
                            );
                        }
                        g.acl = body;
                        g.etag = if g.etag == "\"v1\"" {
                            "\"v2\"".to_string()
                        } else {
                            "\"v3\"".to_string()
                        };
                        let mut out_headers = HeaderMap::new();
                        out_headers.insert("etag", g.etag.parse().unwrap());
                        (StatusCode::OK, out_headers, Json(g.acl.clone()))
                    },
                ),
            )
            .route(
                "/api/v2/tailnet/example.ts.net/keys",
                post(|State(st): State<Arc<Mutex<MockTailscaleState>>>, Json(req): Json<Value>| async move {
                    let tag = req["capabilities"]["devices"]["create"]["tags"][0]
                        .as_str()
                        .unwrap()
                        .to_string();
                    let mut g = st.lock().unwrap();
                    g.devices.push(json!({"id": "dev-ephem-1", "tags": [tag]}));
                    Json(json!({"id": "k-123", "key": "tskey-auth-ephemeral-secret"}))
                }),
            )
            .route(
                "/api/v2/tailnet/example.ts.net/keys/{key_id}",
                delete(
                    |State(st): State<Arc<Mutex<MockTailscaleState>>>,
                     axum::extract::Path(key_id): axum::extract::Path<String>| async move {
                        st.lock().unwrap().revoked_keys.push(key_id);
                        StatusCode::OK
                    },
                ),
            )
            .route(
                "/api/v2/tailnet/example.ts.net/devices",
                get(|State(st): State<Arc<Mutex<MockTailscaleState>>>| async move {
                    let devices = st.lock().unwrap().devices.clone();
                    Json(json!({ "devices": devices }))
                }),
            )
            .route(
                "/api/v2/device/{device_id}",
                delete(
                    |State(st): State<Arc<Mutex<MockTailscaleState>>>,
                     axum::extract::Path(device_id): axum::extract::Path<String>| async move {
                        st.lock().unwrap().deleted_devices.push(device_id);
                        StatusCode::OK
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let broker = TailscaleBroker::new(TailscaleBrokerConfig {
            api_base: format!("http://{addr}"),
            tailnet: "example.ts.net".to_string(),
            oauth_client_id: "cid".to_string(),
            oauth_client_secret: "csec".to_string(),
        })
        .expect("broker");

        let lease = broker
            .create_session_lease("sess-neo", "nonce-1", &["100.64.0.10:22".to_string()], 900)
            .await
            .expect("create lease");
        assert_eq!(lease.key_id, "k-123");
        assert!(lease.session_tag.starts_with("tag:vakhta-s-"));
        assert_eq!(lease.acl_create_audit["old_etag"], "\"v1\"");
        assert_eq!(lease.acl_create_audit["new_etag"], "\"v2\"");
        assert_eq!(
            state.lock().unwrap().acl["acls"].as_array().unwrap().len(),
            2
        );

        let report = broker
            .revoke_session_lease(&lease.session_tag, &lease.key_id)
            .await
            .expect("revoke lease");
        assert!(report.key_revoked);
        assert_eq!(report.deleted_device_ids, vec!["dev-ephem-1".to_string()]);
        assert_eq!(report.acl_destroy_audit["old_etag"], "\"v2\"");
        assert_eq!(report.acl_destroy_audit["new_etag"], "\"v3\"");
        assert_eq!(
            report.acl_destroy_audit["removed_rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            state.lock().unwrap().acl["acls"].as_array().unwrap().len(),
            1
        );

        srv.abort();
    }
}
