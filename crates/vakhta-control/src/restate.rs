use std::collections::BTreeMap;
use std::sync::RwLock;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use vakhta_core::now_ms;

/// Format a millisecond delay into a compact Restate duration query value (for example `5m`, `30s`, `500ms`).
#[must_use]
pub fn format_restate_delay(delay_ms: u64) -> String {
    if delay_ms == 0 {
        "0ms".to_string()
    } else if delay_ms.is_multiple_of(60_000) {
        format!("{}m", delay_ms / 60_000)
    } else if delay_ms.is_multiple_of(1_000) {
        format!("{}s", delay_ms / 1_000)
    } else {
        format!("{delay_ms}ms")
    }
}

/// Errors produced by Restate HTTP ingress and awakeable wire calls.
#[derive(Debug, Error)]
pub enum RestateWireError {
    #[error("invalid Restate ingress configuration: {0}")]
    InvalidConfig(String),
    #[error("Restate HTTP transport error: {0}")]
    Http(String),
    #[error("Restate ingress returned HTTP {status}: {body}")]
    Server { status: u16, body: String },
    #[error("Restate JSON serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Configuration for the real Restate HTTP ingress wire client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestateWireConfig {
    /// Base URL of the Restate ingress listener (for example `http://127.0.0.1:8080`).
    pub ingress_url: String,
    /// Optional short-lived bearer token attached to ingress requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    /// HTTP timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_timeout_ms() -> u64 {
    10_000
}

impl RestateWireConfig {
    #[must_use]
    pub fn new(ingress_url: impl Into<String>) -> Self {
        Self {
            ingress_url: ingress_url.into(),
            auth_token: None,
            timeout_ms: default_timeout_ms(),
        }
    }
}

/// Real Restate HTTP ingress client for awakeable callbacks, keyed Virtual Objects, and delayed timers.
#[derive(Debug, Clone)]
pub struct RestateClient {
    base_url: String,
    auth_token: Option<String>,
    http: Client,
}

impl RestateClient {
    /// Construct a `RestateClient` targeting `config.ingress_url`.
    pub fn new(config: RestateWireConfig) -> Result<Self, RestateWireError> {
        let base_url = config.ingress_url.trim().trim_end_matches('/').to_string();
        if base_url.is_empty()
            || (!base_url.starts_with("http://") && !base_url.starts_with("https://"))
        {
            return Err(RestateWireError::InvalidConfig(format!(
                "ingress_url must start with http:// or https://: {}",
                config.ingress_url
            )));
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let total_timeout = Duration::from_millis(config.timeout_ms.max(100));
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10).min(total_timeout))
            .read_timeout(total_timeout)
            .timeout(total_timeout)
            .build()
            .map_err(|err| RestateWireError::Http(err.to_string()))?;
        Ok(Self {
            base_url,
            auth_token: config.auth_token,
            http,
        })
    }

    /// Return the normalized Restate ingress base URL.
    #[must_use]
    pub fn ingress_url(&self) -> &str {
        &self.base_url
    }

    fn apply_common_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        idempotency_key: Option<&str>,
    ) -> reqwest::RequestBuilder {
        if let Some(ref token) = self.auth_token {
            req = req.bearer_auth(token);
        }
        if let Some(key) = idempotency_key {
            if !key.trim().is_empty() {
                req = req.header("idempotency-key", key);
            }
        }
        req
    }

    /// Resolve a suspended Restate awakeable via `POST /restate/awakeables/{id}/resolve`.
    pub async fn resolve_awakeable(
        &self,
        awakeable_id: &str,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<(), RestateWireError> {
        let url = format!(
            "{}/restate/awakeables/{awakeable_id}/resolve",
            self.base_url
        );
        let req = self.apply_common_headers(self.http.post(&url), idempotency_key);
        let resp = req
            .json(payload)
            .send()
            .await
            .map_err(|err| RestateWireError::Http(err.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(RestateWireError::Server { status, body });
        }
        Ok(())
    }

    /// Reject a suspended Restate awakeable via `POST /restate/awakeables/{id}/reject`.
    pub async fn reject_awakeable(
        &self,
        awakeable_id: &str,
        reason: &str,
        idempotency_key: Option<&str>,
    ) -> Result<(), RestateWireError> {
        let url = format!("{}/restate/awakeables/{awakeable_id}/reject", self.base_url);
        let req = self.apply_common_headers(self.http.post(&url), idempotency_key);
        let resp = req
            .header("content-type", "text/plain; charset=utf-8")
            .body(reason.to_string())
            .send()
            .await
            .map_err(|err| RestateWireError::Http(err.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(RestateWireError::Server { status, body });
        }
        Ok(())
    }

    /// Invoke a keyed `SessionActor` Virtual Object handler synchronously via
    /// `POST /SessionActor/{session_id}/{handler}`.
    pub async fn invoke_session_object(
        &self,
        session_id: &str,
        handler: &str,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, RestateWireError> {
        let url = format!("{}/SessionActor/{session_id}/{handler}", self.base_url);
        let req = self.apply_common_headers(self.http.post(&url), idempotency_key);
        let resp = req
            .json(payload)
            .send()
            .await
            .map_err(|err| RestateWireError::Http(err.to_string()))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| RestateWireError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(RestateWireError::Server {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(serde_json::from_slice(&bytes)?)
        }
    }

    /// Dispatch a delayed one-way `SessionActor` TTL timer via
    /// `POST /SessionActor/{session_id}/{handler}/send?delay={delay}`.
    pub async fn send_delayed_timer(
        &self,
        session_id: &str,
        handler: &str,
        delay: &str,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, RestateWireError> {
        let url = format!(
            "{}/SessionActor/{session_id}/{handler}/send?delay={delay}",
            self.base_url
        );
        let req = self.apply_common_headers(self.http.post(&url), idempotency_key);
        let resp = req
            .json(payload)
            .send()
            .await
            .map_err(|err| RestateWireError::Http(err.to_string()))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| RestateWireError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(RestateWireError::Server {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(serde_json::from_slice(&bytes)?)
        }
    }

    /// Dispatch a delayed one-way `SessionActor` handler using a millisecond delay.
    pub async fn send_delayed_session_handler(
        &self,
        session_id: &str,
        handler: &str,
        delay_ms: u64,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, RestateWireError> {
        let delay = format_restate_delay(delay_ms);
        self.send_delayed_timer(session_id, handler, &delay, payload, idempotency_key)
            .await
    }
}

/// Record of a delayed `SessionActor` timer dispatched through Restate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduledTimer {
    pub session_id: String,
    pub handler: String,
    pub delay_ms: u64,
    pub delay_spec: String,
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub scheduled_at_ms: u64,
}

/// Lifecycle state of a Restate-compatible virtual-object awakeable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AwakeableState {
    Pending {
        virtual_object_key: String,
        created_at_ms: u64,
    },
    Resolved {
        virtual_object_key: String,
        payload: Value,
        resolved_at_ms: u64,
    },
    Rejected {
        virtual_object_key: String,
        reason: String,
        resolved_at_ms: u64,
    },
}

/// Restate-compatible virtual-object awakeable registry supporting both in-memory tracking
/// and live HTTP ingress dispatch.
#[derive(Debug, Default)]
pub struct RestateAwakeableRegistry {
    awakeables: RwLock<BTreeMap<String, AwakeableState>>,
    timers: RwLock<Vec<ScheduledTimer>>,
    remote: Option<RestateClient>,
}

impl RestateAwakeableRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a registry wired to a live Restate HTTP ingress client.
    #[must_use]
    pub fn with_remote(client: RestateClient) -> Self {
        Self {
            awakeables: RwLock::new(BTreeMap::new()),
            timers: RwLock::new(Vec::new()),
            remote: Some(client),
        }
    }

    /// Return the configured live Restate ingress client, if any.
    #[must_use]
    pub fn remote(&self) -> Option<&RestateClient> {
        self.remote.as_ref()
    }

    pub fn register(
        &self,
        awakeable_id: impl Into<String>,
        virtual_object_key: impl Into<String>,
        created_at_ms: u64,
    ) {
        let mut guard = self.awakeables.write().expect("lock poisoned");
        guard.insert(
            awakeable_id.into(),
            AwakeableState::Pending {
                virtual_object_key: virtual_object_key.into(),
                created_at_ms,
            },
        );
    }

    pub fn resolve(&self, awakeable_id: &str, payload: Value, resolved_at_ms: u64) -> bool {
        let mut guard = self.awakeables.write().expect("lock poisoned");
        let Some(existing) = guard.get(awakeable_id).cloned() else {
            return false;
        };
        let virtual_object_key = match existing {
            AwakeableState::Pending {
                virtual_object_key, ..
            } => virtual_object_key,
            AwakeableState::Resolved { .. } | AwakeableState::Rejected { .. } => return false,
        };
        guard.insert(
            awakeable_id.to_string(),
            AwakeableState::Resolved {
                virtual_object_key,
                payload,
                resolved_at_ms,
            },
        );
        true
    }

    /// Resolve locally and forward the callback to Restate HTTP ingress when configured.
    pub async fn resolve_and_dispatch(
        &self,
        awakeable_id: &str,
        payload: Value,
        resolved_at_ms: u64,
        idempotency_key: Option<&str>,
    ) -> Result<bool, RestateWireError> {
        let transitioned = self.resolve(awakeable_id, payload.clone(), resolved_at_ms);
        if transitioned {
            if let Some(ref client) = self.remote {
                client
                    .resolve_awakeable(awakeable_id, &payload, idempotency_key)
                    .await?;
            }
        }
        Ok(transitioned)
    }

    pub fn reject(
        &self,
        awakeable_id: &str,
        reason: impl Into<String>,
        resolved_at_ms: u64,
    ) -> bool {
        let mut guard = self.awakeables.write().expect("lock poisoned");
        let Some(existing) = guard.get(awakeable_id).cloned() else {
            return false;
        };
        let virtual_object_key = match existing {
            AwakeableState::Pending {
                virtual_object_key, ..
            } => virtual_object_key,
            AwakeableState::Resolved { .. } | AwakeableState::Rejected { .. } => return false,
        };
        guard.insert(
            awakeable_id.to_string(),
            AwakeableState::Rejected {
                virtual_object_key,
                reason: reason.into(),
                resolved_at_ms,
            },
        );
        true
    }

    /// Reject locally and forward the rejection to Restate HTTP ingress when configured.
    pub async fn reject_and_dispatch(
        &self,
        awakeable_id: &str,
        reason: impl Into<String>,
        resolved_at_ms: u64,
        idempotency_key: Option<&str>,
    ) -> Result<bool, RestateWireError> {
        let reason_str = reason.into();
        let transitioned = self.reject(awakeable_id, reason_str.clone(), resolved_at_ms);
        if transitioned {
            if let Some(ref client) = self.remote {
                client
                    .reject_awakeable(awakeable_id, &reason_str, idempotency_key)
                    .await?;
            }
        }
        Ok(transitioned)
    }

    /// Dispatch a delayed `SessionActor` handler through Restate (when configured) and record it locally.
    pub async fn send_delayed_session_handler(
        &self,
        session_id: &str,
        handler: &str,
        delay_ms: u64,
        payload: Value,
        idempotency_key: Option<&str>,
    ) -> Result<ScheduledTimer, RestateWireError> {
        if let Some(ref client) = self.remote {
            client
                .send_delayed_session_handler(
                    session_id,
                    handler,
                    delay_ms,
                    &payload,
                    idempotency_key,
                )
                .await?;
        }
        let record = ScheduledTimer {
            session_id: session_id.to_string(),
            handler: handler.to_string(),
            delay_ms,
            delay_spec: format_restate_delay(delay_ms),
            payload,
            idempotency_key: idempotency_key.map(ToString::to_string),
            scheduled_at_ms: now_ms(),
        };
        self.timers
            .write()
            .expect("lock poisoned")
            .push(record.clone());
        Ok(record)
    }

    /// Return all delayed `SessionActor` timers scheduled through this registry.
    #[must_use]
    pub fn scheduled_timers(&self) -> Vec<ScheduledTimer> {
        self.timers.read().expect("lock poisoned").clone()
    }

    #[must_use]
    pub fn get(&self, awakeable_id: &str) -> Option<AwakeableState> {
        self.awakeables
            .read()
            .expect("lock poisoned")
            .get(awakeable_id)
            .cloned()
    }
}
