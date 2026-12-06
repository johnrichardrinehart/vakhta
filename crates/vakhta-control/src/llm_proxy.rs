use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use vakhta_core::now_ms;
use vakhta_storage::pg::{LlmUsageAggregate, LlmUsageRecord};

/// Default TTL for cached OpenBao KV v2 credentials held in process memory.
pub const DEFAULT_SECRET_CACHE_TTL: Duration = Duration::from_secs(60);

/// Default TCP/TLS connect timeout for upstream LLM requests (no overall timeout so long SSE
/// streams are never terminated mid-turn).
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Headers always stripped from incoming client requests before forwarding upstream.
const ALWAYS_STRIPPED_CLIENT_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "host",
    "connection",
    "transfer-encoding",
    "content-length",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "x-spiffe-id",
    "x-step-up-token",
    "x-vakhta-session-id",
];

/// Hop-by-hop response headers stripped when streaming upstream responses back to callers.
const STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// Errors returned by LLM gateway configuration, validation, secret resolution, and proxying.
#[derive(Debug, Error)]
pub enum LlmProxyError {
    #[error("invalid LLM route configuration: {0}")]
    InvalidRouteConfig(String),
    #[error("unknown LLM route: {0}")]
    RouteNotFound(String),
    #[error("invalid LLM proxy path: {0}")]
    InvalidPath(String),
    #[error("path '{path}' is not permitted for LLM route '{route}'")]
    DisallowedPath { route: String, path: String },
    #[error("failed to resolve upstream credential: {0}")]
    SecretResolution(String),
    #[error("LLM budget exceeded for route '{route}'{model_suffix}: {reason}", model_suffix = model.as_deref().map(|m| format!(" model '{m}'")).unwrap_or_default())]
    BudgetExceeded {
        route: String,
        model: Option<String>,
        reason: String,
    },
    #[error("upstream LLM request failed: {0}")]
    UpstreamHttp(String),
}

/// Source of an upstream provider credential resolved at request time.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretSource {
    /// Inline secret value (intended for tests and in-memory harnesses).
    Literal(String),
    /// Environment variable name holding the secret.
    Env(String),
    /// Filesystem path containing the trimmed secret value.
    File(PathBuf),
    /// Shared OpenBao KV v2 secret fetched via `GET /v1/{mount}/data/{path}` -> `.data.data[field]`.
    #[serde(rename = "openbao_kv", alias = "open_bao_kv")]
    OpenBaoKv {
        mount: String,
        path: String,
        field: String,
    },
    /// Keyless upstream (for example local Ollama).
    #[default]
    None,
}

impl fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Literal(_) => f.write_str("SecretSource::Literal(<redacted>)"),
            Self::Env(var) => f.debug_tuple("SecretSource::Env").field(var).finish(),
            Self::File(path) => f.debug_tuple("SecretSource::File").field(path).finish(),
            Self::OpenBaoKv { mount, path, field } => f
                .debug_struct("SecretSource::OpenBaoKv")
                .field("mount", mount)
                .field("path", path)
                .field("field", field)
                .finish(),
            Self::None => f.write_str("SecretSource::None"),
        }
    }
}

/// Model metadata advertised by an upstream route for runner discovery, pricing, and budgets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmModelSpec {
    pub id: String,
    /// Capability/cost tier: `"fast"`, `"balanced"`, or `"deep"`.
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_thinking: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
}

impl LlmModelSpec {
    /// Estimate request cost in USD from observed token counts.
    #[must_use]
    pub fn estimate_cost_usd(
        &self,
        input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
    ) -> f64 {
        let in_rate = self.input_cost_per_mtok_usd.unwrap_or(0.0);
        let out_rate = self.output_cost_per_mtok_usd.unwrap_or(0.0);
        let cache_rate = self.cache_read_cost_per_mtok_usd.unwrap_or(0.0);
        ((input_tokens as f64) * in_rate
            + (output_tokens as f64) * out_rate
            + (cache_read_tokens as f64) * cache_rate)
            / 1_000_000.0
    }
}

/// Declarative, protocol-agnostic configuration for a single upstream LLM provider route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmUpstreamRoute {
    /// Route key exposed under `/v1/llm/{name}/{*tail}` (ASCII `[a-z0-9_-]+`).
    pub name: String,
    /// Upstream base URL (`http://` or `https://`).
    pub upstream_base_url: String,
    /// Informational protocol label (for example `"anthropic"`, `"openai-compat"`, `"openai-codex"`, `"ollama"`).
    pub protocol: String,
    /// Environment variable hint for runners/clients to override the provider base URL.
    pub base_url_env: String,
    /// Optional environment variable hint for a placeholder client API key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    /// Optional environment variable hint for selecting the default model on runners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_env: Option<String>,
    /// Header name injected with the resolved upstream credential (for example `"x-api-key"` or `"authorization"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header_name: Option<String>,
    /// Prefix prepended to the resolved credential value (for example `""` or `"Bearer "`).
    #[serde(default)]
    pub auth_header_prefix: String,
    /// Additional lowercased client header names stripped before forwarding upstream.
    #[serde(default)]
    pub strip_client_headers: Vec<String>,
    /// Optional static headers added to every upstream request on this route.
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    /// Allowed normalized path prefixes (for example `["/v1/"]`); empty allows any validated path.
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    /// Models advertised for discovery and deterministic session right-sizing.
    #[serde(default)]
    pub models: Vec<LlmModelSpec>,
    /// Optional route-level spend budget ceiling in USD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    /// Optional route-level request quota ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    /// Optional rolling accounting window in seconds (`None` means cumulative lifetime).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
    /// Upstream credential source.
    #[serde(default)]
    pub secret: SecretSource,
}

impl LlmUpstreamRoute {
    /// Validate route invariants before registration.
    pub fn validate(&self) -> Result<(), LlmProxyError> {
        if self.name.is_empty()
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(LlmProxyError::InvalidRouteConfig(format!(
                "route name '{}' must match [a-z0-9_-]+",
                self.name
            )));
        }

        let base = self.upstream_base_url.trim();
        if (!base.starts_with("http://") && !base.starts_with("https://"))
            || base.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || base.contains('?')
            || base.contains('#')
        {
            return Err(LlmProxyError::InvalidRouteConfig(format!(
                "route '{}' upstream_base_url must be a clean http:// or https:// URL",
                self.name
            )));
        }

        if let Some(ref hdr) = self.auth_header_name {
            HeaderName::from_bytes(hdr.trim().as_bytes()).map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "route '{}' has invalid auth_header_name '{}': {err}",
                    self.name, hdr
                ))
            })?;
        }

        for (k, v) in &self.extra_headers {
            HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "route '{}' has invalid extra header name '{k}': {err}",
                    self.name
                ))
            })?;
            HeaderValue::from_str(v).map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "route '{}' has invalid extra header value for '{k}': {err}",
                    self.name
                ))
            })?;
        }

        for prefix in &self.allowed_path_prefixes {
            if !prefix.starts_with('/')
                || prefix.contains("..")
                || prefix.contains('\\')
                || prefix.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "route '{}' has invalid allowed_path_prefix '{prefix}'",
                    self.name
                )));
            }
        }

        if let Some(budget) = self.budget_usd {
            if !budget.is_finite() || budget < 0.0 {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "route '{}' budget_usd must be finite and non-negative",
                    self.name
                )));
            }
        }

        for model in &self.models {
            if model.id.trim().is_empty() {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "route '{}' contains a model with an empty id",
                    self.name
                )));
            }
            for (field, val) in [
                ("input_cost_per_mtok_usd", model.input_cost_per_mtok_usd),
                ("output_cost_per_mtok_usd", model.output_cost_per_mtok_usd),
                (
                    "cache_read_cost_per_mtok_usd",
                    model.cache_read_cost_per_mtok_usd,
                ),
                ("budget_usd", model.budget_usd),
            ] {
                if let Some(v) = val {
                    if !v.is_finite() || v < 0.0 {
                        return Err(LlmProxyError::InvalidRouteConfig(format!(
                            "route '{}' model '{}' {field} must be finite and non-negative",
                            self.name, model.id
                        )));
                    }
                }
            }
        }

        Ok(())
    }

    /// Return the public, secret-free metadata view exposed by `GET /v1/llm/routes`.
    #[must_use]
    pub fn public_view(&self) -> PublicLlmRouteView {
        PublicLlmRouteView {
            name: self.name.clone(),
            protocol: self.protocol.clone(),
            base_url_env: self.base_url_env.clone(),
            api_key_env: self.api_key_env.clone(),
            model_env: self.model_env.clone(),
            models: self.models.clone(),
            budget_usd: self.budget_usd,
            max_requests: self.max_requests,
            window_secs: self.window_secs,
        }
    }

    fn find_model_spec(&self, model_id: &str) -> Option<&LlmModelSpec> {
        let needle = model_id.trim();
        if needle.is_empty() {
            return None;
        }
        self.models
            .iter()
            .find(|m| m.id.eq_ignore_ascii_case(needle))
            .or_else(|| {
                let needle_lower = needle.to_ascii_lowercase();
                self.models.iter().find(|m| {
                    let id_lower = m.id.to_ascii_lowercase();
                    needle_lower.starts_with(&id_lower)
                })
            })
    }
}

/// Public, secret-free route metadata returned by `GET /v1/llm/routes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicLlmRouteView {
    pub name: String,
    pub protocol: String,
    pub base_url_env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_env: Option<String>,
    #[serde(default)]
    pub models: Vec<LlmModelSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
}

/// Stateless model recommendation produced by the control plane for runner right-sizing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelRecommendation {
    pub route: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    pub tier: String,
    pub reason: String,
    pub available_models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_cost_per_mtok_usd: Option<f64>,
}

/// Per-model budget, pricing, and usage status reported by `GET /v1/llm/budgets`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmModelBudgetStatus {
    pub id: String,
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    pub spent_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    pub requests: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_requests: Option<u64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub exhausted: bool,
}

/// Per-provider route budget and usage status reported by `GET /v1/llm/budgets`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmRouteBudgetStatus {
    pub name: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    pub spent_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    pub requests: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_requests: Option<u64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub exhausted: bool,
    pub models: Vec<LlmModelBudgetStatus>,
}

/// Aggregate LLM gateway budget and spend report returned by `GET /v1/llm/budgets`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmBudgetReport {
    pub generated_at_ms: u64,
    pub source: String,
    pub total_spent_usd: f64,
    pub total_requests: u64,
    pub routes: Vec<LlmRouteBudgetStatus>,
}

/// Async hook invoked when a proxied LLM request completes and its usage is tallied.
pub type LlmUsageCallback =
    Arc<dyn Fn(LlmUsageRecord) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Stateless, protocol-preserving LLM credential gateway registry.
pub struct LlmProxyRegistry {
    routes: BTreeMap<String, LlmUpstreamRoute>,
    http: Client,
    openbao_addr: Option<String>,
    openbao_token: Option<String>,
    openbao_http: Client,
    secret_cache: Mutex<HashMap<String, (String, Instant)>>,
    secret_cache_ttl: Duration,
    usage_ledger: Arc<Mutex<Vec<LlmUsageRecord>>>,
}

impl fmt::Debug for LlmProxyRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmProxyRegistry")
            .field("routes", &self.routes.keys().collect::<Vec<_>>())
            .field("openbao_configured", &self.openbao_addr.is_some())
            .field("secret_cache_ttl", &self.secret_cache_ttl)
            .finish()
    }
}

impl LlmProxyRegistry {
    /// Create an empty registry with no configured LLM routes.
    #[must_use]
    pub fn empty() -> Self {
        Self::with_openbao_and_ttl(Vec::new(), None, None, DEFAULT_SECRET_CACHE_TTL)
            .expect("empty LLM proxy registry must construct")
    }

    /// Create a registry from validated routes without OpenBao backing.
    pub fn new(routes: Vec<LlmUpstreamRoute>) -> Result<Self, LlmProxyError> {
        Self::with_openbao_and_ttl(routes, None, None, DEFAULT_SECRET_CACHE_TTL)
    }

    /// Create a registry with optional OpenBao KV v2 backing for shared multi-replica secrets.
    pub fn with_openbao(
        routes: Vec<LlmUpstreamRoute>,
        openbao_addr: Option<String>,
        openbao_token: Option<String>,
    ) -> Result<Self, LlmProxyError> {
        Self::with_openbao_and_ttl(
            routes,
            openbao_addr,
            openbao_token,
            DEFAULT_SECRET_CACHE_TTL,
        )
    }

    /// Create a registry with custom OpenBao settings and in-memory secret cache TTL.
    pub fn with_openbao_and_ttl(
        routes: Vec<LlmUpstreamRoute>,
        openbao_addr: Option<String>,
        openbao_token: Option<String>,
        secret_cache_ttl: Duration,
    ) -> Result<Self, LlmProxyError> {
        let mut map = BTreeMap::new();
        for mut route in routes {
            route.validate()?;
            route.upstream_base_url = route
                .upstream_base_url
                .trim()
                .trim_end_matches('/')
                .to_string();
            if map.contains_key(&route.name) {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "duplicate LLM route name '{}'",
                    route.name
                )));
            }
            map.insert(route.name.clone(), route);
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(DEFAULT_UPSTREAM_CONNECT_TIMEOUT)
            .build()
            .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;
        let openbao_http = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| LlmProxyError::SecretResolution(err.to_string()))?;

        let openbao_addr = openbao_addr
            .map(|addr| addr.trim().trim_end_matches('/').to_string())
            .filter(|addr| !addr.is_empty());
        let openbao_token = openbao_token
            .map(|tok| tok.trim().to_string())
            .filter(|tok| !tok.is_empty());

        Ok(Self {
            routes: map,
            http,
            openbao_addr,
            openbao_token,
            openbao_http,
            secret_cache: Mutex::new(HashMap::new()),
            secret_cache_ttl,
            usage_ledger: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Return `true` when no upstream routes are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Return configured route names in deterministic order.
    #[must_use]
    pub fn route_names(&self) -> Vec<String> {
        self.routes.keys().cloned().collect()
    }

    /// Return secret-free public views of all configured routes.
    #[must_use]
    pub fn public_routes(&self) -> Vec<PublicLlmRouteView> {
        self.routes
            .values()
            .map(LlmUpstreamRoute::public_view)
            .collect()
    }

    /// Compute the window cutoff timestamp in epoch milliseconds for a route's rolling budget.
    #[must_use]
    pub fn route_window_since_ms(&self, route_name: &str, current_ms: u64) -> Option<u64> {
        self.routes
            .get(route_name)
            .and_then(|r| r.window_secs)
            .map(|secs| current_ms.saturating_sub(secs.saturating_mul(1000)))
    }

    /// Record a usage entry in the process-local fallback ledger.
    pub fn record_memory_usage(&self, record: LlmUsageRecord) {
        self.usage_ledger
            .lock()
            .expect("usage ledger lock poisoned")
            .push(record);
    }

    /// Summarize usage from the process-local fallback ledger (used when PostgreSQL is not attached).
    #[must_use]
    pub fn summarize_memory_usage(
        &self,
        route_name: Option<&str>,
        since_ms: Option<u64>,
    ) -> Vec<LlmUsageAggregate> {
        let guard = self
            .usage_ledger
            .lock()
            .expect("usage ledger lock poisoned");
        let mut grouped: BTreeMap<(String, String), LlmUsageAggregate> = BTreeMap::new();
        for rec in guard.iter() {
            if let Some(target_route) = route_name {
                if rec.route_name != target_route {
                    continue;
                }
            }
            if let Some(cutoff) = since_ms {
                if rec.created_at_ms < cutoff {
                    continue;
                }
            }
            let entry = grouped
                .entry((rec.route_name.clone(), rec.model_id.clone()))
                .or_insert_with(|| LlmUsageAggregate {
                    route_name: rec.route_name.clone(),
                    model_id: rec.model_id.clone(),
                    requests: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_read_tokens: 0,
                    spent_usd: 0.0,
                });
            entry.requests = entry.requests.saturating_add(1);
            entry.input_tokens = entry.input_tokens.saturating_add(rec.input_tokens);
            entry.output_tokens = entry.output_tokens.saturating_add(rec.output_tokens);
            entry.cache_read_tokens = entry
                .cache_read_tokens
                .saturating_add(rec.cache_read_tokens);
            entry.spent_usd += rec.estimated_cost_usd;
        }
        grouped.into_values().collect()
    }

    /// Summarize per-route usage from the process-local fallback ledger, applying each route's
    /// configured rolling window.
    #[must_use]
    pub fn memory_usage_by_route(
        &self,
        current_ms: u64,
    ) -> BTreeMap<String, Vec<LlmUsageAggregate>> {
        let mut by_route = BTreeMap::new();
        for route_name in self.routes.keys() {
            let since_ms = self.route_window_since_ms(route_name, current_ms);
            by_route.insert(
                route_name.clone(),
                self.summarize_memory_usage(Some(route_name), since_ms),
            );
        }
        by_route
    }

    /// Enforce route-level and model-level spend/request budgets before forwarding a request.
    pub fn check_budget(
        &self,
        route_name: &str,
        model_id: Option<&str>,
        route_aggregates: &[LlmUsageAggregate],
    ) -> Result<(), LlmProxyError> {
        let Some(route) = self.routes.get(route_name) else {
            return Err(LlmProxyError::RouteNotFound(route_name.to_string()));
        };

        const EPS: f64 = 1e-9;
        let mut route_spent = 0.0;
        let mut route_requests = 0u64;
        for agg in route_aggregates {
            if agg.route_name == route.name {
                route_spent += agg.spent_usd;
                route_requests = route_requests.saturating_add(agg.requests);
            }
        }

        if let Some(limit) = route.budget_usd {
            if route_spent + EPS >= limit {
                return Err(LlmProxyError::BudgetExceeded {
                    route: route.name.clone(),
                    model: None,
                    reason: format!(
                        "route spend ${route_spent:.4} reached budget ceiling ${limit:.4}"
                    ),
                });
            }
        }
        if let Some(max_req) = route.max_requests {
            if route_requests >= max_req {
                return Err(LlmProxyError::BudgetExceeded {
                    route: route.name.clone(),
                    model: None,
                    reason: format!(
                        "route requests {route_requests} reached max_requests ceiling {max_req}"
                    ),
                });
            }
        }

        if let Some(req_model) = model_id.map(str::trim).filter(|m| !m.is_empty()) {
            if let Some(spec) = route.find_model_spec(req_model) {
                let mut model_spent = 0.0;
                let mut model_requests = 0u64;
                for agg in route_aggregates {
                    if agg.route_name == route.name
                        && (agg.model_id.eq_ignore_ascii_case(&spec.id)
                            || agg.model_id.eq_ignore_ascii_case(req_model)
                            || agg
                                .model_id
                                .to_ascii_lowercase()
                                .starts_with(&spec.id.to_ascii_lowercase()))
                    {
                        model_spent += agg.spent_usd;
                        model_requests = model_requests.saturating_add(agg.requests);
                    }
                }
                if let Some(limit) = spec.budget_usd {
                    if model_spent + EPS >= limit {
                        return Err(LlmProxyError::BudgetExceeded {
                            route: route.name.clone(),
                            model: Some(spec.id.clone()),
                            reason: format!(
                                "model spend ${model_spent:.4} reached budget ceiling ${limit:.4}"
                            ),
                        });
                    }
                }
                if let Some(max_req) = spec.max_requests {
                    if model_requests >= max_req {
                        return Err(LlmProxyError::BudgetExceeded {
                            route: route.name.clone(),
                            model: Some(spec.id.clone()),
                            reason: format!(
                                "model requests {model_requests} reached max_requests ceiling {max_req}"
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    /// Build a complete per-route and per-model budget & usage report.
    #[must_use]
    pub fn budget_report(
        &self,
        per_route_aggregates: &BTreeMap<String, Vec<LlmUsageAggregate>>,
        source: &str,
        generated_at_ms: u64,
    ) -> LlmBudgetReport {
        const EPS: f64 = 1e-9;
        let mut routes_out = Vec::with_capacity(self.routes.len());
        let mut total_spent_usd = 0.0;
        let mut total_requests = 0u64;

        for (route_name, route) in &self.routes {
            let aggs = per_route_aggregates
                .get(route_name)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let mut route_spent = 0.0;
            let mut route_requests = 0u64;
            let mut route_in = 0u64;
            let mut route_out = 0u64;
            let mut route_cache = 0u64;
            for agg in aggs {
                if agg.route_name == route.name {
                    route_spent += agg.spent_usd;
                    route_requests = route_requests.saturating_add(agg.requests);
                    route_in = route_in.saturating_add(agg.input_tokens);
                    route_out = route_out.saturating_add(agg.output_tokens);
                    route_cache = route_cache.saturating_add(agg.cache_read_tokens);
                }
            }
            total_spent_usd += route_spent;
            total_requests = total_requests.saturating_add(route_requests);

            let route_remaining_usd = route.budget_usd.map(|cap| (cap - route_spent).max(0.0));
            let route_remaining_req = route
                .max_requests
                .map(|cap| cap.saturating_sub(route_requests));
            let route_exhausted = route.budget_usd.is_some_and(|cap| route_spent + EPS >= cap)
                || route.max_requests.is_some_and(|cap| route_requests >= cap);

            let mut models_out = Vec::with_capacity(route.models.len());
            for spec in &route.models {
                let mut m_spent = 0.0;
                let mut m_req = 0u64;
                let mut m_in = 0u64;
                let mut m_out = 0u64;
                let mut m_cache = 0u64;
                let id_lower = spec.id.to_ascii_lowercase();
                for agg in aggs {
                    if agg.route_name == route.name
                        && (agg.model_id.eq_ignore_ascii_case(&spec.id)
                            || agg.model_id.to_ascii_lowercase().starts_with(&id_lower))
                    {
                        m_spent += agg.spent_usd;
                        m_req = m_req.saturating_add(agg.requests);
                        m_in = m_in.saturating_add(agg.input_tokens);
                        m_out = m_out.saturating_add(agg.output_tokens);
                        m_cache = m_cache.saturating_add(agg.cache_read_tokens);
                    }
                }
                let remaining_usd = spec.budget_usd.map(|cap| (cap - m_spent).max(0.0));
                let remaining_requests = spec.max_requests.map(|cap| cap.saturating_sub(m_req));
                let model_exhausted = route_exhausted
                    || spec.budget_usd.is_some_and(|cap| m_spent + EPS >= cap)
                    || spec.max_requests.is_some_and(|cap| m_req >= cap);

                models_out.push(LlmModelBudgetStatus {
                    id: spec.id.clone(),
                    tier: spec.tier.clone(),
                    input_cost_per_mtok_usd: spec.input_cost_per_mtok_usd,
                    output_cost_per_mtok_usd: spec.output_cost_per_mtok_usd,
                    cache_read_cost_per_mtok_usd: spec.cache_read_cost_per_mtok_usd,
                    budget_usd: spec.budget_usd,
                    spent_usd: m_spent,
                    remaining_usd,
                    max_requests: spec.max_requests,
                    requests: m_req,
                    remaining_requests,
                    input_tokens: m_in,
                    output_tokens: m_out,
                    cache_read_tokens: m_cache,
                    exhausted: model_exhausted,
                });
            }

            routes_out.push(LlmRouteBudgetStatus {
                name: route.name.clone(),
                protocol: route.protocol.clone(),
                window_secs: route.window_secs,
                budget_usd: route.budget_usd,
                spent_usd: route_spent,
                remaining_usd: route_remaining_usd,
                max_requests: route.max_requests,
                requests: route_requests,
                remaining_requests: route_remaining_req,
                input_tokens: route_in,
                output_tokens: route_out,
                cache_read_tokens: route_cache,
                exhausted: route_exhausted,
                models: models_out,
            });
        }

        LlmBudgetReport {
            generated_at_ms,
            source: source.to_string(),
            total_spent_usd,
            total_requests,
            routes: routes_out,
        }
    }

    /// Deterministically select a right-sized model across currently configured routes using the
    /// process-local usage ledger.
    #[must_use]
    pub fn recommend_model(
        &self,
        prompt: Option<&str>,
        facet: Option<&str>,
        requested_profile: Option<&str>,
    ) -> Option<ModelRecommendation> {
        let usage = self.memory_usage_by_route(now_ms());
        self.recommend_model_with_usage(prompt, facet, requested_profile, &usage)
    }

    /// Deterministically select a right-sized model across currently funded routes and models,
    /// automatically stepping down or failing over when a model or provider budget is exhausted.
    #[must_use]
    pub fn recommend_model_with_usage(
        &self,
        prompt: Option<&str>,
        facet: Option<&str>,
        requested_profile: Option<&str>,
        per_route_aggregates: &BTreeMap<String, Vec<LlmUsageAggregate>>,
    ) -> Option<ModelRecommendation> {
        let report = self.budget_report(per_route_aggregates, "eval", now_ms());
        let mut budget_index: HashMap<(&str, &str), (bool, Option<f64>)> = HashMap::new();
        for route_status in &report.routes {
            for model_status in &route_status.models {
                let effective_remaining =
                    match (route_status.remaining_usd, model_status.remaining_usd) {
                        (Some(r), Some(m)) => Some(r.min(m)),
                        (Some(r), None) => Some(r),
                        (None, Some(m)) => Some(m),
                        (None, None) => None,
                    };
                budget_index.insert(
                    (route_status.name.as_str(), model_status.id.as_str()),
                    (model_status.exhausted, effective_remaining),
                );
            }
        }

        let mut all_candidates: Vec<(&str, &LlmModelSpec)> = Vec::new();
        let mut funded_candidates: Vec<(&str, &LlmModelSpec, Option<f64>)> = Vec::new();
        let mut available_models: Vec<String> = Vec::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();

        for (route_name, route) in &self.routes {
            for model in &route.models {
                all_candidates.push((route_name.as_str(), model));
                let (exhausted, remaining) = budget_index
                    .get(&(route_name.as_str(), model.id.as_str()))
                    .copied()
                    .unwrap_or((false, None));
                if !exhausted {
                    funded_candidates.push((route_name.as_str(), model, remaining));
                    if seen_ids.insert(model.id.clone()) {
                        available_models.push(model.id.clone());
                    }
                }
            }
        }

        if funded_candidates.is_empty() {
            return None;
        }

        let (target_tier, reason) = select_target_tier(prompt, facet, requested_profile);
        let fallback_order: &[&str] = match target_tier.as_str() {
            "deep" => &["deep", "balanced", "fast"],
            "fast" => &["fast", "balanced", "deep"],
            "balanced" => &["balanced", "deep", "fast"],
            _ => &["balanced", "deep", "fast"],
        };

        let target_configured = all_candidates
            .iter()
            .any(|(_, spec)| spec.tier.eq_ignore_ascii_case(&target_tier));

        let chosen = funded_candidates
            .iter()
            .find(|(_, spec, _)| spec.tier.eq_ignore_ascii_case(&target_tier))
            .or_else(|| {
                fallback_order.iter().find_map(|tier| {
                    funded_candidates
                        .iter()
                        .find(|(_, spec, _)| spec.tier.eq_ignore_ascii_case(tier))
                })
            })
            .or_else(|| funded_candidates.first())
            .copied()?;

        let (route_name, spec, remaining_budget_usd) = chosen;
        let final_reason = if spec.tier.eq_ignore_ascii_case(&target_tier) {
            reason
        } else if target_configured {
            format!(
                "{reason}; budget exhausted for '{target_tier}' tier, stepped down to '{}' tier",
                spec.tier
            )
        } else {
            format!(
                "{reason}; no '{target_tier}' model configured, fell back to '{}' tier",
                spec.tier
            )
        };

        Some(ModelRecommendation {
            route: route_name.to_string(),
            model: spec.id.clone(),
            thinking: spec.default_thinking.clone(),
            max_tokens: spec.max_tokens,
            tier: spec.tier.clone(),
            reason: final_reason,
            available_models,
            remaining_budget_usd,
            input_cost_per_mtok_usd: spec.input_cost_per_mtok_usd,
            output_cost_per_mtok_usd: spec.output_cost_per_mtok_usd,
        })
    }

    /// Validate a relative proxy tail and join it safely onto `base`, enforcing SSRF defenses.
    pub fn validate_and_join_url(
        base: &str,
        tail: &str,
        query: Option<&str>,
        allowed_prefixes: &[String],
    ) -> Result<String, LlmProxyError> {
        Self::validate_and_join_url_for_route("", base, tail, query, allowed_prefixes)
    }

    fn validate_and_join_url_for_route(
        route_name: &str,
        base: &str,
        tail: &str,
        query: Option<&str>,
        allowed_prefixes: &[String],
    ) -> Result<String, LlmProxyError> {
        let base_trimmed = base.trim().trim_end_matches('/');
        if !base_trimmed.starts_with("http://") && !base_trimmed.starts_with("https://") {
            return Err(LlmProxyError::InvalidRouteConfig(
                "upstream base URL must start with http:// or https://".to_string(),
            ));
        }

        if tail.is_empty() || tail.trim().is_empty() {
            return Err(LlmProxyError::InvalidPath(
                "request path tail must not be empty".to_string(),
            ));
        }

        if tail.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
            return Err(LlmProxyError::InvalidPath(
                "path contains control or whitespace characters".to_string(),
            ));
        }

        if tail.contains('\\')
            || tail.contains('@')
            || tail.contains("//")
            || tail.contains('?')
            || tail.contains('#')
            || tail.contains("://")
        {
            return Err(LlmProxyError::InvalidPath(
                "path contains forbidden URL characters or scheme override".to_string(),
            ));
        }

        let lower_tail = tail.to_ascii_lowercase();
        if lower_tail.contains("%00") || lower_tail.contains("%5c") {
            return Err(LlmProxyError::InvalidPath(
                "path contains forbidden percent-encoded characters".to_string(),
            ));
        }

        let stripped = tail.strip_prefix('/').unwrap_or(tail);
        if stripped.is_empty() {
            return Err(LlmProxyError::InvalidPath(
                "request path tail must not be root-only".to_string(),
            ));
        }

        for (idx, segment) in stripped.split('/').enumerate() {
            if idx == 0 && segment.contains(':') {
                return Err(LlmProxyError::InvalidPath(
                    "first path segment must not contain a scheme separator".to_string(),
                ));
            }
            let seg_lower = segment.to_ascii_lowercase();
            let decoded_dot = seg_lower.replace("%2e", ".");
            if segment == "."
                || segment == ".."
                || decoded_dot == "."
                || decoded_dot == ".."
                || seg_lower.contains("%2f")
            {
                return Err(LlmProxyError::InvalidPath(
                    "path traversal segment is forbidden".to_string(),
                ));
            }
        }

        let normalized_path = format!("/{stripped}");
        if !allowed_prefixes.is_empty() {
            let allowed = allowed_prefixes.iter().any(|prefix| {
                if prefix.ends_with('/') {
                    normalized_path.starts_with(prefix)
                } else {
                    normalized_path == *prefix
                        || normalized_path
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                }
            });
            if !allowed {
                return Err(LlmProxyError::DisallowedPath {
                    route: route_name.to_string(),
                    path: normalized_path,
                });
            }
        }

        let mut url = format!("{base_trimmed}{normalized_path}");
        if let Some(q) = query.filter(|q| !q.is_empty()) {
            if q.bytes().any(|b| b < 0x20 || b == 0x7f) || q.contains('#') {
                return Err(LlmProxyError::InvalidPath(
                    "query string contains forbidden characters".to_string(),
                ));
            }
            url.push('?');
            url.push_str(q);
        }

        Ok(url)
    }

    async fn resolve_secret(
        &self,
        route: &LlmUpstreamRoute,
    ) -> Result<Option<String>, LlmProxyError> {
        match &route.secret {
            SecretSource::None => Ok(None),
            SecretSource::Literal(val) => {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(LlmProxyError::SecretResolution(format!(
                        "literal secret for route '{}' is empty",
                        route.name
                    )));
                }
                Ok(Some(trimmed.to_string()))
            }
            SecretSource::Env(var) => {
                let val = env::var(var).map_err(|_| {
                    LlmProxyError::SecretResolution(format!(
                        "environment variable '{var}' for route '{}' is not set",
                        route.name
                    ))
                })?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(LlmProxyError::SecretResolution(format!(
                        "environment variable '{var}' for route '{}' is empty",
                        route.name
                    )));
                }
                Ok(Some(trimmed.to_string()))
            }
            SecretSource::File(path) => {
                let raw = tokio::fs::read_to_string(path).await.map_err(|err| {
                    LlmProxyError::SecretResolution(format!(
                        "failed to read secret file '{}' for route '{}': {err}",
                        path.display(),
                        route.name
                    ))
                })?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(LlmProxyError::SecretResolution(format!(
                        "secret file '{}' for route '{}' is empty",
                        path.display(),
                        route.name
                    )));
                }
                Ok(Some(trimmed.to_string()))
            }
            SecretSource::OpenBaoKv { mount, path, field } => {
                let secret = self
                    .fetch_openbao_kv_secret(&route.name, mount, path, field)
                    .await?;
                Ok(Some(secret))
            }
        }
    }

    async fn fetch_openbao_kv_secret(
        &self,
        route_name: &str,
        mount: &str,
        path: &str,
        field: &str,
    ) -> Result<String, LlmProxyError> {
        let mount_clean = mount.trim_matches('/');
        let path_clean = path.trim_matches('/');
        let cache_key = format!("{mount_clean}/{path_clean}#{field}");
        let now = Instant::now();

        if let Some((cached, expires_at)) = self
            .secret_cache
            .lock()
            .expect("secret cache lock poisoned")
            .get(&cache_key)
            .cloned()
        {
            if now < expires_at {
                return Ok(cached);
            }
        }

        let bao_addr = self.openbao_addr.as_deref().ok_or_else(|| {
            LlmProxyError::SecretResolution(format!(
                "OpenBao address is not configured for route '{route_name}'"
            ))
        })?;
        let bao_token = self.openbao_token.as_deref().ok_or_else(|| {
            LlmProxyError::SecretResolution(format!(
                "OpenBao token is not configured for route '{route_name}'"
            ))
        })?;

        let url = format!("{bao_addr}/v1/{mount_clean}/data/{path_clean}");
        let resp = self
            .openbao_http
            .get(&url)
            .header("X-Vault-Token", bao_token)
            .send()
            .await
            .map_err(|err| {
                LlmProxyError::SecretResolution(format!(
                    "OpenBao KV fetch failed for route '{route_name}': {err}"
                ))
            })?;
        let status = resp.status();
        let body = resp.text().await.map_err(|err| {
            LlmProxyError::SecretResolution(format!(
                "OpenBao KV read failed for route '{route_name}': {err}"
            ))
        })?;
        if !status.is_success() {
            return Err(LlmProxyError::SecretResolution(format!(
                "OpenBao KV returned HTTP {} for route '{route_name}'",
                status.as_u16()
            )));
        }

        let payload: Value = serde_json::from_str(&body).map_err(|err| {
            LlmProxyError::SecretResolution(format!(
                "OpenBao KV decode failed for route '{route_name}': {err}"
            ))
        })?;
        let raw_val = payload
            .get("data")
            .and_then(|d| d.get("data"))
            .and_then(|d| d.get(field))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                LlmProxyError::SecretResolution(format!(
                    "OpenBao KV secret '{mount_clean}/{path_clean}' missing string field '{field}' for route '{route_name}'"
                ))
            })?;
        let trimmed = raw_val.trim();
        if trimmed.is_empty() {
            return Err(LlmProxyError::SecretResolution(format!(
                "OpenBao KV secret field '{field}' for route '{route_name}' is empty"
            )));
        }
        let secret = trimmed.to_string();

        if !self.secret_cache_ttl.is_zero() {
            let expires_at = Instant::now() + self.secret_cache_ttl;
            self.secret_cache
                .lock()
                .expect("secret cache lock poisoned")
                .insert(cache_key, (secret.clone(), expires_at));
        }

        Ok(secret)
    }

    /// Proxy a request verbatim to the named upstream route, injecting credentials server-side
    /// and streaming response chunks directly without buffering.
    pub async fn proxy_request(
        &self,
        route_name: &str,
        method: Method,
        tail: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body_bytes: Vec<u8>,
    ) -> Result<Response, LlmProxyError> {
        self.proxy_request_with_usage_tracking(
            route_name,
            method,
            tail,
            query,
            headers,
            body_bytes,
            None,
            "anonymous".to_string(),
            None,
        )
        .await
    }

    /// Proxy a request verbatim while passively extracting token usage from the response stream
    /// (zero buffering) and persisting cost records to the in-memory ledger and optional callback.
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_request_with_usage_tracking(
        &self,
        route_name: &str,
        method: Method,
        tail: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body_bytes: Vec<u8>,
        session_id: Option<String>,
        caller_spiffe_id: String,
        on_usage: Option<LlmUsageCallback>,
    ) -> Result<Response, LlmProxyError> {
        let route = self
            .routes
            .get(route_name)
            .ok_or_else(|| LlmProxyError::RouteNotFound(route_name.to_string()))?;

        let target_url = Self::validate_and_join_url_for_route(
            &route.name,
            &route.upstream_base_url,
            tail,
            query,
            &route.allowed_path_prefixes,
        )?;

        let requested_model = extract_model_from_request_body(&body_bytes);
        let secret = self.resolve_secret(route).await?;

        let mut stripped: BTreeSet<String> = ALWAYS_STRIPPED_CLIENT_HEADERS
            .iter()
            .map(|h| (*h).to_string())
            .collect();
        for hdr in &route.strip_client_headers {
            stripped.insert(hdr.trim().to_ascii_lowercase());
        }
        if let Some(ref auth_hdr) = route.auth_header_name {
            stripped.insert(auth_hdr.trim().to_ascii_lowercase());
        }
        for conn_val in headers.get_all("connection") {
            if let Ok(s) = conn_val.to_str() {
                for token in s.split(',') {
                    let clean = token.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        stripped.insert(clean);
                    }
                }
            }
        }

        let mut outbound_headers = HeaderMap::new();
        for (name, value) in headers {
            if stripped.contains(name.as_str()) {
                continue;
            }
            outbound_headers.append(name.clone(), value.clone());
        }

        for (name, value) in &route.extra_headers {
            let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!("invalid extra header '{name}': {err}"))
            })?;
            let hdr_val = HeaderValue::from_str(value).map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "invalid extra header value for '{name}': {err}"
                ))
            })?;
            outbound_headers.insert(hdr_name, hdr_val);
        }

        if let (Some(auth_name), Some(secret_val)) = (&route.auth_header_name, &secret) {
            let hdr_name = HeaderName::from_bytes(auth_name.trim().as_bytes()).map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "invalid auth_header_name '{auth_name}': {err}"
                ))
            })?;
            let full_val = format!("{}{secret_val}", route.auth_header_prefix);
            let hdr_val = HeaderValue::from_str(&full_val).map_err(|_| {
                LlmProxyError::SecretResolution(format!(
                    "resolved secret for route '{}' contains invalid HTTP header bytes",
                    route.name
                ))
            })?;
            outbound_headers.insert(hdr_name, hdr_val);
        }

        let mut req_builder = self
            .http
            .request(method, &target_url)
            .headers(outbound_headers);
        if !body_bytes.is_empty() {
            req_builder = req_builder.body(body_bytes);
        }

        let mut upstream_resp = req_builder
            .send()
            .await
            .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;

        let status = upstream_resp.status();
        let status_u16 = status.as_u16();
        let is_sse = upstream_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

        let mut resp_stripped: BTreeSet<String> = STRIPPED_RESPONSE_HEADERS
            .iter()
            .map(|h| (*h).to_string())
            .collect();
        for conn_val in upstream_resp.headers().get_all("connection") {
            if let Ok(s) = conn_val.to_str() {
                for token in s.split(',') {
                    let clean = token.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        resp_stripped.insert(clean);
                    }
                }
            }
        }

        let mut resp_builder = Response::builder()
            .status(StatusCode::from_u16(status_u16).unwrap_or(StatusCode::BAD_GATEWAY));
        if let Some(resp_headers) = resp_builder.headers_mut() {
            for (name, value) in upstream_resp.headers() {
                if resp_stripped.contains(name.as_str()) {
                    continue;
                }
                resp_headers.append(name.clone(), value.clone());
            }
        }

        let route_clone = route.clone();
        let usage_ledger = Arc::clone(&self.usage_ledger);
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        tokio::spawn(async move {
            let mut tracker = StreamUsageAccumulator::new(requested_model, is_sse);
            loop {
                match upstream_resp.chunk().await {
                    Ok(Some(chunk)) => {
                        tracker.observe_chunk(&chunk);
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                        break;
                    }
                }
            }

            let record = tracker.finish(
                &route_clone,
                session_id,
                caller_spiffe_id,
                status_u16,
                now_ms(),
            );
            usage_ledger
                .lock()
                .expect("usage ledger lock poisoned")
                .push(record.clone());
            if let Some(cb) = on_usage {
                cb(record).await;
            }
        });

        let body = Body::from_stream(ReceiverStream::new(rx));
        resp_builder
            .body(body)
            .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))
    }
}

/// Extract the optional top-level `"model"` string from a JSON LLM request body without mutating it.
#[must_use]
pub fn extract_model_from_request_body(body_bytes: &[u8]) -> Option<String> {
    if body_bytes.is_empty() {
        return None;
    }
    let parsed: Value = serde_json::from_slice(body_bytes).ok()?;
    parsed
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
const MAX_JSON_USAGE_SNIFF_BYTES: usize = 256 * 1024;

struct StreamUsageAccumulator {
    requested_model: Option<String>,
    observed_model: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    is_sse: bool,
    sse_line_buf: String,
    json_buf: Vec<u8>,
    json_truncated: bool,
}

impl StreamUsageAccumulator {
    fn new(requested_model: Option<String>, is_sse: bool) -> Self {
        Self {
            requested_model,
            observed_model: None,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            is_sse,
            sse_line_buf: String::new(),
            json_buf: Vec::new(),
            json_truncated: false,
        }
    }

    fn observe_chunk(&mut self, chunk: &[u8]) {
        if self.is_sse {
            let text = String::from_utf8_lossy(chunk);
            for segment in text.split_inclusive('\n') {
                if self.sse_line_buf.len() + segment.len() <= MAX_SSE_LINE_BYTES {
                    self.sse_line_buf.push_str(segment);
                } else {
                    self.sse_line_buf.clear();
                    continue;
                }
                if self.sse_line_buf.ends_with('\n') {
                    let line_owned = std::mem::take(&mut self.sse_line_buf);
                    let line = line_owned.trim_end_matches(['\r', '\n']);
                    if let Some(data) = line.strip_prefix("data:") {
                        self.parse_json_event(data.trim());
                    }
                }
            }
        } else if !self.json_truncated {
            if self.json_buf.len().saturating_add(chunk.len()) <= MAX_JSON_USAGE_SNIFF_BYTES {
                self.json_buf.extend_from_slice(chunk);
            } else {
                self.json_truncated = true;
                self.json_buf.clear();
            }
        }
    }

    fn parse_json_event(&mut self, raw: &str) {
        if raw.is_empty() || raw == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(raw) else {
            return;
        };
        self.apply_usage_value(&val);
    }

    fn apply_usage_value(&mut self, val: &Value) {
        if let Some(model) = val
            .get("model")
            .and_then(Value::as_str)
            .or_else(|| {
                val.get("message")
                    .and_then(|m| m.get("model"))
                    .and_then(Value::as_str)
            })
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            self.observed_model = Some(model.to_string());
        }

        // Anthropic SSE `message_start` nests `usage` under `message.usage`.
        if let Some(msg_usage) = val.get("message").and_then(|m| m.get("usage")) {
            self.ingest_usage_object(msg_usage);
        }
        // Anthropic `message_delta`, Anthropic non-streaming JSON, and OpenAI/OpenRouter responses
        // expose top-level `usage`.
        if let Some(top_usage) = val.get("usage") {
            self.ingest_usage_object(top_usage);
        }
    }

    fn ingest_usage_object(&mut self, usage: &Value) {
        if let Some(inp) = usage
            .get("input_tokens")
            .and_then(Value::as_u64)
            .or_else(|| usage.get("prompt_tokens").and_then(Value::as_u64))
        {
            self.input_tokens = self.input_tokens.max(inp);
        }
        if let Some(out) = usage
            .get("output_tokens")
            .and_then(Value::as_u64)
            .or_else(|| usage.get("completion_tokens").and_then(Value::as_u64))
        {
            self.output_tokens = self.output_tokens.max(out);
        }
        if let Some(cache) = usage
            .get("cache_read_input_tokens")
            .and_then(Value::as_u64)
            .or_else(|| {
                usage
                    .get("prompt_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
                    .and_then(Value::as_u64)
            })
            .or_else(|| {
                usage
                    .get("input_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
                    .and_then(Value::as_u64)
            })
        {
            self.cache_read_tokens = self.cache_read_tokens.max(cache);
        }
    }

    fn finish(
        mut self,
        route: &LlmUpstreamRoute,
        session_id: Option<String>,
        caller_spiffe_id: String,
        http_status: u16,
        created_at_ms: u64,
    ) -> LlmUsageRecord {
        if self.is_sse && !self.sse_line_buf.is_empty() {
            let line = self.sse_line_buf.trim_end_matches(['\r', '\n']).to_string();
            if let Some(data) = line.strip_prefix("data:") {
                self.parse_json_event(data.trim());
            }
        } else if !self.is_sse && !self.json_truncated && !self.json_buf.is_empty() {
            if let Ok(val) = serde_json::from_slice::<Value>(&self.json_buf) {
                self.apply_usage_value(&val);
            }
        }

        let resolved_model = self
            .observed_model
            .or(self.requested_model)
            .unwrap_or_else(|| "unknown".to_string());
        let estimated_cost_usd = route
            .find_model_spec(&resolved_model)
            .map(|spec| {
                spec.estimate_cost_usd(
                    self.input_tokens,
                    self.output_tokens,
                    self.cache_read_tokens,
                )
            })
            .unwrap_or(0.0);

        LlmUsageRecord {
            route_name: route.name.clone(),
            model_id: resolved_model,
            session_id,
            caller_spiffe_id,
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cache_read_tokens: self.cache_read_tokens,
            estimated_cost_usd,
            http_status,
            created_at_ms,
        }
    }
}

fn select_target_tier(
    prompt: Option<&str>,
    facet: Option<&str>,
    requested_profile: Option<&str>,
) -> (String, String) {
    if let Some(raw_profile) = requested_profile.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw_profile.to_ascii_lowercase();
        let normalized = match lower.as_str() {
            "fast" | "quick" | "light" | "haiku" => "fast".to_string(),
            "balanced" | "default" | "standard" | "sonnet" => "balanced".to_string(),
            "deep" | "heavy" | "thinking" | "opus" => "deep".to_string(),
            other => other.to_string(),
        };
        return (
            normalized.clone(),
            format!("explicit profile '{normalized}' requested"),
        );
    }

    let prompt_trimmed = prompt.unwrap_or("").trim();
    let prompt_lower = prompt_trimmed.to_ascii_lowercase();
    let facet_lower = facet.unwrap_or("").trim().to_ascii_lowercase();

    const DEEP_KEYWORDS: &[&str] = &[
        "architecture",
        "security",
        "audit",
        "refactor",
        "crypto",
        "debug",
        "deadlock",
        "vulnerability",
        "threat",
        "migration",
        "post-quantum",
        "race condition",
        "root cause",
        "distributed",
        "redesign",
    ];
    for kw in DEEP_KEYWORDS {
        if prompt_lower.contains(kw) {
            return (
                "deep".to_string(),
                format!("prompt matched deep-reasoning keyword '{kw}'"),
            );
        }
        if facet_lower.contains(kw) {
            return (
                "deep".to_string(),
                format!("session facet '{facet_lower}' matched deep-reasoning keyword '{kw}'"),
            );
        }
    }

    if prompt_trimmed.len() >= 500 {
        return (
            "deep".to_string(),
            format!(
                "long prompt ({} chars) routed to deep tier",
                prompt_trimmed.len()
            ),
        );
    }

    const FAST_KEYWORDS: &[&str] = &[
        "status",
        "summarize",
        "summary",
        "list",
        "check",
        "ping",
        "health",
        "count",
        "format",
        "rename",
    ];
    if !prompt_lower.is_empty() && prompt_trimmed.len() <= 160 {
        for kw in FAST_KEYWORDS {
            if prompt_lower.contains(kw) {
                return (
                    "fast".to_string(),
                    format!("short prompt matched fast-triage keyword '{kw}'"),
                );
            }
        }
    }
    if matches!(facet_lower.as_str(), "status" | "triage" | "ops-check") {
        return (
            "fast".to_string(),
            format!("session facet '{facet_lower}' routed to fast tier"),
        );
    }

    (
        "balanced".to_string(),
        "default balanced tier for general development turn".to_string(),
    )
}

fn default_anthropic_models() -> Vec<LlmModelSpec> {
    vec![
        LlmModelSpec {
            id: "claude-haiku-4-5".to_string(),
            tier: "fast".to_string(),
            default_thinking: Some("low".to_string()),
            max_tokens: Some(8_192),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(0.80),
            output_cost_per_mtok_usd: Some(4.00),
            cache_read_cost_per_mtok_usd: Some(0.08),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "claude-sonnet-4-5".to_string(),
            tier: "balanced".to_string(),
            default_thinking: Some("medium".to_string()),
            max_tokens: Some(16_384),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(3.00),
            output_cost_per_mtok_usd: Some(15.00),
            cache_read_cost_per_mtok_usd: Some(0.30),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "claude-opus-4-6".to_string(),
            tier: "deep".to_string(),
            default_thinking: Some("high".to_string()),
            max_tokens: Some(32_768),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(15.00),
            output_cost_per_mtok_usd: Some(75.00),
            cache_read_cost_per_mtok_usd: Some(1.50),
            budget_usd: None,
            max_requests: None,
        },
    ]
}

fn default_openrouter_models() -> Vec<LlmModelSpec> {
    vec![
        LlmModelSpec {
            id: "anthropic/claude-haiku-4.5".to_string(),
            tier: "fast".to_string(),
            default_thinking: Some("low".to_string()),
            max_tokens: Some(8_192),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(0.80),
            output_cost_per_mtok_usd: Some(4.00),
            cache_read_cost_per_mtok_usd: Some(0.08),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "anthropic/claude-sonnet-4.5".to_string(),
            tier: "balanced".to_string(),
            default_thinking: Some("medium".to_string()),
            max_tokens: Some(16_384),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(3.00),
            output_cost_per_mtok_usd: Some(15.00),
            cache_read_cost_per_mtok_usd: Some(0.30),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "anthropic/claude-opus-4.6".to_string(),
            tier: "deep".to_string(),
            default_thinking: Some("high".to_string()),
            max_tokens: Some(32_768),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(15.00),
            output_cost_per_mtok_usd: Some(75.00),
            cache_read_cost_per_mtok_usd: Some(1.50),
            budget_usd: None,
            max_requests: None,
        },
    ]
}

fn default_openai_codex_models() -> Vec<LlmModelSpec> {
    vec![
        LlmModelSpec {
            id: "gpt-5.1-codex-mini".to_string(),
            tier: "fast".to_string(),
            default_thinking: Some("low".to_string()),
            max_tokens: Some(8_192),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(1.50),
            output_cost_per_mtok_usd: Some(6.00),
            cache_read_cost_per_mtok_usd: Some(0.15),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "gpt-5.3-codex".to_string(),
            tier: "balanced".to_string(),
            default_thinking: Some("medium".to_string()),
            max_tokens: Some(16_384),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(3.00),
            output_cost_per_mtok_usd: Some(12.00),
            cache_read_cost_per_mtok_usd: Some(0.30),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "gpt-5.4".to_string(),
            tier: "deep".to_string(),
            default_thinking: Some("high".to_string()),
            max_tokens: Some(32_768),
            context_window: Some(200_000),
            input_cost_per_mtok_usd: Some(10.00),
            output_cost_per_mtok_usd: Some(40.00),
            cache_read_cost_per_mtok_usd: Some(1.00),
            budget_usd: None,
            max_requests: None,
        },
    ]
}

fn default_ollama_models() -> Vec<LlmModelSpec> {
    vec![
        LlmModelSpec {
            id: "qwen2.5-coder:7b".to_string(),
            tier: "fast".to_string(),
            default_thinking: None,
            max_tokens: Some(4_096),
            context_window: Some(32_768),
            input_cost_per_mtok_usd: Some(0.0),
            output_cost_per_mtok_usd: Some(0.0),
            cache_read_cost_per_mtok_usd: Some(0.0),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "qwen2.5-coder:32b".to_string(),
            tier: "balanced".to_string(),
            default_thinking: None,
            max_tokens: Some(8_192),
            context_window: Some(65_536),
            input_cost_per_mtok_usd: Some(0.0),
            output_cost_per_mtok_usd: Some(0.0),
            cache_read_cost_per_mtok_usd: Some(0.0),
            budget_usd: None,
            max_requests: None,
        },
        LlmModelSpec {
            id: "deepseek-r1:70b".to_string(),
            tier: "deep".to_string(),
            default_thinking: Some("high".to_string()),
            max_tokens: Some(16_384),
            context_window: Some(65_536),
            input_cost_per_mtok_usd: Some(0.0),
            output_cost_per_mtok_usd: Some(0.0),
            cache_read_cost_per_mtok_usd: Some(0.0),
            budget_usd: None,
            max_requests: None,
        },
    ]
}

fn non_empty_lookup<F>(lookup: &F, name: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(name)
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
}

struct RouteBudgetEnv {
    budget_usd: Option<f64>,
    max_requests: Option<u64>,
    window_secs: Option<u64>,
}

fn parse_route_budget_env<F>(lookup: &F, env_prefix: &str) -> Result<RouteBudgetEnv, LlmProxyError>
where
    F: Fn(&str) -> Option<String>,
{
    let budget_key = format!("{env_prefix}_BUDGET_USD");
    let budget_usd = match non_empty_lookup(lookup, &budget_key) {
        Some(raw) => {
            let parsed = raw.parse::<f64>().map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "{budget_key}='{raw}' is not a valid float: {err}"
                ))
            })?;
            Some(parsed)
        }
        None => None,
    };

    let req_key = format!("{env_prefix}_MAX_REQUESTS");
    let max_requests = match non_empty_lookup(lookup, &req_key) {
        Some(raw) => {
            let parsed = raw.parse::<u64>().map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "{req_key}='{raw}' is not a valid u64: {err}"
                ))
            })?;
            Some(parsed)
        }
        None => None,
    };

    let window_key = format!("{env_prefix}_WINDOW_SECS");
    let window_secs = match non_empty_lookup(lookup, &window_key) {
        Some(raw) => {
            let parsed = raw.parse::<u64>().map_err(|err| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "{window_key}='{raw}' is not a valid u64: {err}"
                ))
            })?;
            Some(parsed)
        }
        None => None,
    };

    Ok(RouteBudgetEnv {
        budget_usd,
        max_requests,
        window_secs,
    })
}

/// Load declarative LLM gateway routes from `VAKHTA_LLM_ROUTES_JSON` and provider shorthand
/// environment variables (`VAKHTA_LLM_ANTHROPIC_*`, `VAKHTA_LLM_OPENROUTER_*`,
/// `VAKHTA_LLM_OPENAI_CODEX_*`, `VAKHTA_LLM_OLLAMA_BASE_URL`).
pub fn load_llm_routes_from_env() -> Result<Vec<LlmUpstreamRoute>, LlmProxyError> {
    load_llm_routes_from_lookup(|key| env::var(key).ok())
}

/// Testable helper that loads LLM gateway routes using a caller-supplied environment lookup.
pub fn load_llm_routes_from_lookup<F>(lookup: F) -> Result<Vec<LlmUpstreamRoute>, LlmProxyError>
where
    F: Fn(&str) -> Option<String>,
{
    let mut routes: Vec<LlmUpstreamRoute> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(raw_json) = non_empty_lookup(&lookup, "VAKHTA_LLM_ROUTES_JSON") {
        let parsed: Vec<LlmUpstreamRoute> = serde_json::from_str(&raw_json).map_err(|err| {
            LlmProxyError::InvalidRouteConfig(format!(
                "failed to parse VAKHTA_LLM_ROUTES_JSON: {err}"
            ))
        })?;
        for route in parsed {
            route.validate()?;
            if !seen.insert(route.name.clone()) {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "duplicate route '{}' in VAKHTA_LLM_ROUTES_JSON",
                    route.name
                )));
            }
            routes.push(route);
        }
    }

    if !seen.contains("anthropic") {
        let anthropic_auth = if let Some(path) =
            non_empty_lookup(&lookup, "VAKHTA_LLM_ANTHROPIC_API_KEY_FILE")
        {
            Some((
                SecretSource::File(PathBuf::from(path)),
                "x-api-key".to_string(),
                String::new(),
            ))
        } else if non_empty_lookup(&lookup, "VAKHTA_LLM_ANTHROPIC_API_KEY").is_some() {
            Some((
                SecretSource::Env("VAKHTA_LLM_ANTHROPIC_API_KEY".to_string()),
                "x-api-key".to_string(),
                String::new(),
            ))
        } else if let Some(path) = non_empty_lookup(&lookup, "VAKHTA_LLM_ANTHROPIC_AUTH_TOKEN_FILE")
        {
            Some((
                SecretSource::File(PathBuf::from(path)),
                "authorization".to_string(),
                "Bearer ".to_string(),
            ))
        } else if non_empty_lookup(&lookup, "VAKHTA_LLM_ANTHROPIC_AUTH_TOKEN").is_some() {
            Some((
                SecretSource::Env("VAKHTA_LLM_ANTHROPIC_AUTH_TOKEN".to_string()),
                "authorization".to_string(),
                "Bearer ".to_string(),
            ))
        } else {
            None
        };

        if let Some((secret, auth_hdr, auth_prefix)) = anthropic_auth {
            let budget = parse_route_budget_env(&lookup, "VAKHTA_LLM_ANTHROPIC")?;
            let route = LlmUpstreamRoute {
                name: "anthropic".to_string(),
                upstream_base_url: non_empty_lookup(&lookup, "VAKHTA_LLM_ANTHROPIC_BASE_URL")
                    .unwrap_or_else(|| "https://api.anthropic.com".to_string()),
                protocol: "anthropic".to_string(),
                base_url_env: "PSI_ANTHROPIC_BASE_URL".to_string(),
                api_key_env: Some("ANTHROPIC_API_KEY".to_string()),
                model_env: Some("PSI_ANTHROPIC_MODEL".to_string()),
                auth_header_name: Some(auth_hdr),
                auth_header_prefix: auth_prefix,
                strip_client_headers: Vec::new(),
                extra_headers: BTreeMap::new(),
                allowed_path_prefixes: vec!["/v1/".to_string()],
                models: default_anthropic_models(),
                budget_usd: budget.budget_usd,
                max_requests: budget.max_requests,
                window_secs: budget.window_secs,
                secret,
            };
            route.validate()?;
            seen.insert(route.name.clone());
            routes.push(route);
        }
    }

    if !seen.contains("openrouter") {
        let openrouter_secret =
            if let Some(path) = non_empty_lookup(&lookup, "VAKHTA_LLM_OPENROUTER_API_KEY_FILE") {
                Some(SecretSource::File(PathBuf::from(path)))
            } else if non_empty_lookup(&lookup, "VAKHTA_LLM_OPENROUTER_API_KEY").is_some() {
                Some(SecretSource::Env(
                    "VAKHTA_LLM_OPENROUTER_API_KEY".to_string(),
                ))
            } else {
                None
            };

        if let Some(secret) = openrouter_secret {
            let budget = parse_route_budget_env(&lookup, "VAKHTA_LLM_OPENROUTER")?;
            let route = LlmUpstreamRoute {
                name: "openrouter".to_string(),
                upstream_base_url: non_empty_lookup(&lookup, "VAKHTA_LLM_OPENROUTER_BASE_URL")
                    .unwrap_or_else(|| "https://openrouter.ai/api/v1".to_string()),
                protocol: "openai-compat".to_string(),
                base_url_env: "PSI_OPENROUTER_BASE_URL".to_string(),
                api_key_env: Some("OPENROUTER_API_KEY".to_string()),
                model_env: Some("PSI_OPENROUTER_MODEL".to_string()),
                auth_header_name: Some("authorization".to_string()),
                auth_header_prefix: "Bearer ".to_string(),
                strip_client_headers: Vec::new(),
                extra_headers: BTreeMap::new(),
                allowed_path_prefixes: vec![
                    "/chat/".to_string(),
                    "/models".to_string(),
                    "/responses".to_string(),
                ],
                models: default_openrouter_models(),
                budget_usd: budget.budget_usd,
                max_requests: budget.max_requests,
                window_secs: budget.window_secs,
                secret,
            };
            route.validate()?;
            seen.insert(route.name.clone());
            routes.push(route);
        }
    }

    if !seen.contains("openai-codex") {
        let codex_secret =
            if let Some(path) = non_empty_lookup(&lookup, "VAKHTA_LLM_OPENAI_CODEX_TOKEN_FILE") {
                Some(SecretSource::File(PathBuf::from(path)))
            } else if non_empty_lookup(&lookup, "VAKHTA_LLM_OPENAI_CODEX_TOKEN").is_some() {
                Some(SecretSource::Env(
                    "VAKHTA_LLM_OPENAI_CODEX_TOKEN".to_string(),
                ))
            } else {
                None
            };

        if let Some(secret) = codex_secret {
            let budget = parse_route_budget_env(&lookup, "VAKHTA_LLM_OPENAI_CODEX")?;
            let route = LlmUpstreamRoute {
                name: "openai-codex".to_string(),
                upstream_base_url: non_empty_lookup(&lookup, "VAKHTA_LLM_OPENAI_CODEX_BASE_URL")
                    .unwrap_or_else(|| "https://chatgpt.com/backend-api".to_string()),
                protocol: "openai-codex".to_string(),
                base_url_env: "PSI_OPENAI_CODEX_BASE_URL".to_string(),
                api_key_env: None,
                model_env: Some("PSI_OPENAI_CODEX_MODEL".to_string()),
                auth_header_name: Some("authorization".to_string()),
                auth_header_prefix: "Bearer ".to_string(),
                strip_client_headers: Vec::new(),
                extra_headers: BTreeMap::new(),
                allowed_path_prefixes: vec!["/codex/".to_string()],
                models: default_openai_codex_models(),
                budget_usd: budget.budget_usd,
                max_requests: budget.max_requests,
                window_secs: budget.window_secs,
                secret,
            };
            route.validate()?;
            seen.insert(route.name.clone());
            routes.push(route);
        }
    }

    if !seen.contains("ollama") {
        if let Some(base_url) = non_empty_lookup(&lookup, "VAKHTA_LLM_OLLAMA_BASE_URL") {
            let budget = parse_route_budget_env(&lookup, "VAKHTA_LLM_OLLAMA")?;
            let route = LlmUpstreamRoute {
                name: "ollama".to_string(),
                upstream_base_url: base_url,
                protocol: "ollama".to_string(),
                base_url_env: "PSI_OLLAMA_BASE_URL".to_string(),
                api_key_env: None,
                model_env: Some("PSI_OLLAMA_MODEL".to_string()),
                auth_header_name: None,
                auth_header_prefix: String::new(),
                strip_client_headers: Vec::new(),
                extra_headers: BTreeMap::new(),
                allowed_path_prefixes: vec!["/api/".to_string(), "/v1/".to_string()],
                models: default_ollama_models(),
                budget_usd: budget.budget_usd,
                max_requests: budget.max_requests,
                window_secs: budget.window_secs,
                secret: SecretSource::None,
            };
            route.validate()?;
            routes.push(route);
        }
    }

    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_and_join_url_blocks_traversal_and_enforces_prefixes() {
        let prefixes = vec!["/v1/".to_string(), "/models".to_string()];

        assert_eq!(
            LlmProxyRegistry::validate_and_join_url(
                "https://api.anthropic.com/",
                "v1/messages",
                Some("beta=true"),
                &prefixes
            )
            .expect("valid v1 path"),
            "https://api.anthropic.com/v1/messages?beta=true"
        );
        assert_eq!(
            LlmProxyRegistry::validate_and_join_url(
                "https://openrouter.ai/api/v1",
                "models",
                None,
                &prefixes
            )
            .expect("valid exact prefix"),
            "https://openrouter.ai/api/v1/models"
        );

        assert!(matches!(
            LlmProxyRegistry::validate_and_join_url(
                "https://api.anthropic.com",
                "v1/../admin",
                None,
                &prefixes
            ),
            Err(LlmProxyError::InvalidPath(_))
        ));
        assert!(matches!(
            LlmProxyRegistry::validate_and_join_url(
                "https://api.anthropic.com",
                "v1/%2e%2e/admin",
                None,
                &prefixes
            ),
            Err(LlmProxyError::InvalidPath(_))
        ));
        assert!(matches!(
            LlmProxyRegistry::validate_and_join_url(
                "https://api.anthropic.com",
                "https://evil.example/v1/messages",
                None,
                &prefixes
            ),
            Err(LlmProxyError::InvalidPath(_))
        ));
        assert!(matches!(
            LlmProxyRegistry::validate_and_join_url(
                "https://api.anthropic.com",
                "v1/messages@evil.example",
                None,
                &prefixes
            ),
            Err(LlmProxyError::InvalidPath(_))
        ));
        assert!(matches!(
            LlmProxyRegistry::validate_and_join_url(
                "https://api.anthropic.com",
                "v2/messages",
                None,
                &prefixes
            ),
            Err(LlmProxyError::DisallowedPath { .. })
        ));
        assert!(matches!(
            LlmProxyRegistry::validate_and_join_url(
                "https://api.anthropic.com",
                "models-evil",
                None,
                &prefixes
            ),
            Err(LlmProxyError::DisallowedPath { .. })
        ));
    }

    #[test]
    fn loads_shorthand_and_custom_json_routes() {
        let mut env_map = HashMap::new();
        env_map.insert(
            "VAKHTA_LLM_ANTHROPIC_API_KEY".to_string(),
            "sk-ant-test".to_string(),
        );
        env_map.insert(
            "VAKHTA_LLM_OLLAMA_BASE_URL".to_string(),
            "http://127.0.0.1:11434".to_string(),
        );
        env_map.insert(
            "VAKHTA_LLM_ROUTES_JSON".to_string(),
            serde_json::json!([
                {
                    "name": "custom-vllm",
                    "upstream_base_url": "http://10.77.0.50:8000",
                    "protocol": "openai-compat",
                    "base_url_env": "PSI_CUSTOM_BASE_URL",
                    "api_key_env": "CUSTOM_API_KEY",
                    "model_env": "PSI_CUSTOM_MODEL",
                    "auth_header_name": "authorization",
                    "auth_header_prefix": "Bearer ",
                    "allowed_path_prefixes": ["/v1/"],
                    "models": [
                        { "id": "llama-3.3-70b", "tier": "balanced", "max_tokens": 8192 }
                    ],
                    "secret": {
                        "openbao_kv": {
                            "mount": "secret",
                            "path": "llm/vllm",
                            "field": "token"
                        }
                    }
                }
            ])
            .to_string(),
        );

        let routes = load_llm_routes_from_lookup(|k| env_map.get(k).cloned())
            .expect("load routes from lookup");
        assert_eq!(routes.len(), 3);
        let names: BTreeSet<String> = routes.iter().map(|r| r.name.clone()).collect();
        assert!(names.contains("anthropic"));
        assert!(names.contains("ollama"));
        assert!(names.contains("custom-vllm"));
    }

    #[test]
    fn secret_source_debug_redacts_literal() {
        let src = SecretSource::Literal("super-secret-token-123".to_string());
        let formatted = format!("{src:?}");
        assert!(!formatted.contains("super-secret-token-123"));
        assert!(formatted.contains("redacted"));
    }

    #[test]
    fn recommends_models_deterministically_by_prompt_facet_and_profile() {
        let routes = load_llm_routes_from_lookup(|k| {
            (k == "VAKHTA_LLM_ANTHROPIC_API_KEY").then(|| "sk-test".to_string())
        })
        .expect("anthropic route");
        let registry = LlmProxyRegistry::new(routes).expect("registry");

        let fast = registry
            .recommend_model(Some("check cluster status"), None, None)
            .expect("fast recommendation");
        assert_eq!(fast.tier, "fast");
        assert_eq!(fast.model, "claude-haiku-4-5");
        assert_eq!(fast.route, "anthropic");

        let balanced = registry
            .recommend_model(
                Some("add a pagination helper to the session table"),
                None,
                None,
            )
            .expect("balanced recommendation");
        assert_eq!(balanced.tier, "balanced");
        assert_eq!(balanced.model, "claude-sonnet-4-5");

        let deep = registry
            .recommend_model(
                Some("audit the post-quantum mTLS crypto handshake"),
                None,
                None,
            )
            .expect("deep recommendation");
        assert_eq!(deep.tier, "deep");
        assert_eq!(deep.model, "claude-opus-4-6");

        let explicit = registry
            .recommend_model(Some("check status"), None, Some("deep"))
            .expect("explicit deep override");
        assert_eq!(explicit.tier, "deep");
        assert_eq!(explicit.model, "claude-opus-4-6");
        assert_eq!(
            explicit.available_models,
            vec![
                "claude-haiku-4-5".to_string(),
                "claude-sonnet-4-5".to_string(),
                "claude-opus-4-6".to_string(),
            ]
        );
    }
}
