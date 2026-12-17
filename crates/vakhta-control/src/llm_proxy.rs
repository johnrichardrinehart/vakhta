use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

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
use vakhta_core::util::sha256_hex;
use vakhta_storage::pg::{
    LlmCredentialRecord, LlmCredentialUsageAggregate, LlmProviderModelRecord, LlmProviderRecord,
    LlmUsageAggregate, LlmUsageRecord, PgProjectionStore,
};

use crate::llm_plugins::{
    LlmPluginRegistry, LlmProviderPlugin, OAuthStartSpec, ProviderPluginMetadata,
    extract_openai_codex_account_id,
};

/// Default TCP/TLS connect timeout for upstream LLM requests (no overall timeout so long SSE
/// streams are never terminated mid-turn).
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default staleness TTL (30 minutes) before background model discovery re-probes an upstream
/// provider's model catalog. Tracked in PostgreSQL `llm_provider_models.discovered_at_ms` so
/// multiple `vakhtad` replicas share one refresh cadence without spamming upstream APIs.
pub const DEFAULT_MODEL_REFRESH_TTL_MS: u64 = 30 * 60 * 1000;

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

/// Errors returned by dynamic LLM gateway configuration, login, validation, and proxying.
#[derive(Debug, Error)]
pub enum LlmProxyError {
    #[error("invalid LLM route configuration: {0}")]
    InvalidRouteConfig(String),
    #[error("unknown LLM provider plugin: {0}")]
    UnknownPlugin(String),
    #[error("unknown LLM route or provider: {0}")]
    RouteNotFound(String),
    #[error("unknown LLM credential '{credential}' for provider '{provider}'")]
    CredentialNotFound {
        provider: String,
        credential: String,
    },
    #[error("invalid LLM proxy path: {0}")]
    InvalidPath(String),
    #[error("path '{path}' is not permitted for LLM route '{route}'")]
    DisallowedPath { route: String, path: String },
    #[error("model '{model}' is not enabled for LLM provider '{route}'")]
    ModelNotAllowed { route: String, model: String },
    #[error("failed to resolve upstream credential: {0}")]
    SecretResolution(String),
    #[error("LLM budget exceeded for route '{route}'{model_suffix}: {reason}", model_suffix = model.as_deref().map(|m| format!(" model '{m}'")).unwrap_or_default())]
    BudgetExceeded {
        route: String,
        model: Option<String>,
        reason: String,
    },
    #[error("no eligible credentials available for LLM provider '{route}': {reason}")]
    NoEligibleCredentials { route: String, reason: String },
    #[error("storage error: {0}")]
    Storage(String),
    #[error("upstream LLM request failed: {0}")]
    UpstreamHttp(String),
}

/// Optional OpenBao KV v2 reference stored instead of an inline secret value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenBaoKvRef {
    pub mount: String,
    pub path: String,
    pub field: String,
}

/// Model metadata advertised by a provider for runner discovery, pricing, and budgets.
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

    fn from_record(rec: &LlmProviderModelRecord) -> Self {
        Self {
            id: rec.model_id.clone(),
            tier: rec.tier.clone(),
            default_thinking: rec.default_thinking.clone(),
            max_tokens: rec.max_tokens,
            context_window: rec.context_window,
            input_cost_per_mtok_usd: rec.input_cost_per_mtok_usd,
            output_cost_per_mtok_usd: rec.output_cost_per_mtok_usd,
            cache_read_cost_per_mtok_usd: rec.cache_read_cost_per_mtok_usd,
            budget_usd: rec.budget_usd,
            max_requests: rec.max_requests,
        }
    }

    fn to_record(
        &self,
        provider_name: &str,
        enabled: bool,
        discovered_at_ms: u64,
    ) -> LlmProviderModelRecord {
        LlmProviderModelRecord {
            provider_name: provider_name.to_string(),
            model_id: self.id.clone(),
            tier: self.tier.clone(),
            enabled,
            default_thinking: self.default_thinking.clone(),
            max_tokens: self.max_tokens,
            context_window: self.context_window,
            input_cost_per_mtok_usd: self.input_cost_per_mtok_usd,
            output_cost_per_mtok_usd: self.output_cost_per_mtok_usd,
            cache_read_cost_per_mtok_usd: self.cache_read_cost_per_mtok_usd,
            budget_usd: self.budget_usd,
            max_requests: self.max_requests,
            discovered_at_ms,
        }
    }
}

/// Public, secret-free route metadata returned by `GET /v1/llm/routes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicLlmRouteView {
    pub name: String,
    pub plugin_kind: String,
    pub protocol: String,
    pub base_url_env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_env: Option<String>,
    pub model_selection_mode: String,
    pub active_credentials: usize,
    #[serde(default)]
    pub models: Vec<LlmModelSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
}

/// Billing ownership and collaborative split attribution passed into `LlmGateway::proxy_request_with_billing`.
#[derive(Debug, Clone, Default)]
pub struct LlmBillingScope {
    /// Ordered credential owner SPIFFE IDs eligible for this request (first entry is preferred
    /// when executing deficit-weighted fractional splits). Empty disables owner filtering for
    /// legacy unscoped requests.
    pub eligible_owners: Vec<String>,
    /// Allow `scope == "org"` shared pool credentials as fallback when personal credentials are
    /// absent or exhausted.
    pub allow_org_pool: bool,
    /// Optional human SPIFFE ID that invoked this turn (e.g., collaborator steering a session).
    pub actor_spiffe_id: Option<String>,
    /// Optional active collaborative share ID governing billing for this turn.
    pub split_agreement_id: Option<String>,
    /// Optional JSON allocation map `{ "<spiffe_id>": pct }` recorded in `llm_usage_ledger`.
    pub split_allocations_json: Option<Value>,
}

/// Public, secret-free credential account view returned by login and credential endpoints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicCredentialView {
    pub id: String,
    pub provider_name: String,
    pub label: String,
    pub auth_kind: String,
    #[serde(default)]
    pub owner_spiffe_id: String,
    #[serde(default)]
    pub scope: String,
    pub priority: i32,
    pub enabled: bool,
    pub has_secret: bool,
    #[serde(default)]
    pub has_refresh_token: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openbao_ref: Option<OpenBaoKvRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
    pub cooldown_until_ms: u64,
    pub in_cooldown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_ms: Option<u64>,
    pub spent_usd: f64,
    pub requests: u64,
    pub exhausted: bool,
}

/// Public summary of a configured provider returned by `GET /v1/llm/providers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderSummaryView {
    pub name: String,
    pub plugin_kind: String,
    pub protocol: String,
    pub upstream_base_url: String,
    pub enabled: bool,
    pub model_selection_mode: String,
    pub credential_count: usize,
    pub active_credential_count: usize,
    pub total_models: usize,
    pub enabled_models: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
}

/// Combined catalog of registered provider plugins and configured dynamic provider instances.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmProvidersCatalog {
    pub plugins: Vec<ProviderPluginMetadata>,
    pub providers: Vec<ProviderSummaryView>,
}

/// Public model row returned by `GET /v1/llm/providers/{name}/models`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicProviderModelView {
    pub id: String,
    pub tier: String,
    pub enabled: bool,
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

/// Request payload for `POST /v1/llm/providers/{name}/login`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct LoginProviderReq {
    #[serde(default)]
    pub plugin_kind: Option<String>,
    #[serde(default)]
    pub upstream_base_url: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub auth_kind: Option<String>,
    /// Owner SPIFFE identity stamped server-side from the authenticated caller.
    #[serde(skip_deserializing, default)]
    pub owner_spiffe_id: Option<String>,
    /// Credential visibility/billing scope: `"personal"` (default), `"team"`, or `"org"`.
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub oauth_code: Option<String>,
    #[serde(default)]
    pub oauth_code_verifier: Option<String>,
    #[serde(default)]
    pub oauth_state: Option<String>,
    #[serde(default)]
    pub oauth_token_url_override: Option<String>,
    #[serde(default)]
    pub openbao_kv: Option<OpenBaoKvRef>,
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub provider_extra_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub window_secs: Option<u64>,
    #[serde(default)]
    pub credential_budget_usd: Option<f64>,
    #[serde(default)]
    pub credential_max_requests: Option<u64>,
    #[serde(default)]
    pub credential_window_secs: Option<u64>,
    #[serde(default)]
    pub discover_models: Option<bool>,
    #[serde(default)]
    pub model_selection_mode: Option<String>,
    #[serde(default)]
    pub selected_models: Option<Vec<String>>,
}

/// Response returned by `POST /v1/llm/providers/{name}/login`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginProviderResp {
    pub provider: ProviderSummaryView,
    pub credential: PublicCredentialView,
    #[serde(default)]
    pub deduplicated: bool,
    pub models: Vec<PublicProviderModelView>,
    pub discovery_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_warning: Option<String>,
}

/// Request payload for `PUT /v1/llm/providers/{name}/models`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct UpdateProviderModelsReq {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub selected_models: Option<Vec<String>>,
    #[serde(default)]
    pub model_budgets: Vec<ModelBudgetPatch>,
}

/// Optional per-model budget or pricing override.
#[derive(Debug, Clone, Deserialize)]
pub struct ModelBudgetPatch {
    pub model_id: String,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub output_cost_per_mtok_usd: Option<f64>,
}

/// Request payload for `PATCH /v1/llm/providers/{name}/budget`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct UpdateProviderBudgetReq {
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub window_secs: Option<u64>,
    #[serde(default)]
    pub clear_budget: bool,
}

/// Request payload for `PATCH /v1/llm/providers/{name}/credentials/{id}`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct UpdateCredentialReq {
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub window_secs: Option<u64>,
    #[serde(default)]
    pub clear_cooldown: bool,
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
    pub enabled: bool,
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

/// Per-provider route budget, credential accounts, and model status reported by `GET /v1/llm/budgets`.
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
    #[serde(default)]
    pub credentials: Vec<PublicCredentialView>,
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

#[derive(Default)]
struct InMemoryLlmStore {
    providers: BTreeMap<String, LlmProviderRecord>,
    credentials: BTreeMap<String, LlmCredentialRecord>,
    models: BTreeMap<(String, String), LlmProviderModelRecord>,
    usage: Vec<LlmUsageRecord>,
}

struct LoadedProvider {
    record: LlmProviderRecord,
    plugin: Arc<dyn LlmProviderPlugin>,
    credentials: Vec<LlmCredentialRecord>,
    models: Vec<LlmProviderModelRecord>,
}

/// Fully dynamic, plugin-backed LLM gateway backed directly by fresh PostgreSQL queries
/// (with an in-memory fallback store used only in unit tests without PostgreSQL).
pub struct LlmGateway {
    plugins: LlmPluginRegistry,
    pg: Option<PgProjectionStore>,
    memory: Arc<RwLock<InMemoryLlmStore>>,
    http: Client,
    openbao_addr: Option<String>,
    openbao_token: Option<String>,
    openbao_http: Client,
    oauth_token_url_override: Option<String>,
}

impl fmt::Debug for LlmGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmGateway")
            .field("plugins", &self.plugins)
            .field("pg_backed", &self.pg.is_some())
            .field("openbao_configured", &self.openbao_addr.is_some())
            .finish()
    }
}

impl LlmGateway {
    /// Create a dynamic LLM gateway with all built-in provider plugins.
    pub fn new(
        pg: Option<PgProjectionStore>,
        openbao_addr: Option<String>,
        openbao_token: Option<String>,
    ) -> Result<Self, LlmProxyError> {
        Self::with_plugins(
            LlmPluginRegistry::with_builtins(),
            pg,
            openbao_addr,
            openbao_token,
        )
    }

    /// Create a dynamic LLM gateway with a custom provider plugin registry.
    pub fn with_plugins(
        plugins: LlmPluginRegistry,
        pg: Option<PgProjectionStore>,
        openbao_addr: Option<String>,
        openbao_token: Option<String>,
    ) -> Result<Self, LlmProxyError> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(DEFAULT_UPSTREAM_CONNECT_TIMEOUT)
            .read_timeout(Duration::from_secs(120))
            .build()
            .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;
        let openbao_http = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(10))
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
            plugins,
            pg,
            memory: Arc::new(RwLock::new(InMemoryLlmStore::default())),
            http,
            openbao_addr,
            openbao_token,
            openbao_http,
            oauth_token_url_override: None,
        })
    }

    /// Override the OAuth token exchange/refresh endpoint (used by integration tests).
    #[must_use]
    pub fn with_oauth_token_url_override(mut self, url: impl Into<String>) -> Self {
        let trimmed = url.into().trim().to_string();
        if !trimmed.is_empty() {
            self.oauth_token_url_override = Some(trimmed);
        }
        self
    }

    /// Access the registered provider plugins.
    #[must_use]
    pub fn plugins(&self) -> &LlmPluginRegistry {
        &self.plugins
    }

    // ---- Fresh storage accessors (PG first, in-memory fallback when PG is None) ----

    fn source_label(&self) -> &'static str {
        if self.pg.is_some() {
            "postgres"
        } else {
            "memory"
        }
    }

    async fn db_get_provider(
        &self,
        name: &str,
    ) -> Result<Option<LlmProviderRecord>, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .get_llm_provider(name)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        Ok(self
            .memory
            .read()
            .expect("llm store poisoned")
            .providers
            .get(name)
            .cloned())
    }

    async fn db_list_providers(&self) -> Result<Vec<LlmProviderRecord>, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .list_llm_providers()
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        Ok(self
            .memory
            .read()
            .expect("llm store poisoned")
            .providers
            .values()
            .cloned()
            .collect())
    }

    async fn db_upsert_provider(&self, rec: &LlmProviderRecord) -> Result<(), LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .upsert_llm_provider(rec)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        self.memory
            .write()
            .expect("llm store poisoned")
            .providers
            .insert(rec.name.clone(), rec.clone());
        Ok(())
    }

    async fn db_delete_provider(&self, name: &str) -> Result<bool, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .delete_llm_provider(name)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let mut guard = self.memory.write().expect("llm store poisoned");
        let existed = guard.providers.remove(name).is_some();
        guard.credentials.retain(|_, c| c.provider_name != name);
        guard.models.retain(|(p, _), _| p != name);
        Ok(existed)
    }

    async fn db_list_credentials(
        &self,
        provider_name: Option<&str>,
    ) -> Result<Vec<LlmCredentialRecord>, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .list_llm_credentials(provider_name)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let guard = self.memory.read().expect("llm store poisoned");
        let mut out: Vec<LlmCredentialRecord> = guard
            .credentials
            .values()
            .filter(|c| provider_name.is_none_or(|p| c.provider_name == p))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.provider_name
                .cmp(&b.provider_name)
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    async fn db_upsert_credential(&self, rec: &LlmCredentialRecord) -> Result<(), LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .upsert_llm_credential(rec)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let mut guard = self.memory.write().expect("llm store poisoned");
        let existing = guard
            .credentials
            .values()
            .find(|c| {
                c.owner_spiffe_id == rec.owner_spiffe_id
                    && c.provider_name == rec.provider_name
                    && c.label == rec.label
            })
            .cloned();
        if let Some(old) = existing {
            let mut merged = rec.clone();
            merged.id = old.id.clone();
            if merged.secret_value.is_none() {
                merged.secret_value = old.secret_value;
            }
            if merged.refresh_token.is_none() {
                merged.refresh_token = old.refresh_token;
            }
            if merged.expires_at_ms.is_none() {
                merged.expires_at_ms = old.expires_at_ms;
            }
            if merged.account_fingerprint.is_none() {
                merged.account_fingerprint = old.account_fingerprint;
            }
            guard.credentials.insert(old.id, merged);
        } else {
            guard.credentials.insert(rec.id.clone(), rec.clone());
        }
        Ok(())
    }

    async fn db_update_credential_oauth_tokens(
        &self,
        cred_id: &str,
        access_token: &str,
        refresh_token: &str,
        expires_at_ms: u64,
        updated_at_ms: u64,
    ) -> Result<(), LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .update_llm_credential_oauth_tokens(
                    cred_id,
                    access_token,
                    refresh_token,
                    expires_at_ms,
                    updated_at_ms,
                )
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        if let Some(cred) = self
            .memory
            .write()
            .expect("llm store poisoned")
            .credentials
            .get_mut(cred_id)
        {
            cred.secret_value = Some(access_token.to_string());
            cred.refresh_token = Some(refresh_token.to_string());
            cred.expires_at_ms = Some(expires_at_ms);
            cred.cooldown_until_ms = 0;
            cred.last_error = None;
            cred.updated_at_ms = updated_at_ms;
        }
        Ok(())
    }

    async fn db_delete_credential(
        &self,
        provider_name: &str,
        id_or_label: &str,
    ) -> Result<bool, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .delete_llm_credential(provider_name, id_or_label)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let mut guard = self.memory.write().expect("llm store poisoned");
        let before = guard.credentials.len();
        guard.credentials.retain(|_, c| {
            !(c.provider_name == provider_name && (c.id == id_or_label || c.label == id_or_label))
        });
        Ok(guard.credentials.len() < before)
    }

    async fn db_update_credential_health(
        &self,
        cred_id: &str,
        cooldown_until_ms: u64,
        last_error: Option<&str>,
        last_used_at_ms: Option<u64>,
        updated_at_ms: u64,
    ) -> Result<(), LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .update_llm_credential_health(
                    cred_id,
                    cooldown_until_ms,
                    last_error,
                    last_used_at_ms,
                    updated_at_ms,
                )
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        if let Some(cred) = self
            .memory
            .write()
            .expect("llm store poisoned")
            .credentials
            .get_mut(cred_id)
        {
            cred.cooldown_until_ms = cooldown_until_ms;
            cred.last_error = last_error.map(str::to_string);
            if let Some(ts) = last_used_at_ms {
                cred.last_used_at_ms = Some(ts);
            }
            cred.updated_at_ms = updated_at_ms;
        }
        Ok(())
    }

    async fn db_upsert_models(
        &self,
        models: &[LlmProviderModelRecord],
        overwrite_flags: bool,
    ) -> Result<(), LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .upsert_llm_provider_models(models, overwrite_flags)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let mut guard = self.memory.write().expect("llm store poisoned");
        for m in models {
            let key = (m.provider_name.clone(), m.model_id.clone());
            if let Some(old) = guard.models.get(&key).cloned() {
                let mut merged = m.clone();
                if !overwrite_flags {
                    merged.enabled = old.enabled;
                    merged.budget_usd = old.budget_usd;
                    merged.max_requests = old.max_requests;
                }
                if merged.default_thinking.is_none() {
                    merged.default_thinking = old.default_thinking;
                }
                if merged.max_tokens.is_none() {
                    merged.max_tokens = old.max_tokens;
                }
                if merged.context_window.is_none() {
                    merged.context_window = old.context_window;
                }
                if merged.input_cost_per_mtok_usd.is_none() {
                    merged.input_cost_per_mtok_usd = old.input_cost_per_mtok_usd;
                }
                if merged.output_cost_per_mtok_usd.is_none() {
                    merged.output_cost_per_mtok_usd = old.output_cost_per_mtok_usd;
                }
                if merged.cache_read_cost_per_mtok_usd.is_none() {
                    merged.cache_read_cost_per_mtok_usd = old.cache_read_cost_per_mtok_usd;
                }
                guard.models.insert(key, merged);
            } else {
                guard.models.insert(key, m.clone());
            }
        }
        Ok(())
    }

    async fn db_list_models(
        &self,
        provider_name: Option<&str>,
    ) -> Result<Vec<LlmProviderModelRecord>, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .list_llm_provider_models(provider_name)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        Ok(self
            .memory
            .read()
            .expect("llm store poisoned")
            .models
            .values()
            .filter(|m| provider_name.is_none_or(|p| m.provider_name == p))
            .cloned()
            .collect())
    }

    async fn db_set_model_selection(
        &self,
        provider_name: &str,
        mode: &str,
        selected_model_ids: Option<&[String]>,
        updated_at_ms: u64,
    ) -> Result<(), LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .set_llm_provider_model_selection(
                    provider_name,
                    mode,
                    selected_model_ids,
                    updated_at_ms,
                )
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let mut guard = self.memory.write().expect("llm store poisoned");
        if let Some(p) = guard.providers.get_mut(provider_name) {
            p.model_selection_mode = mode.to_string();
            p.updated_at_ms = updated_at_ms;
        }
        if mode == "all" {
            for ((p, _), m) in guard.models.iter_mut() {
                if p == provider_name {
                    m.enabled = true;
                }
            }
        } else if let Some(ids) = selected_model_ids {
            let selected: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
            for ((p, mid), m) in guard.models.iter_mut() {
                if p == provider_name {
                    m.enabled = selected.contains(mid.as_str());
                }
            }
            for id in ids {
                let key = (provider_name.to_string(), id.clone());
                guard
                    .models
                    .entry(key)
                    .or_insert_with(|| LlmProviderModelRecord {
                        provider_name: provider_name.to_string(),
                        model_id: id.clone(),
                        tier: "balanced".to_string(),
                        enabled: true,
                        default_thinking: None,
                        max_tokens: None,
                        context_window: None,
                        input_cost_per_mtok_usd: None,
                        output_cost_per_mtok_usd: None,
                        cache_read_cost_per_mtok_usd: None,
                        budget_usd: None,
                        max_requests: None,
                        discovered_at_ms: updated_at_ms,
                    });
            }
        }
        Ok(())
    }

    async fn db_summarize_usage(
        &self,
        route_name: Option<&str>,
        since_ms: Option<u64>,
    ) -> Result<Vec<LlmUsageAggregate>, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .summarize_llm_usage(route_name, since_ms)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let guard = self.memory.read().expect("llm store poisoned");
        let mut grouped: BTreeMap<(String, String), LlmUsageAggregate> = BTreeMap::new();
        for rec in &guard.usage {
            if route_name.is_some_and(|r| rec.route_name != r) {
                continue;
            }
            if since_ms.is_some_and(|c| rec.created_at_ms < c) {
                continue;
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
        Ok(grouped.into_values().collect())
    }

    async fn db_summarize_credential_usage(
        &self,
        route_name: Option<&str>,
        since_ms: Option<u64>,
    ) -> Result<Vec<LlmCredentialUsageAggregate>, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .summarize_llm_credential_usage(route_name, since_ms)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let guard = self.memory.read().expect("llm store poisoned");
        let mut grouped: BTreeMap<(String, String), LlmCredentialUsageAggregate> = BTreeMap::new();
        for rec in &guard.usage {
            let Some(ref cid) = rec.credential_id else {
                continue;
            };
            if route_name.is_some_and(|r| rec.route_name != r) {
                continue;
            }
            if since_ms.is_some_and(|c| rec.created_at_ms < c) {
                continue;
            }
            let entry = grouped
                .entry((rec.route_name.clone(), cid.clone()))
                .or_insert_with(|| LlmCredentialUsageAggregate {
                    route_name: rec.route_name.clone(),
                    credential_id: cid.clone(),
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
        Ok(grouped.into_values().collect())
    }

    async fn load_provider_bundle(
        &self,
        name: &str,
    ) -> Result<Option<LoadedProvider>, LlmProxyError> {
        let Some(record) = self.db_get_provider(name).await? else {
            return Ok(None);
        };
        let Some(plugin) = self.plugins.get(&record.plugin_kind) else {
            return Err(LlmProxyError::UnknownPlugin(record.plugin_kind));
        };
        let credentials = self.db_list_credentials(Some(name)).await?;
        let models = self.db_list_models(Some(name)).await?;
        Ok(Some(LoadedProvider {
            record,
            plugin,
            credentials,
            models,
        }))
    }

    async fn load_all_providers(&self) -> Result<Vec<LoadedProvider>, LlmProxyError> {
        let providers = self.db_list_providers().await?;
        if providers.is_empty() {
            return Ok(Vec::new());
        }
        let all_creds = self.db_list_credentials(None).await?;
        let all_models = self.db_list_models(None).await?;

        let mut creds_by_provider: HashMap<String, Vec<LlmCredentialRecord>> = HashMap::new();
        for c in all_creds {
            creds_by_provider
                .entry(c.provider_name.clone())
                .or_default()
                .push(c);
        }
        let mut models_by_provider: HashMap<String, Vec<LlmProviderModelRecord>> = HashMap::new();
        for m in all_models {
            models_by_provider
                .entry(m.provider_name.clone())
                .or_default()
                .push(m);
        }

        let mut out = Vec::with_capacity(providers.len());
        for record in providers {
            let Some(plugin) = self.plugins.get(&record.plugin_kind) else {
                continue;
            };
            let credentials = creds_by_provider.remove(&record.name).unwrap_or_default();
            let models = models_by_provider.remove(&record.name).unwrap_or_default();
            out.push(LoadedProvider {
                record,
                plugin,
                credentials,
                models,
            });
        }
        Ok(out)
    }

    // ---- Secret resolution (fresh, zero long-lived cache) ----

    async fn resolve_credential_secret(
        &self,
        cred: &LlmCredentialRecord,
    ) -> Result<Option<String>, LlmProxyError> {
        if let (Some(mount), Some(path), Some(field)) = (
            cred.openbao_mount.as_deref(),
            cred.openbao_path.as_deref(),
            cred.openbao_field.as_deref(),
        ) {
            let val = self
                .fetch_openbao_kv_secret(&cred.provider_name, mount, path, field)
                .await?;
            return Ok(Some(val));
        }
        Ok(cred
            .secret_value
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string))
    }

    /// Resolve a credential secret, automatically refreshing expired OAuth access tokens via
    /// the owning provider plugin and persisting the rotated tokens to PostgreSQL.
    async fn resolve_active_credential_secret(
        &self,
        plugin: &dyn LlmProviderPlugin,
        cred: &LlmCredentialRecord,
    ) -> Result<Option<String>, LlmProxyError> {
        const REFRESH_LEAD_MS: u64 = 60_000;
        let now = now_ms();
        if cred.auth_kind == "oauth" && cred.openbao_mount.is_none() {
            if let Some(ref refresh_tok) = cred.refresh_token {
                let needs_refresh = cred
                    .expires_at_ms
                    .is_some_and(|exp| now.saturating_add(REFRESH_LEAD_MS) >= exp);
                if needs_refresh {
                    let refreshed = plugin
                        .refresh_oauth_token(
                            &self.http,
                            refresh_tok,
                            self.oauth_token_url_override.as_deref(),
                        )
                        .await?;
                    self.db_update_credential_oauth_tokens(
                        &cred.id,
                        &refreshed.access_token,
                        &refreshed.refresh_token,
                        refreshed.expires_at_ms,
                        now_ms(),
                    )
                    .await?;
                    return Ok(Some(refreshed.access_token));
                }
            }
        }
        self.resolve_credential_secret(cred).await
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
                    "OpenBao KV secret '{mount_clean}/{path_clean}' missing string field '{field}'"
                ))
            })?;
        let trimmed = raw_val.trim();
        if trimmed.is_empty() {
            return Err(LlmProxyError::SecretResolution(format!(
                "OpenBao KV secret field '{field}' is empty"
            )));
        }
        Ok(trimmed.to_string())
    }

    // ---- Dynamic Management & Login Operations ----

    /// Return all registered provider plugins and freshly queried active provider summaries.
    pub async fn list_providers_catalog(&self) -> Result<LlmProvidersCatalog, LlmProxyError> {
        let now = now_ms();
        let loaded = self.load_all_providers().await?;
        let providers = loaded
            .iter()
            .map(|b| build_provider_summary(b, now))
            .collect();
        Ok(LlmProvidersCatalog {
            plugins: self.plugins.list_metadata(),
            providers,
        })
    }

    /// Generate a stateless PKCE browser authorization URL for a provider's OAuth setup flow.
    pub async fn start_oauth(
        &self,
        name: &str,
        plugin_kind: Option<&str>,
    ) -> Result<OAuthStartSpec, LlmProxyError> {
        validate_route_name(name)?;
        let existing = self.db_get_provider(name).await?;
        let resolved_kind = plugin_kind
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| existing.as_ref().map(|p| p.plugin_kind.clone()))
            .unwrap_or_else(|| name.to_string());
        let plugin = self
            .plugins
            .get(&resolved_kind)
            .ok_or(LlmProxyError::UnknownPlugin(resolved_kind))?;
        plugin.start_oauth()
    }

    /// Log into a provider (or add an additional overflow/fallback credential account) and
    /// dynamically discover available models from the upstream provider plugin.
    pub async fn login_provider(
        &self,
        name: &str,
        req: LoginProviderReq,
    ) -> Result<LoginProviderResp, LlmProxyError> {
        validate_route_name(name)?;
        validate_optional_non_negative("budget_usd", req.budget_usd)?;
        validate_optional_non_negative("credential_budget_usd", req.credential_budget_usd)?;

        let existing = self.db_get_provider(name).await?;
        let plugin_kind = req
            .plugin_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| existing.as_ref().map(|p| p.plugin_kind.clone()))
            .unwrap_or_else(|| name.to_string());

        let plugin = self
            .plugins
            .get(&plugin_kind)
            .ok_or_else(|| LlmProxyError::UnknownPlugin(plugin_kind.clone()))?;

        let upstream_base_url = req
            .upstream_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| u.trim_end_matches('/').to_string())
            .or_else(|| existing.as_ref().map(|p| p.upstream_base_url.clone()))
            .unwrap_or_else(|| plugin.default_base_url().to_string());
        validate_base_url(name, &upstream_base_url)?;

        let auth_methods = plugin.auth_methods();
        let default_auth = auth_methods
            .first()
            .map(|m| m.id.as_str())
            .unwrap_or("api_key");
        let auth_kind = req
            .auth_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_auth)
            .to_string();

        let method_spec = auth_methods
            .iter()
            .find(|m| m.id == auth_kind)
            .ok_or_else(|| {
                LlmProxyError::InvalidRouteConfig(format!(
                    "auth_kind '{auth_kind}' is not supported by provider plugin '{}'",
                    plugin.kind()
                ))
            })?;

        let oauth_code = req
            .oauth_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let oauth_verifier = req
            .oauth_code_verifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut secret_trimmed = req
            .secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut refresh_token = req
            .refresh_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut expires_at_ms = req.expires_at_ms;
        let mut oauth_account_id: Option<String> = None;

        if method_spec.flow == "oauth_pkce" {
            if let Some(ref code_input) = oauth_code {
                let verifier = oauth_verifier.as_deref().ok_or_else(|| {
                    LlmProxyError::InvalidRouteConfig(
                        "OAuth login requires 'oauth_code_verifier' paired with 'oauth_code'"
                            .into(),
                    )
                })?;
                let token_url_override = req
                    .oauth_token_url_override
                    .as_deref()
                    .or(self.oauth_token_url_override.as_deref());
                let bundle = plugin
                    .exchange_oauth_code(
                        &self.http,
                        code_input,
                        verifier,
                        req.oauth_state.as_deref(),
                        token_url_override,
                    )
                    .await?;
                secret_trimmed = Some(bundle.access_token);
                refresh_token = Some(bundle.refresh_token);
                expires_at_ms = Some(bundle.expires_at_ms);
                oauth_account_id = bundle.account_id;
            } else if secret_trimmed.is_none() && req.openbao_kv.is_none() {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "provider '{name}' auth_kind '{auth_kind}' requires an OAuth code exchange (call /v1/llm/providers/{name}/oauth/start first)"
                )));
            }
        } else if method_spec.requires_secret
            && secret_trimmed.is_none()
            && req.openbao_kv.is_none()
        {
            return Err(LlmProxyError::InvalidRouteConfig(format!(
                "provider '{name}' auth_kind '{auth_kind}' requires either 'secret' or 'openbao_kv'"
            )));
        }

        let now = now_ms();
        let mode = match req.model_selection_mode.as_deref() {
            Some("selected") => "selected".to_string(),
            Some("all") => "all".to_string(),
            Some(other) => {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "model_selection_mode must be 'all' or 'selected', got '{other}'"
                )));
            }
            None => existing
                .as_ref()
                .map(|p| p.model_selection_mode.clone())
                .unwrap_or_else(|| "all".to_string()),
        };

        let mut provider_headers = existing
            .as_ref()
            .map(|p| p.extra_headers.clone())
            .unwrap_or_default();
        for (k, v) in req.provider_extra_headers {
            provider_headers.insert(k, v);
        }

        // Validate credential upstream BEFORE persisting anything when live probing is enabled
        // (for example Refuseless validates API keys against free GET /v1/credits).
        if req.discover_models.unwrap_or(true) {
            let validation_secret = if let Some(ref bao) = req.openbao_kv {
                Some(
                    self.fetch_openbao_kv_secret(name, &bao.mount, &bao.path, &bao.field)
                        .await?,
                )
            } else {
                secret_trimmed.clone()
            };
            let mut merged_headers = provider_headers.clone();
            for (k, v) in &req.extra_headers {
                merged_headers.insert(k.clone(), v.clone());
            }
            plugin
                .validate_credential(
                    &self.http,
                    &upstream_base_url,
                    &auth_kind,
                    validation_secret.as_deref(),
                    &merged_headers,
                )
                .await?;
        }

        let provider_rec = LlmProviderRecord {
            name: name.to_string(),
            plugin_kind: plugin.kind().to_string(),
            upstream_base_url: upstream_base_url.clone(),
            enabled: true,
            model_selection_mode: mode.clone(),
            budget_usd: req
                .budget_usd
                .or_else(|| existing.as_ref().and_then(|p| p.budget_usd)),
            max_requests: req
                .max_requests
                .or_else(|| existing.as_ref().and_then(|p| p.max_requests)),
            window_secs: req
                .window_secs
                .or_else(|| existing.as_ref().and_then(|p| p.window_secs)),
            extra_headers: provider_headers,
            created_at_ms: existing.as_ref().map(|p| p.created_at_ms).unwrap_or(now),
            updated_at_ms: now,
        };
        self.db_upsert_provider(&provider_rec).await?;

        let account_fingerprint = oauth_account_id
            .or_else(|| {
                if plugin.kind() == "openai-codex" {
                    secret_trimmed
                        .as_deref()
                        .and_then(extract_openai_codex_account_id)
                        .map(|id| format!("codex-acct:{id}"))
                } else {
                    None
                }
            })
            .or_else(|| {
                req.openbao_kv
                    .as_ref()
                    .map(|r| format!("openbao:{}/{}#{}", r.mount, r.path, r.field))
            })
            .or_else(|| {
                if method_spec.flow != "oauth_pkce" {
                    secret_trimmed
                        .as_deref()
                        .map(|s| format!("secret-sha256:{}", sha256_hex(s.as_bytes())))
                } else {
                    None
                }
            });

        let owner_spiffe_id = req
            .owner_spiffe_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let scope = match req
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None | Some("personal") => "personal".to_string(),
            Some("team") => "team".to_string(),
            Some("org") => "org".to_string(),
            Some(other) => {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "unsupported credential scope '{other}' (expected personal, team, or org)"
                )));
            }
        };

        let all_existing_creds = self.db_list_credentials(Some(name)).await?;
        let existing_creds: Vec<&LlmCredentialRecord> = all_existing_creds
            .iter()
            .filter(|c| c.owner_spiffe_id == owner_spiffe_id || c.owner_spiffe_id.is_empty())
            .collect();
        let explicit_label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let matched_by_fingerprint = account_fingerprint.as_deref().and_then(|fp| {
            existing_creds
                .iter()
                .copied()
                .find(|c| c.account_fingerprint.as_deref() == Some(fp))
        });

        let (label, deduplicated) = if let Some(prev) = matched_by_fingerprint {
            // Same upstream account or identical API key for this owner: update in place
            // instead of spawning a redundant overflow slot.
            (prev.label.clone(), true)
        } else if let Some(lbl) = explicit_label {
            let existed = existing_creds.iter().any(|c| c.label == lbl);
            (lbl, existed)
        } else if existing_creds.is_empty() {
            ("default".to_string(), false)
        } else {
            (format!("account-{}", existing_creds.len() + 1), false)
        };

        let priority = req.priority.unwrap_or_else(|| {
            if let Some(prev) = existing_creds.iter().find(|c| c.label == label) {
                prev.priority
            } else {
                let max_p = existing_creds.iter().map(|c| c.priority).max().unwrap_or(0);
                max_p.saturating_add(10)
            }
        });

        let base_cred_id = format!("cred-{name}-{}", sanitize_slug(&label));
        let cred_id = existing_creds
            .iter()
            .find(|c| c.label == label)
            .map(|c| c.id.clone())
            .unwrap_or_else(|| {
                let id_taken = all_existing_creds.iter().any(|c| c.id == base_cred_id);
                if id_taken && !owner_spiffe_id.is_empty() {
                    let owner_tag = owner_spiffe_id
                        .rsplit('/')
                        .next()
                        .map(sanitize_slug)
                        .unwrap_or_else(|| "user".to_string());
                    let short_hash = &sha256_hex(owner_spiffe_id.as_bytes())[..6];
                    format!(
                        "cred-{name}-{owner_tag}-{short_hash}-{}",
                        sanitize_slug(&label)
                    )
                } else {
                    base_cred_id
                }
            });

        let cred_rec = LlmCredentialRecord {
            id: cred_id.clone(),
            provider_name: name.to_string(),
            label: label.clone(),
            auth_kind: auth_kind.clone(),
            owner_spiffe_id,
            scope,
            priority,
            enabled: true,
            secret_value: secret_trimmed,
            refresh_token,
            expires_at_ms,
            account_fingerprint,
            openbao_mount: req.openbao_kv.as_ref().map(|r| r.mount.clone()),
            openbao_path: req.openbao_kv.as_ref().map(|r| r.path.clone()),
            openbao_field: req.openbao_kv.as_ref().map(|r| r.field.clone()),
            extra_headers: req.extra_headers,
            budget_usd: req.credential_budget_usd,
            max_requests: req.credential_max_requests,
            window_secs: req.credential_window_secs,
            cooldown_until_ms: 0,
            last_error: None,
            last_used_at_ms: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        self.db_upsert_credential(&cred_rec).await?;

        let (discovery_source, discovery_warning) = if req.discover_models.unwrap_or(true) {
            let resolved_secret = self
                .resolve_credential_secret(&cred_rec)
                .await
                .ok()
                .flatten();
            let mut merged_headers = provider_rec.extra_headers.clone();
            for (k, v) in &cred_rec.extra_headers {
                merged_headers.insert(k.clone(), v.clone());
            }
            match plugin
                .discover_models(
                    &self.http,
                    &provider_rec.upstream_base_url,
                    &cred_rec.auth_kind,
                    resolved_secret.as_deref(),
                    &merged_headers,
                )
                .await
            {
                Ok(found) if !found.is_empty() => {
                    let records: Vec<LlmProviderModelRecord> =
                        found.iter().map(|m| m.to_record(name, true, now)).collect();
                    self.db_upsert_models(&records, false).await?;
                    ("live".to_string(), None)
                }
                Ok(_) => {
                    let defaults: Vec<LlmProviderModelRecord> = plugin
                        .default_models()
                        .iter()
                        .map(|m| m.to_record(name, true, now))
                        .collect();
                    if !defaults.is_empty() {
                        self.db_upsert_models(&defaults, false).await?;
                    }
                    (
                        "default_catalog".to_string(),
                        Some(
                            "upstream returned an empty model list; loaded plugin defaults".into(),
                        ),
                    )
                }
                Err(err) => {
                    let defaults: Vec<LlmProviderModelRecord> = plugin
                        .default_models()
                        .iter()
                        .map(|m| m.to_record(name, true, now))
                        .collect();
                    if !defaults.is_empty() {
                        self.db_upsert_models(&defaults, false).await?;
                    }
                    (
                        "default_catalog".to_string(),
                        Some(format!(
                            "live model discovery failed ({err}); loaded plugin default catalog"
                        )),
                    )
                }
            }
        } else {
            let existing_models = self.db_list_models(Some(name)).await?;
            if existing_models.is_empty() {
                let defaults: Vec<LlmProviderModelRecord> = plugin
                    .default_models()
                    .iter()
                    .map(|m| m.to_record(name, true, now))
                    .collect();
                if !defaults.is_empty() {
                    self.db_upsert_models(&defaults, false).await?;
                }
            }
            ("skipped".to_string(), None)
        };

        if let Some(ref selected) = req.selected_models {
            let target_mode = req.model_selection_mode.as_deref().unwrap_or("selected");
            self.db_set_model_selection(name, target_mode, Some(selected), now)
                .await?;
        } else if req.model_selection_mode.as_deref() == Some("all") {
            self.db_set_model_selection(name, "all", None, now).await?;
        }

        let bundle = self
            .load_provider_bundle(name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(name.to_string()))?;
        let cred_view = bundle
            .credentials
            .iter()
            .find(|c| c.label == label)
            .map(|c| build_credential_view(c, None, now))
            .ok_or_else(|| LlmProxyError::CredentialNotFound {
                provider: name.to_string(),
                credential: label,
            })?;
        let models = bundle
            .models
            .iter()
            .map(model_record_to_public_view)
            .collect();

        Ok(LoginProviderResp {
            provider: build_provider_summary(&bundle, now),
            credential: cred_view,
            deduplicated,
            models,
            discovery_source,
            discovery_warning,
        })
    }

    /// Delete an entire provider and its credentials/models from PostgreSQL.
    pub async fn delete_provider(&self, name: &str) -> Result<bool, LlmProxyError> {
        self.db_delete_provider(name).await
    }

    /// List secret-free credential accounts for a provider with fresh usage totals.
    pub async fn list_credentials(
        &self,
        provider_name: &str,
    ) -> Result<Vec<PublicCredentialView>, LlmProxyError> {
        let now = now_ms();
        let bundle = self
            .load_provider_bundle(provider_name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(provider_name.to_string()))?;
        let mut out = Vec::with_capacity(bundle.credentials.len());
        for cred in &bundle.credentials {
            let since = cred
                .window_secs
                .or(bundle.record.window_secs)
                .map(|s| now.saturating_sub(s.saturating_mul(1000)));
            let aggs = self
                .db_summarize_credential_usage(Some(provider_name), since)
                .await?;
            let agg = aggs.iter().find(|a| a.credential_id == cred.id);
            out.push(build_credential_view(cred, agg, now));
        }
        Ok(out)
    }

    /// Update a credential's priority, enabled flag, cooldown, or per-credential budget.
    pub async fn update_credential(
        &self,
        provider_name: &str,
        id_or_label: &str,
        req: UpdateCredentialReq,
    ) -> Result<PublicCredentialView, LlmProxyError> {
        validate_optional_non_negative("budget_usd", req.budget_usd)?;
        let now = now_ms();
        let creds = self.db_list_credentials(Some(provider_name)).await?;
        let mut cred = creds
            .into_iter()
            .find(|c| c.id == id_or_label || c.label == id_or_label)
            .ok_or_else(|| LlmProxyError::CredentialNotFound {
                provider: provider_name.to_string(),
                credential: id_or_label.to_string(),
            })?;

        if let Some(p) = req.priority {
            cred.priority = p;
        }
        if let Some(e) = req.enabled {
            cred.enabled = e;
        }
        if let Some(b) = req.budget_usd {
            cred.budget_usd = Some(b);
        }
        if let Some(m) = req.max_requests {
            cred.max_requests = Some(m);
        }
        if let Some(w) = req.window_secs {
            cred.window_secs = Some(w);
        }
        if req.clear_cooldown {
            cred.cooldown_until_ms = 0;
            cred.last_error = None;
        }
        cred.updated_at_ms = now;
        self.db_upsert_credential(&cred).await?;

        let aggs = self
            .db_summarize_credential_usage(Some(provider_name), None)
            .await?;
        let agg = aggs.iter().find(|a| a.credential_id == cred.id);
        Ok(build_credential_view(&cred, agg, now))
    }

    /// Look up one credential's secret-free metadata by ID or label.
    pub async fn find_credential(
        &self,
        provider_name: &str,
        id_or_label: &str,
    ) -> Result<Option<PublicCredentialView>, LlmProxyError> {
        let now = now_ms();
        let creds = self.db_list_credentials(Some(provider_name)).await?;
        let Some(cred) = creds
            .into_iter()
            .find(|c| c.id == id_or_label || c.label == id_or_label)
        else {
            return Ok(None);
        };
        let aggs = self
            .db_summarize_credential_usage(Some(provider_name), None)
            .await?;
        let agg = aggs.iter().find(|a| a.credential_id == cred.id);
        Ok(Some(build_credential_view(&cred, agg, now)))
    }

    /// Total historical USD spend recorded for `session_id` (used to disclose sunk cost on invites).
    pub async fn session_spent_usd(&self, session_id: &str) -> Result<f64, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .session_total_spent_usd(session_id)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let guard = self.memory.read().expect("llm store poisoned");
        let sum = guard
            .usage
            .iter()
            .filter(|u| u.session_id.as_deref() == Some(session_id))
            .map(|u| u.estimated_cost_usd)
            .sum();
        Ok(sum)
    }

    /// Cumulative USD spend per `billed_owner_spiffe_id` on `session_id` since `since_ms`.
    pub async fn session_spent_by_owner_since(
        &self,
        session_id: &str,
        since_ms: u64,
    ) -> Result<BTreeMap<String, f64>, LlmProxyError> {
        if let Some(ref pg) = self.pg {
            return pg
                .session_spent_by_owner_since(session_id, since_ms)
                .await
                .map_err(|e| LlmProxyError::Storage(e.to_string()));
        }
        let guard = self.memory.read().expect("llm store poisoned");
        let mut out: BTreeMap<String, f64> = BTreeMap::new();
        for u in &guard.usage {
            if u.session_id.as_deref() == Some(session_id) && u.created_at_ms >= since_ms {
                let owner = u.billed_owner_spiffe_id.clone().unwrap_or_default();
                *out.entry(owner).or_insert(0.0) += u.estimated_cost_usd;
            }
        }
        Ok(out)
    }

    /// Remove a credential account from a provider.
    pub async fn delete_credential(
        &self,
        provider_name: &str,
        id_or_label: &str,
    ) -> Result<bool, LlmProxyError> {
        self.db_delete_credential(provider_name, id_or_label).await
    }

    /// List all discovered/configured models for a provider (fresh from PostgreSQL).
    pub async fn list_provider_models(
        &self,
        provider_name: &str,
    ) -> Result<(String, Vec<PublicProviderModelView>), LlmProxyError> {
        let bundle = self
            .load_provider_bundle(provider_name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(provider_name.to_string()))?;
        let models = bundle
            .models
            .iter()
            .map(model_record_to_public_view)
            .collect();
        Ok((bundle.record.model_selection_mode, models))
    }

    /// Re-probe upstream using the highest-priority enabled credential to refresh models in PG.
    pub async fn refresh_provider_models(
        &self,
        provider_name: &str,
    ) -> Result<Vec<PublicProviderModelView>, LlmProxyError> {
        let now = now_ms();
        let bundle = self
            .load_provider_bundle(provider_name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(provider_name.to_string()))?;

        let active_cred = bundle.credentials.iter().find(|c| c.enabled);
        let (auth_kind, secret, mut extra_headers) = if let Some(cred) = active_cred {
            let secret = self
                .resolve_active_credential_secret(bundle.plugin.as_ref(), cred)
                .await?;
            let mut headers = bundle.record.extra_headers.clone();
            for (k, v) in &cred.extra_headers {
                headers.insert(k.clone(), v.clone());
            }
            (cred.auth_kind.as_str(), secret, headers)
        } else if bundle.plugin.supports_keyless() {
            ("none", None, bundle.record.extra_headers.clone())
        } else {
            return Err(LlmProxyError::NoEligibleCredentials {
                route: provider_name.to_string(),
                reason: "no enabled credential available to probe models".into(),
            });
        };

        let discovered = bundle
            .plugin
            .discover_models(
                &self.http,
                &bundle.record.upstream_base_url,
                auth_kind,
                secret.as_deref(),
                &std::mem::take(&mut extra_headers),
            )
            .await?;

        let default_enabled = bundle.record.model_selection_mode == "all";
        let records: Vec<LlmProviderModelRecord> = discovered
            .iter()
            .map(|m| m.to_record(provider_name, default_enabled, now))
            .collect();
        self.db_upsert_models(&records, false).await?;

        let refreshed = self.db_list_models(Some(provider_name)).await?;
        Ok(refreshed.iter().map(model_record_to_public_view).collect())
    }

    /// Re-probe upstream model catalogs for any enabled provider whose latest PostgreSQL
    /// `discovered_at_ms` is older than `max_age_ms` (default 30 minutes).
    ///
    /// Returns the names of providers that were successfully refreshed.
    pub async fn refresh_stale_provider_models(&self, max_age_ms: u64) -> Vec<String> {
        let now = now_ms();
        let Ok(bundles) = self.load_all_providers().await else {
            return Vec::new();
        };
        let mut refreshed = Vec::new();
        for b in bundles {
            if !b.record.enabled {
                continue;
            }
            let has_cred = b.credentials.iter().any(|c| c.enabled);
            if !has_cred && !b.plugin.supports_keyless() {
                continue;
            }
            let latest_discovered = b
                .models
                .iter()
                .map(|m| m.discovered_at_ms)
                .max()
                .unwrap_or(0);
            if latest_discovered > 0 && now.saturating_sub(latest_discovered) < max_age_ms {
                continue;
            }
            if self.refresh_provider_models(&b.record.name).await.is_ok() {
                refreshed.push(b.record.name);
            }
        }
        refreshed
    }

    /// Update a provider's model selection (`"all"` or `"selected"`) and optional per-model budgets.
    pub async fn update_provider_models(
        &self,
        provider_name: &str,
        req: UpdateProviderModelsReq,
    ) -> Result<(String, Vec<PublicProviderModelView>), LlmProxyError> {
        let now = now_ms();
        let bundle = self
            .load_provider_bundle(provider_name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(provider_name.to_string()))?;

        if let Some(ref mode) = req.mode {
            if mode != "all" && mode != "selected" {
                return Err(LlmProxyError::InvalidRouteConfig(format!(
                    "mode must be 'all' or 'selected', got '{mode}'"
                )));
            }
            self.db_set_model_selection(provider_name, mode, req.selected_models.as_deref(), now)
                .await?;
        } else if let Some(ref selected) = req.selected_models {
            self.db_set_model_selection(provider_name, "selected", Some(selected), now)
                .await?;
        }

        if !req.model_budgets.is_empty() {
            let current = self.db_list_models(Some(provider_name)).await?;
            let mut by_id: HashMap<String, LlmProviderModelRecord> = current
                .into_iter()
                .map(|m| (m.model_id.clone(), m))
                .collect();
            let mut updates = Vec::new();
            for patch in req.model_budgets {
                validate_optional_non_negative("budget_usd", patch.budget_usd)?;
                validate_optional_non_negative(
                    "input_cost_per_mtok_usd",
                    patch.input_cost_per_mtok_usd,
                )?;
                validate_optional_non_negative(
                    "output_cost_per_mtok_usd",
                    patch.output_cost_per_mtok_usd,
                )?;
                let mut rec =
                    by_id
                        .remove(&patch.model_id)
                        .unwrap_or_else(|| LlmProviderModelRecord {
                            provider_name: provider_name.to_string(),
                            model_id: patch.model_id.clone(),
                            tier: "balanced".to_string(),
                            enabled: bundle.record.model_selection_mode == "all",
                            default_thinking: None,
                            max_tokens: None,
                            context_window: None,
                            input_cost_per_mtok_usd: None,
                            output_cost_per_mtok_usd: None,
                            cache_read_cost_per_mtok_usd: None,
                            budget_usd: None,
                            max_requests: None,
                            discovered_at_ms: now,
                        });
                if let Some(t) = patch.tier {
                    rec.tier = t;
                }
                if patch.budget_usd.is_some() {
                    rec.budget_usd = patch.budget_usd;
                }
                if patch.max_requests.is_some() {
                    rec.max_requests = patch.max_requests;
                }
                if patch.input_cost_per_mtok_usd.is_some() {
                    rec.input_cost_per_mtok_usd = patch.input_cost_per_mtok_usd;
                }
                if patch.output_cost_per_mtok_usd.is_some() {
                    rec.output_cost_per_mtok_usd = patch.output_cost_per_mtok_usd;
                }
                updates.push(rec);
            }
            self.db_upsert_models(&updates, true).await?;
        }

        self.list_provider_models(provider_name).await
    }

    /// Update provider-level spend/request budget ceilings in PostgreSQL.
    pub async fn update_provider_budget(
        &self,
        provider_name: &str,
        req: UpdateProviderBudgetReq,
    ) -> Result<ProviderSummaryView, LlmProxyError> {
        validate_optional_non_negative("budget_usd", req.budget_usd)?;
        let now = now_ms();
        let mut rec = self
            .db_get_provider(provider_name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(provider_name.to_string()))?;
        if req.clear_budget {
            rec.budget_usd = None;
            rec.max_requests = None;
            rec.window_secs = None;
        } else {
            if req.budget_usd.is_some() {
                rec.budget_usd = req.budget_usd;
            }
            if req.max_requests.is_some() {
                rec.max_requests = req.max_requests;
            }
            if req.window_secs.is_some() {
                rec.window_secs = req.window_secs;
            }
        }
        rec.updated_at_ms = now;
        self.db_upsert_provider(&rec).await?;

        let bundle = self
            .load_provider_bundle(provider_name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(provider_name.to_string()))?;
        Ok(build_provider_summary(&bundle, now))
    }

    // ---- Fresh-PG Public Routes, Budgets, and Right-Sizing ----

    /// Freshly query PostgreSQL and return public, secret-free active routes for workers.
    pub async fn public_routes(&self) -> Result<Vec<PublicLlmRouteView>, LlmProxyError> {
        let now = now_ms();
        let bundles = self.load_all_providers().await?;
        let mut out = Vec::new();
        for b in bundles {
            if !b.record.enabled {
                continue;
            }
            let active_credentials = b
                .credentials
                .iter()
                .filter(|c| c.enabled && c.cooldown_until_ms <= now)
                .count();
            let has_any_cred = b.credentials.iter().any(|c| c.enabled);
            if !has_any_cred && !b.plugin.supports_keyless() {
                continue;
            }
            let models: Vec<LlmModelSpec> = b
                .models
                .iter()
                .filter(|m| m.enabled)
                .map(LlmModelSpec::from_record)
                .collect();
            out.push(PublicLlmRouteView {
                name: b.record.name,
                plugin_kind: b.record.plugin_kind,
                protocol: b.plugin.protocol().to_string(),
                base_url_env: b.plugin.base_url_env().to_string(),
                api_key_env: b.plugin.api_key_env().map(str::to_string),
                model_env: b.plugin.model_env().map(str::to_string),
                model_selection_mode: b.record.model_selection_mode,
                active_credentials,
                models,
                budget_usd: b.record.budget_usd,
                max_requests: b.record.max_requests,
                window_secs: b.record.window_secs,
            });
        }
        Ok(out)
    }

    /// Build a fresh per-route, per-credential, and per-model budget report directly from PG.
    pub async fn budget_report(&self) -> Result<LlmBudgetReport, LlmProxyError> {
        const EPS: f64 = 1e-9;
        let now = now_ms();
        let bundles = self.load_all_providers().await?;
        let mut routes_out = Vec::with_capacity(bundles.len());
        let mut total_spent_usd = 0.0;
        let mut total_requests = 0u64;

        for b in bundles {
            let route_since = b
                .record
                .window_secs
                .map(|s| now.saturating_sub(s.saturating_mul(1000)));
            let aggs = self
                .db_summarize_usage(Some(&b.record.name), route_since)
                .await?;

            let mut route_spent = 0.0;
            let mut route_requests = 0u64;
            let mut route_in = 0u64;
            let mut route_out = 0u64;
            let mut route_cache = 0u64;
            for agg in &aggs {
                route_spent += agg.spent_usd;
                route_requests = route_requests.saturating_add(agg.requests);
                route_in = route_in.saturating_add(agg.input_tokens);
                route_out = route_out.saturating_add(agg.output_tokens);
                route_cache = route_cache.saturating_add(agg.cache_read_tokens);
            }
            total_spent_usd += route_spent;
            total_requests = total_requests.saturating_add(route_requests);

            let mut cred_views = Vec::with_capacity(b.credentials.len());
            let mut any_cred_available = false;
            for cred in &b.credentials {
                let cred_since = cred
                    .window_secs
                    .or(b.record.window_secs)
                    .map(|s| now.saturating_sub(s.saturating_mul(1000)));
                let cred_aggs = self
                    .db_summarize_credential_usage(Some(&b.record.name), cred_since)
                    .await?;
                let c_agg = cred_aggs.iter().find(|a| a.credential_id == cred.id);
                let view = build_credential_view(cred, c_agg, now);
                if view.enabled && !view.in_cooldown && !view.exhausted {
                    any_cred_available = true;
                }
                cred_views.push(view);
            }
            if b.credentials.is_empty() && b.plugin.supports_keyless() {
                any_cred_available = true;
            }

            let route_remaining_usd = b.record.budget_usd.map(|cap| (cap - route_spent).max(0.0));
            let route_remaining_req = b
                .record
                .max_requests
                .map(|cap| cap.saturating_sub(route_requests));
            let route_exhausted = !b.record.enabled
                || !any_cred_available
                || b.record
                    .budget_usd
                    .is_some_and(|cap| route_spent + EPS >= cap)
                || b.record
                    .max_requests
                    .is_some_and(|cap| route_requests >= cap);

            let mut models_out = Vec::with_capacity(b.models.len());
            for m in &b.models {
                let mut m_spent = 0.0;
                let mut m_req = 0u64;
                let mut m_in = 0u64;
                let mut m_out = 0u64;
                let mut m_cache = 0u64;
                let id_lower = m.model_id.to_ascii_lowercase();
                for agg in &aggs {
                    if agg.model_id.eq_ignore_ascii_case(&m.model_id)
                        || agg.model_id.to_ascii_lowercase().starts_with(&id_lower)
                    {
                        m_spent += agg.spent_usd;
                        m_req = m_req.saturating_add(agg.requests);
                        m_in = m_in.saturating_add(agg.input_tokens);
                        m_out = m_out.saturating_add(agg.output_tokens);
                        m_cache = m_cache.saturating_add(agg.cache_read_tokens);
                    }
                }
                let remaining_usd = m.budget_usd.map(|cap| (cap - m_spent).max(0.0));
                let remaining_requests = m.max_requests.map(|cap| cap.saturating_sub(m_req));
                let model_exhausted = route_exhausted
                    || !m.enabled
                    || m.budget_usd.is_some_and(|cap| m_spent + EPS >= cap)
                    || m.max_requests.is_some_and(|cap| m_req >= cap);

                models_out.push(LlmModelBudgetStatus {
                    id: m.model_id.clone(),
                    tier: m.tier.clone(),
                    enabled: m.enabled,
                    input_cost_per_mtok_usd: m.input_cost_per_mtok_usd,
                    output_cost_per_mtok_usd: m.output_cost_per_mtok_usd,
                    cache_read_cost_per_mtok_usd: m.cache_read_cost_per_mtok_usd,
                    budget_usd: m.budget_usd,
                    spent_usd: m_spent,
                    remaining_usd,
                    max_requests: m.max_requests,
                    requests: m_req,
                    remaining_requests,
                    input_tokens: m_in,
                    output_tokens: m_out,
                    cache_read_tokens: m_cache,
                    exhausted: model_exhausted,
                });
            }

            routes_out.push(LlmRouteBudgetStatus {
                name: b.record.name,
                protocol: b.plugin.protocol().to_string(),
                window_secs: b.record.window_secs,
                budget_usd: b.record.budget_usd,
                spent_usd: route_spent,
                remaining_usd: route_remaining_usd,
                max_requests: b.record.max_requests,
                requests: route_requests,
                remaining_requests: route_remaining_req,
                input_tokens: route_in,
                output_tokens: route_out,
                cache_read_tokens: route_cache,
                exhausted: route_exhausted,
                credentials: cred_views,
                models: models_out,
            });
        }

        Ok(LlmBudgetReport {
            generated_at_ms: now,
            source: self.source_label().to_string(),
            total_spent_usd,
            total_requests,
            routes: routes_out,
        })
    }

    /// Deterministically recommend a right-sized model using fresh PostgreSQL provider,
    /// model-selection, credential-health, and budget state.
    pub async fn recommend_model(
        &self,
        prompt: Option<&str>,
        facet: Option<&str>,
        requested_profile: Option<&str>,
    ) -> Result<Option<ModelRecommendation>, LlmProxyError> {
        let bundles = self.load_all_providers().await?;
        if bundles.is_empty() {
            return Ok(None);
        }
        let report = self.budget_report().await?;
        let mut budget_index: HashMap<(&str, &str), (bool, Option<f64>)> = HashMap::new();
        for r in &report.routes {
            for m in &r.models {
                let effective_remaining = match (r.remaining_usd, m.remaining_usd) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                budget_index.insert(
                    (r.name.as_str(), m.id.as_str()),
                    (m.exhausted, effective_remaining),
                );
            }
        }

        let mut all_enabled: Vec<(&str, &LlmProviderModelRecord)> = Vec::new();
        let mut funded: Vec<(&str, &LlmProviderModelRecord, Option<f64>)> = Vec::new();
        let mut available_models: Vec<String> = Vec::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();

        for b in &bundles {
            if !b.record.enabled {
                continue;
            }
            for m in &b.models {
                if !m.enabled {
                    continue;
                }
                all_enabled.push((b.record.name.as_str(), m));
                let (exhausted, remaining) = budget_index
                    .get(&(b.record.name.as_str(), m.model_id.as_str()))
                    .copied()
                    .unwrap_or((false, None));
                if !exhausted {
                    funded.push((b.record.name.as_str(), m, remaining));
                    if seen_ids.insert(m.model_id.clone()) {
                        available_models.push(m.model_id.clone());
                    }
                }
            }
        }

        if funded.is_empty() {
            return Ok(None);
        }

        let (target_tier, reason) = select_target_tier(prompt, facet, requested_profile);
        let fallback_order: &[&str] = match target_tier.as_str() {
            "deep" => &["deep", "balanced", "fast"],
            "fast" => &["fast", "balanced", "deep"],
            _ => &["balanced", "deep", "fast"],
        };
        let target_configured = all_enabled
            .iter()
            .any(|(_, m)| m.tier.eq_ignore_ascii_case(&target_tier));

        let best_in_tier = |tier: &str| {
            funded
                .iter()
                .filter(|(_, m, _)| m.tier.eq_ignore_ascii_case(tier))
                .max_by(|(_, a, _), (_, b, _)| {
                    model_preference_rank(&a.model_id).cmp(&model_preference_rank(&b.model_id))
                })
        };
        let chosen = best_in_tier(&target_tier)
            .or_else(|| fallback_order.iter().find_map(|tier| best_in_tier(tier)))
            .or_else(|| funded.first())
            .copied();

        let Some((route_name, spec, remaining_budget_usd)) = chosen else {
            return Ok(None);
        };

        let final_reason = if spec.tier.eq_ignore_ascii_case(&target_tier) {
            reason
        } else if target_configured {
            format!(
                "{reason}; budget exhausted for '{target_tier}' tier, stepped down to '{}' tier",
                spec.tier
            )
        } else {
            format!(
                "{reason}; no '{target_tier}' model enabled, fell back to '{}' tier",
                spec.tier
            )
        };

        Ok(Some(ModelRecommendation {
            route: route_name.to_string(),
            model: spec.model_id.clone(),
            thinking: spec.default_thinking.clone(),
            max_tokens: spec.max_tokens,
            tier: spec.tier.clone(),
            reason: final_reason,
            available_models,
            remaining_budget_usd,
            input_cost_per_mtok_usd: spec.input_cost_per_mtok_usd,
            output_cost_per_mtok_usd: spec.output_cost_per_mtok_usd,
        }))
    }

    // ---- Protocol-Preserving Multi-Credential Failover Proxy ----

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

    /// Proxy a request verbatim using fresh PG state, enforcing model allowlist, route/model/
    /// credential budgets, and automatic multi-credential overflow/failover.
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_request(
        &self,
        route_name: &str,
        method: Method,
        tail: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body_bytes: Vec<u8>,
        session_id: Option<String>,
        caller_spiffe_id: String,
    ) -> Result<Response, LlmProxyError> {
        self.proxy_request_with_billing(
            route_name,
            method,
            tail,
            query,
            headers,
            body_bytes,
            session_id,
            caller_spiffe_id,
            LlmBillingScope::default(),
        )
        .await
    }

    /// Proxy a request while strictly binding credential selection and usage attribution to the
    /// resolved multi-user `LlmBillingScope`.
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_request_with_billing(
        &self,
        route_name: &str,
        method: Method,
        tail: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body_bytes: Vec<u8>,
        session_id: Option<String>,
        caller_spiffe_id: String,
        billing: LlmBillingScope,
    ) -> Result<Response, LlmProxyError> {
        const EPS: f64 = 1e-9;
        let now = now_ms();

        // 1. Fresh PG query for provider, credentials, and models.
        let bundle = self
            .load_provider_bundle(route_name)
            .await?
            .ok_or_else(|| LlmProxyError::RouteNotFound(route_name.to_string()))?;
        if !bundle.record.enabled {
            return Err(LlmProxyError::RouteNotFound(route_name.to_string()));
        }

        // 2. SSRF & allowed path prefix enforcement.
        let target_url = Self::validate_and_join_url_for_route(
            &bundle.record.name,
            &bundle.record.upstream_base_url,
            tail,
            query,
            &bundle.plugin.allowed_path_prefixes(),
        )?;

        // 3. Model allowlist check (read-only JSON peek; body_bytes never mutated).
        let requested_model = extract_model_from_request_body(&body_bytes);
        if bundle.record.model_selection_mode == "selected" {
            if let Some(ref req_model) = requested_model {
                let allowed = bundle.models.iter().any(|m| {
                    m.enabled
                        && (m.model_id.eq_ignore_ascii_case(req_model)
                            || req_model
                                .to_ascii_lowercase()
                                .starts_with(&m.model_id.to_ascii_lowercase()))
                });
                if !allowed {
                    return Err(LlmProxyError::ModelNotAllowed {
                        route: bundle.record.name.clone(),
                        model: req_model.clone(),
                    });
                }
            }
        }

        // 4. Fresh PG usage query for route & model budget checks (only when a cap is configured).
        let matched_model = requested_model
            .as_deref()
            .and_then(|req_model| find_model_record(&bundle.models, req_model));
        let route_has_cap =
            bundle.record.budget_usd.is_some() || bundle.record.max_requests.is_some();
        let model_has_cap = matched_model
            .is_some_and(|spec| spec.budget_usd.is_some() || spec.max_requests.is_some());
        if route_has_cap || model_has_cap {
            let route_since = bundle
                .record
                .window_secs
                .map(|s| now.saturating_sub(s.saturating_mul(1000)));
            let route_aggs = self
                .db_summarize_usage(Some(&bundle.record.name), route_since)
                .await?;

            let route_spent: f64 = route_aggs.iter().map(|a| a.spent_usd).sum();
            let route_requests: u64 = route_aggs.iter().map(|a| a.requests).sum();
            if let Some(limit) = bundle.record.budget_usd {
                if route_spent + EPS >= limit {
                    return Err(LlmProxyError::BudgetExceeded {
                        route: bundle.record.name.clone(),
                        model: None,
                        reason: format!(
                            "route spend ${route_spent:.4} reached budget ceiling ${limit:.4}"
                        ),
                    });
                }
            }
            if let Some(max_req) = bundle.record.max_requests {
                if route_requests >= max_req {
                    return Err(LlmProxyError::BudgetExceeded {
                        route: bundle.record.name.clone(),
                        model: None,
                        reason: format!(
                            "route requests {route_requests} reached max_requests ceiling {max_req}"
                        ),
                    });
                }
            }

            if let Some(spec) = matched_model.filter(|_| model_has_cap) {
                let id_lower = spec.model_id.to_ascii_lowercase();
                let mut m_spent = 0.0;
                let mut m_req = 0u64;
                for agg in &route_aggs {
                    if agg.model_id.eq_ignore_ascii_case(&spec.model_id)
                        || agg.model_id.to_ascii_lowercase().starts_with(&id_lower)
                    {
                        m_spent += agg.spent_usd;
                        m_req = m_req.saturating_add(agg.requests);
                    }
                }
                if let Some(limit) = spec.budget_usd {
                    if m_spent + EPS >= limit {
                        return Err(LlmProxyError::BudgetExceeded {
                            route: bundle.record.name.clone(),
                            model: Some(spec.model_id.clone()),
                            reason: format!(
                                "model spend ${m_spent:.4} reached budget ceiling ${limit:.4}"
                            ),
                        });
                    }
                }
                if let Some(max_req) = spec.max_requests {
                    if m_req >= max_req {
                        return Err(LlmProxyError::BudgetExceeded {
                            route: bundle.record.name.clone(),
                            model: Some(spec.model_id.clone()),
                            reason: format!(
                                "model requests {m_req} reached max_requests ceiling {max_req}"
                            ),
                        });
                    }
                }
            }
        }

        // 5. Build ordered list of eligible credentials (strictly scoped to allowed owners + org pool).
        let mut eligible_creds: Vec<LlmCredentialRecord> = Vec::new();
        let mut any_budget_exhausted = false;
        let mut any_in_cooldown = false;
        let enforce_owner_scope = !billing.eligible_owners.is_empty();

        for cred in &bundle.credentials {
            if !cred.enabled {
                continue;
            }
            if enforce_owner_scope {
                let owner_allowed = billing
                    .eligible_owners
                    .iter()
                    .any(|owner| owner == &cred.owner_spiffe_id)
                    || cred.owner_spiffe_id.is_empty()
                    || (billing.allow_org_pool && cred.scope == "org");
                if !owner_allowed {
                    continue;
                }
            }
            if cred.cooldown_until_ms > now {
                any_in_cooldown = true;
                continue;
            }
            if cred.budget_usd.is_some() || cred.max_requests.is_some() {
                let cred_since = cred
                    .window_secs
                    .or(bundle.record.window_secs)
                    .map(|s| now.saturating_sub(s.saturating_mul(1000)));
                let c_aggs = self
                    .db_summarize_credential_usage(Some(&bundle.record.name), cred_since)
                    .await?;
                let c_agg = c_aggs.iter().find(|a| a.credential_id == cred.id);
                let c_spent = c_agg.map(|a| a.spent_usd).unwrap_or(0.0);
                let c_reqs = c_agg.map(|a| a.requests).unwrap_or(0);
                if cred.budget_usd.is_some_and(|cap| c_spent + EPS >= cap)
                    || cred.max_requests.is_some_and(|cap| c_reqs >= cap)
                {
                    any_budget_exhausted = true;
                    continue;
                }
            }
            eligible_creds.push(cred.clone());
        }

        if enforce_owner_scope {
            eligible_creds.sort_by(|a, b| {
                let rank_of = |c: &LlmCredentialRecord| -> usize {
                    if let Some(pos) = billing
                        .eligible_owners
                        .iter()
                        .position(|o| o == &c.owner_spiffe_id)
                    {
                        pos
                    } else if c.owner_spiffe_id.is_empty() {
                        billing.eligible_owners.len()
                    } else {
                        billing.eligible_owners.len() + 1
                    }
                };
                rank_of(a)
                    .cmp(&rank_of(b))
                    .then_with(|| a.priority.cmp(&b.priority))
                    .then_with(|| a.id.cmp(&b.id))
            });
        }

        let keyless_fallback = eligible_creds.is_empty()
            && bundle.credentials.is_empty()
            && bundle.plugin.supports_keyless();

        if eligible_creds.is_empty() && !keyless_fallback {
            if any_budget_exhausted {
                return Err(LlmProxyError::BudgetExceeded {
                    route: bundle.record.name.clone(),
                    model: requested_model,
                    reason: "all configured credentials have exhausted their budgets".into(),
                });
            }
            if any_in_cooldown {
                return Err(LlmProxyError::BudgetExceeded {
                    route: bundle.record.name.clone(),
                    model: requested_model,
                    reason: "all configured credentials are temporarily in upstream cooldown"
                        .into(),
                });
            }
            return Err(LlmProxyError::NoEligibleCredentials {
                route: bundle.record.name.clone(),
                reason: "no enabled credentials configured; run `vakhta login`".into(),
            });
        }

        // Base sanitized client headers shared across failover attempts.
        let mut stripped: BTreeSet<String> = ALWAYS_STRIPPED_CLIENT_HEADERS
            .iter()
            .map(|h| (*h).to_string())
            .collect();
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
        let mut base_headers = HeaderMap::new();
        for (name, value) in headers {
            if !stripped.contains(name.as_str()) {
                base_headers.append(name.clone(), value.clone());
            }
        }
        apply_header_map(&mut base_headers, &bundle.record.extra_headers)?;

        // 6. Attempt upstream call across ordered credentials with automatic overflow/failover.
        let body_bytes = bundle.plugin.prepare_request_body(tail, body_bytes);
        let attempts: Vec<Option<LlmCredentialRecord>> = if keyless_fallback {
            vec![None]
        } else {
            eligible_creds.into_iter().map(Some).collect()
        };

        let mut final_resp: Option<(reqwest::Response, Option<String>, Option<String>)> = None;
        let total_attempts = attempts.len();

        for (idx, cred_opt) in attempts.into_iter().enumerate() {
            let mut outbound = base_headers.clone();
            let used_cred_owner = cred_opt
                .as_ref()
                .map(|c| c.owner_spiffe_id.clone())
                .filter(|o| !o.is_empty());
            let used_cred_id = if let Some(ref cred) = cred_opt {
                apply_header_map(&mut outbound, &cred.extra_headers)?;
                let secret = match self
                    .resolve_active_credential_secret(bundle.plugin.as_ref(), cred)
                    .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        let attempt_now = now_ms();
                        let _ = self
                            .db_update_credential_health(
                                &cred.id,
                                attempt_now + 60_000,
                                Some(&err.to_string()),
                                None,
                                attempt_now,
                            )
                            .await;
                        if idx + 1 < total_attempts {
                            continue;
                        }
                        return Err(err);
                    }
                };
                bundle.plugin.apply_auth_headers(
                    &cred.auth_kind,
                    secret.as_deref(),
                    &mut outbound,
                )?;
                Some(cred.id.clone())
            } else {
                None
            };

            let mut req_builder = self
                .http
                .request(method.clone(), &target_url)
                .headers(outbound);
            if !body_bytes.is_empty() {
                req_builder = req_builder.body(body_bytes.clone());
            }

            let upstream_resp = match req_builder.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    if let Some(ref cid) = used_cred_id {
                        let attempt_now = now_ms();
                        let _ = self
                            .db_update_credential_health(
                                cid,
                                attempt_now + 15_000,
                                Some(&err.to_string()),
                                None,
                                attempt_now,
                            )
                            .await;
                    }
                    if idx + 1 < total_attempts {
                        continue;
                    }
                    return Err(LlmProxyError::UpstreamHttp(err.to_string()));
                }
            };

            let status_u16 = upstream_resp.status().as_u16();
            if let Some(default_cooldown_secs) = bundle.plugin.failover_cooldown_secs(status_u16) {
                let retry_after_secs = upstream_resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(default_cooldown_secs)
                    .clamp(5, 3600);
                if let Some(ref cid) = used_cred_id {
                    let attempt_now = now_ms();
                    let _ = self
                        .db_update_credential_health(
                            cid,
                            attempt_now.saturating_add(retry_after_secs.saturating_mul(1000)),
                            Some(&format!("HTTP {status_u16} (cooldown {retry_after_secs}s)")),
                            Some(attempt_now),
                            attempt_now,
                        )
                        .await;
                }
                if idx + 1 < total_attempts {
                    // Drop failed response and overflow immediately to next credential account!
                    drop(upstream_resp);
                    continue;
                }
                final_resp = Some((upstream_resp, used_cred_id, used_cred_owner));
                break;
            }

            if let Some(ref cid) = used_cred_id {
                let attempt_now = now_ms();
                let _ = self
                    .db_update_credential_health(cid, 0, None, Some(attempt_now), attempt_now)
                    .await;
            }
            final_resp = Some((upstream_resp, used_cred_id, used_cred_owner));
            break;
        }

        let (mut upstream_resp, used_cred_id, used_cred_owner) = final_resp
            .ok_or_else(|| LlmProxyError::UpstreamHttp("no upstream response received".into()))?;

        // 7. Stream response chunks zero-buffered back to caller while passively extracting tokens.
        let status_u16 = upstream_resp.status().as_u16();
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

        let route_name_owned = bundle.record.name.clone();
        let models_snapshot = bundle.models;
        let pg_clone = self.pg.clone();
        let memory_clone = Arc::clone(&self.memory);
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
                &route_name_owned,
                &models_snapshot,
                used_cred_id,
                session_id,
                caller_spiffe_id,
                billing.actor_spiffe_id,
                used_cred_owner,
                billing.split_agreement_id,
                billing.split_allocations_json,
                status_u16,
                now_ms(),
            );
            if let Some(pg) = pg_clone {
                let _ = pg.record_llm_usage(&record).await;
            } else {
                memory_clone
                    .write()
                    .expect("llm store poisoned")
                    .usage
                    .push(record);
            }
        });

        let body = Body::from_stream(ReceiverStream::new(rx));
        resp_builder
            .body(body)
            .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))
    }
}

// ---- Helpers ----

fn validate_route_name(name: &str) -> Result<(), LlmProxyError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(LlmProxyError::InvalidRouteConfig(format!(
            "provider route name '{name}' must match [a-z0-9_-]+"
        )));
    }
    Ok(())
}

fn validate_base_url(name: &str, base: &str) -> Result<(), LlmProxyError> {
    if (!base.starts_with("http://") && !base.starts_with("https://"))
        || base.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || base.contains('?')
        || base.contains('#')
    {
        return Err(LlmProxyError::InvalidRouteConfig(format!(
            "provider '{name}' upstream_base_url must be a clean http:// or https:// URL"
        )));
    }
    Ok(())
}

fn validate_optional_non_negative(field: &str, val: Option<f64>) -> Result<(), LlmProxyError> {
    if let Some(v) = val {
        if !v.is_finite() || v < 0.0 {
            return Err(LlmProxyError::InvalidRouteConfig(format!(
                "{field} must be finite and non-negative"
            )));
        }
    }
    Ok(())
}

fn sanitize_slug(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

fn apply_header_map(
    headers: &mut HeaderMap,
    extra: &BTreeMap<String, String>,
) -> Result<(), LlmProxyError> {
    for (k, v) in extra {
        let hdr_name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
            LlmProxyError::InvalidRouteConfig(format!("invalid header '{k}': {err}"))
        })?;
        let hdr_val = HeaderValue::from_str(v).map_err(|err| {
            LlmProxyError::InvalidRouteConfig(format!("invalid header value for '{k}': {err}"))
        })?;
        headers.insert(hdr_name, hdr_val);
    }
    Ok(())
}

fn mask_secret(secret: Option<&str>) -> Option<String> {
    let raw = secret.map(str::trim).filter(|s| !s.is_empty())?;
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return Some("****".to_string());
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    Some(format!("{prefix}...{suffix}"))
}

fn build_credential_view(
    cred: &LlmCredentialRecord,
    agg: Option<&LlmCredentialUsageAggregate>,
    now: u64,
) -> PublicCredentialView {
    const EPS: f64 = 1e-9;
    let spent_usd = agg.map(|a| a.spent_usd).unwrap_or(0.0);
    let requests = agg.map(|a| a.requests).unwrap_or(0);
    let exhausted = cred.budget_usd.is_some_and(|cap| spent_usd + EPS >= cap)
        || cred.max_requests.is_some_and(|cap| requests >= cap);
    let openbao_ref = match (
        cred.openbao_mount.as_ref(),
        cred.openbao_path.as_ref(),
        cred.openbao_field.as_ref(),
    ) {
        (Some(mount), Some(path), Some(field)) => Some(OpenBaoKvRef {
            mount: mount.clone(),
            path: path.clone(),
            field: field.clone(),
        }),
        _ => None,
    };
    let has_secret = cred
        .secret_value
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || openbao_ref.is_some();

    PublicCredentialView {
        id: cred.id.clone(),
        provider_name: cred.provider_name.clone(),
        label: cred.label.clone(),
        auth_kind: cred.auth_kind.clone(),
        owner_spiffe_id: cred.owner_spiffe_id.clone(),
        scope: cred.scope.clone(),
        priority: cred.priority,
        enabled: cred.enabled,
        has_secret,
        has_refresh_token: cred
            .refresh_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        expires_at_ms: cred.expires_at_ms,
        secret_hint: mask_secret(cred.secret_value.as_deref()),
        openbao_ref,
        budget_usd: cred.budget_usd,
        max_requests: cred.max_requests,
        window_secs: cred.window_secs,
        cooldown_until_ms: cred.cooldown_until_ms,
        in_cooldown: cred.cooldown_until_ms > now,
        last_error: cred.last_error.clone(),
        last_used_at_ms: cred.last_used_at_ms,
        spent_usd,
        requests,
        exhausted,
    }
}

fn build_provider_summary(b: &LoadedProvider, now: u64) -> ProviderSummaryView {
    let active_credential_count = b
        .credentials
        .iter()
        .filter(|c| c.enabled && c.cooldown_until_ms <= now)
        .count();
    let enabled_models = b.models.iter().filter(|m| m.enabled).count();
    ProviderSummaryView {
        name: b.record.name.clone(),
        plugin_kind: b.record.plugin_kind.clone(),
        protocol: b.plugin.protocol().to_string(),
        upstream_base_url: b.record.upstream_base_url.clone(),
        enabled: b.record.enabled,
        model_selection_mode: b.record.model_selection_mode.clone(),
        credential_count: b.credentials.len(),
        active_credential_count,
        total_models: b.models.len(),
        enabled_models,
        budget_usd: b.record.budget_usd,
        max_requests: b.record.max_requests,
        window_secs: b.record.window_secs,
    }
}

fn model_record_to_public_view(rec: &LlmProviderModelRecord) -> PublicProviderModelView {
    PublicProviderModelView {
        id: rec.model_id.clone(),
        tier: rec.tier.clone(),
        enabled: rec.enabled,
        default_thinking: rec.default_thinking.clone(),
        max_tokens: rec.max_tokens,
        context_window: rec.context_window,
        input_cost_per_mtok_usd: rec.input_cost_per_mtok_usd,
        output_cost_per_mtok_usd: rec.output_cost_per_mtok_usd,
        cache_read_cost_per_mtok_usd: rec.cache_read_cost_per_mtok_usd,
        budget_usd: rec.budget_usd,
        max_requests: rec.max_requests,
    }
}

fn find_model_record<'a>(
    models: &'a [LlmProviderModelRecord],
    model_id: &str,
) -> Option<&'a LlmProviderModelRecord> {
    let needle = model_id.trim();
    if needle.is_empty() {
        return None;
    }
    models
        .iter()
        .find(|m| m.model_id.eq_ignore_ascii_case(needle))
        .or_else(|| {
            let needle_lower = needle.to_ascii_lowercase();
            models
                .iter()
                .find(|m| needle_lower.starts_with(&m.model_id.to_ascii_lowercase()))
        })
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
        if let Some(msg_usage) = val.get("message").and_then(|m| m.get("usage")) {
            self.ingest_usage_object(msg_usage);
        }
        if let Some(top_usage) = val.get("usage") {
            self.ingest_usage_object(top_usage);
        }
        if let Some(gemini_usage) = val.get("usageMetadata") {
            self.ingest_usage_object(gemini_usage);
        }
    }

    fn ingest_usage_object(&mut self, usage: &Value) {
        if let Some(inp) = usage
            .get("input_tokens")
            .and_then(Value::as_u64)
            .or_else(|| usage.get("prompt_tokens").and_then(Value::as_u64))
            .or_else(|| usage.get("promptTokenCount").and_then(Value::as_u64))
        {
            self.input_tokens = self.input_tokens.max(inp);
        }
        if let Some(out) = usage
            .get("output_tokens")
            .and_then(Value::as_u64)
            .or_else(|| usage.get("completion_tokens").and_then(Value::as_u64))
            .or_else(|| usage.get("candidatesTokenCount").and_then(Value::as_u64))
        {
            self.output_tokens = self.output_tokens.max(out);
        }
        if let Some(cache) = usage
            .get("cache_read_input_tokens")
            .and_then(Value::as_u64)
            .or_else(|| usage.get("cachedContentTokenCount").and_then(Value::as_u64))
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

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    fn finish(
        mut self,
        route_name: &str,
        models: &[LlmProviderModelRecord],
        credential_id: Option<String>,
        session_id: Option<String>,
        caller_spiffe_id: String,
        actor_spiffe_id: Option<String>,
        billed_owner_spiffe_id: Option<String>,
        split_agreement_id: Option<String>,
        split_allocations_json: Option<Value>,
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
        let estimated_cost_usd = find_model_record(models, &resolved_model)
            .map(|rec| {
                LlmModelSpec::from_record(rec).estimate_cost_usd(
                    self.input_tokens,
                    self.output_tokens,
                    self.cache_read_tokens,
                )
            })
            .unwrap_or(0.0);

        LlmUsageRecord {
            route_name: route_name.to_string(),
            model_id: resolved_model,
            credential_id,
            session_id,
            caller_spiffe_id,
            actor_spiffe_id,
            billed_owner_spiffe_id,
            split_agreement_id,
            split_allocations_json,
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cache_read_tokens: self.cache_read_tokens,
            estimated_cost_usd,
            http_status,
            created_at_ms,
        }
    }
}

fn model_preference_rank(model_id: &str) -> (u8, String) {
    let lower = model_id.to_ascii_lowercase();
    let family_score =
        if lower.contains("fable") || lower.contains("preview") || lower.contains("-exp") {
            0
        } else if lower.contains("sonnet")
            || lower.contains("opus")
            || lower.contains("haiku")
            || lower.starts_with("gpt-5")
            || lower.starts_with("gpt-4.1")
            || lower.starts_with("o3")
            || lower.starts_with("gemini-2.5")
            || lower.starts_with("gemini-3")
        {
            2
        } else {
            1
        };
    (family_score, lower)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_and_join_url_blocks_traversal_and_enforces_prefixes() {
        let prefixes = vec!["/v1/".to_string(), "/models".to_string()];

        assert_eq!(
            LlmGateway::validate_and_join_url(
                "https://api.anthropic.com/",
                "v1/messages",
                Some("beta=true"),
                &prefixes
            )
            .expect("valid v1 path"),
            "https://api.anthropic.com/v1/messages?beta=true"
        );
        assert!(matches!(
            LlmGateway::validate_and_join_url(
                "https://api.anthropic.com",
                "v1/../admin",
                None,
                &prefixes
            ),
            Err(LlmProxyError::InvalidPath(_))
        ));
        assert!(matches!(
            LlmGateway::validate_and_join_url(
                "https://api.anthropic.com",
                "v1/%2e%2e/admin",
                None,
                &prefixes
            ),
            Err(LlmProxyError::InvalidPath(_))
        ));
        assert!(matches!(
            LlmGateway::validate_and_join_url(
                "https://api.anthropic.com",
                "v2/messages",
                None,
                &prefixes
            ),
            Err(LlmProxyError::DisallowedPath { .. })
        ));
    }

    #[tokio::test]
    async fn dynamic_login_model_selection_and_recommendations_work_without_env_config() {
        let gw = LlmGateway::new(None, None, None).expect("gateway");
        let catalog = gw.list_providers_catalog().await.expect("catalog");
        assert!(catalog.plugins.iter().any(|p| p.kind == "anthropic"));
        assert!(catalog.plugins.iter().any(|p| p.kind == "claude-pro-max"));
        assert!(catalog.plugins.iter().any(|p| p.kind == "gemini"));
        assert!(catalog.plugins.iter().any(|p| p.kind == "openai"));
        assert!(catalog.plugins.iter().any(|p| p.kind == "openai-codex"));
        assert!(catalog.plugins.iter().any(|p| p.kind == "refuseless"));
        assert_eq!(catalog.plugins.len(), 6);
        assert!(catalog.providers.is_empty());

        let login = gw
            .login_provider(
                "anthropic",
                LoginProviderReq {
                    auth_kind: Some("api_key".to_string()),
                    secret: Some("sk-ant-secret-9999".to_string()),
                    discover_models: Some(false),
                    ..LoginProviderReq::default()
                },
            )
            .await
            .expect("login anthropic");
        assert_eq!(login.provider.name, "anthropic");
        assert_eq!(login.provider.model_selection_mode, "all");
        assert_eq!(login.models.len(), 3);
        assert_eq!(login.credential.secret_hint.as_deref(), Some("sk-a...9999"));

        let deep = gw
            .recommend_model(Some("audit the post-quantum crypto handshake"), None, None)
            .await
            .expect("recommend")
            .expect("some rec");
        assert_eq!(deep.tier, "deep");
        assert_eq!(deep.model, "claude-opus-4-6");

        // Restrict enabled models to fast tier only; recommendation steps down automatically!
        gw.update_provider_models(
            "anthropic",
            UpdateProviderModelsReq {
                mode: Some("selected".to_string()),
                selected_models: Some(vec!["claude-haiku-4-5".to_string()]),
                model_budgets: Vec::new(),
            },
        )
        .await
        .expect("select subset");

        let restricted = gw
            .recommend_model(Some("audit the post-quantum crypto handshake"), None, None)
            .await
            .expect("recommend")
            .expect("some rec");
        assert_eq!(restricted.model, "claude-haiku-4-5");
    }

    #[tokio::test]
    async fn recommend_model_ranks_primary_claude_sonnet_ahead_of_preview_claude_fable() {
        let gw = LlmGateway::new(None, None, None).expect("gateway");
        gw.login_provider(
            "anthropic",
            LoginProviderReq {
                auth_kind: Some("api_key".to_string()),
                secret: Some("sk-ant-secret-1234".to_string()),
                discover_models: Some(false),
                ..LoginProviderReq::default()
            },
        )
        .await
        .expect("login anthropic");

        // Add a lexicographically higher preview model `claude-fable-9-0` in the same balanced tier
        // alongside `claude-sonnet-4-6` and assert `recommend_model` still picks `claude-sonnet-*`.
        gw.update_provider_models(
            "anthropic",
            UpdateProviderModelsReq {
                mode: Some("selected".to_string()),
                selected_models: Some(vec![
                    "claude-fable-9-0".to_string(),
                    "claude-sonnet-4-6".to_string(),
                ]),
                model_budgets: Vec::new(),
            },
        )
        .await
        .expect("select models");

        let rec = gw
            .recommend_model(Some("summarize this file"), None, Some("balanced"))
            .await
            .expect("recommend")
            .expect("some recommendation");
        assert!(
            rec.model.starts_with("claude-sonnet-"),
            "expected primary claude-sonnet-* ahead of preview claude-fable-*, got {}",
            rec.model
        );
    }
}
