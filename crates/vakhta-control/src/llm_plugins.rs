use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::http::HeaderMap;
use axum::http::header::{HeaderName, HeaderValue};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::llm_proxy::{LlmModelSpec, LlmProxyError};

/// Authentication method advertised by a provider plugin to drive client `vakhta login` flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuthMethodSpec {
    pub id: String,
    pub label: String,
    pub requires_secret: bool,
    pub prompt_hint: String,
}

/// Public plugin descriptor returned by `GET /v1/llm/providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderPluginMetadata {
    pub kind: String,
    pub display_name: String,
    pub protocol: String,
    pub default_base_url: String,
    pub base_url_env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_env: Option<String>,
    pub allowed_path_prefixes: Vec<String>,
    pub auth_methods: Vec<ProviderAuthMethodSpec>,
    pub supports_keyless: bool,
}

/// Pluggable provider adapter encapsulating auth headers, model discovery, and failover policy.
pub trait LlmProviderPlugin: Send + Sync {
    fn kind(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn protocol(&self) -> &'static str;
    fn default_base_url(&self) -> &'static str;
    fn base_url_env(&self) -> &'static str;
    fn api_key_env(&self) -> Option<&'static str>;
    fn model_env(&self) -> Option<&'static str>;
    fn allowed_path_prefixes(&self) -> Vec<String>;
    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec>;
    fn supports_keyless(&self) -> bool {
        false
    }
    fn default_models(&self) -> Vec<LlmModelSpec>;

    /// Inject upstream authentication headers for a single credential attempt.
    fn apply_auth_headers(
        &self,
        auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError>;

    /// Return a cooldown duration in seconds when an upstream status should trigger automatic
    /// failover to the next configured credential account.
    fn failover_cooldown_secs(&self, status: u16) -> Option<u64> {
        match status {
            429 | 529 => Some(60),
            401..=403 => Some(300),
            _ => None,
        }
    }

    /// Probe the upstream provider for live models using the supplied credential.
    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>>;

    fn metadata(&self) -> ProviderPluginMetadata {
        ProviderPluginMetadata {
            kind: self.kind().to_string(),
            display_name: self.display_name().to_string(),
            protocol: self.protocol().to_string(),
            default_base_url: self.default_base_url().to_string(),
            base_url_env: self.base_url_env().to_string(),
            api_key_env: self.api_key_env().map(str::to_string),
            model_env: self.model_env().map(str::to_string),
            allowed_path_prefixes: self.allowed_path_prefixes(),
            auth_methods: self.auth_methods(),
            supports_keyless: self.supports_keyless(),
        }
    }
}

/// Registry of available provider plugins (`anthropic`, `openrouter`, `openai-codex`, `ollama`,
/// `openai-compat`, plus any custom plugins registered at runtime).
#[derive(Clone, Default)]
pub struct LlmPluginRegistry {
    plugins: BTreeMap<String, Arc<dyn LlmProviderPlugin>>,
}

impl std::fmt::Debug for LlmPluginRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmPluginRegistry")
            .field("plugins", &self.plugins.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl LlmPluginRegistry {
    /// Construct a plugin registry preloaded with all built-in provider plugins.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut reg = Self::default();
        reg.register(Arc::new(AnthropicPlugin));
        reg.register(Arc::new(OpenRouterPlugin));
        reg.register(Arc::new(OpenAiCodexPlugin));
        reg.register(Arc::new(OllamaPlugin));
        reg.register(Arc::new(OpenAiCompatPlugin));
        reg
    }

    /// Register a provider plugin (replacing any existing plugin with the same `kind`).
    pub fn register(&mut self, plugin: Arc<dyn LlmProviderPlugin>) {
        self.plugins.insert(plugin.kind().to_string(), plugin);
    }

    /// Look up a registered provider plugin by kind.
    #[must_use]
    pub fn get(&self, kind: &str) -> Option<Arc<dyn LlmProviderPlugin>> {
        self.plugins.get(kind).cloned()
    }

    /// List public metadata for all registered provider plugins in deterministic order.
    #[must_use]
    pub fn list_metadata(&self) -> Vec<ProviderPluginMetadata> {
        self.plugins.values().map(|p| p.metadata()).collect()
    }
}

fn insert_header(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
) -> Result<(), LlmProxyError> {
    let hdr_name = HeaderName::from_static(name);
    let hdr_val = HeaderValue::from_str(value).map_err(|_| {
        LlmProxyError::SecretResolution(format!("invalid HTTP header value for '{name}'"))
    })?;
    headers.insert(hdr_name, hdr_val);
    Ok(())
}

fn apply_extra_headers(
    headers: &mut HeaderMap,
    extra: &BTreeMap<String, String>,
) -> Result<(), LlmProxyError> {
    for (k, v) in extra {
        let hdr_name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
            LlmProxyError::InvalidRouteConfig(format!("invalid extra header '{k}': {err}"))
        })?;
        let hdr_val = HeaderValue::from_str(v).map_err(|err| {
            LlmProxyError::InvalidRouteConfig(format!(
                "invalid extra header value for '{k}': {err}"
            ))
        })?;
        headers.insert(hdr_name, hdr_val);
    }
    Ok(())
}

fn infer_tier_from_model_id(id: &str) -> (&'static str, Option<String>) {
    let lower = id.to_ascii_lowercase();
    if lower.contains("opus")
        || lower.contains("r1")
        || lower.contains("o1")
        || lower.contains("o3")
        || lower.contains("70b")
        || lower.contains("72b")
        || lower.contains("405b")
        || lower.contains("gpt-5.4")
        || lower.contains("pro")
    {
        ("deep", Some("high".to_string()))
    } else if lower.contains("haiku")
        || lower.contains("mini")
        || lower.contains("flash")
        || lower.contains("nano")
        || lower.contains("7b")
        || lower.contains("8b")
        || lower.contains("3b")
    {
        ("fast", Some("low".to_string()))
    } else {
        ("balanced", Some("medium".to_string()))
    }
}

fn merge_with_defaults(id: String, defaults: &[LlmModelSpec]) -> LlmModelSpec {
    let lower = id.to_ascii_lowercase();
    if let Some(base) = defaults
        .iter()
        .find(|d| d.id.eq_ignore_ascii_case(&id) || lower.starts_with(&d.id.to_ascii_lowercase()))
    {
        let mut spec = base.clone();
        spec.id = id;
        return spec;
    }
    let (tier, thinking) = infer_tier_from_model_id(&id);
    LlmModelSpec {
        id,
        tier: tier.to_string(),
        default_thinking: thinking,
        max_tokens: Some(16_384),
        context_window: Some(200_000),
        input_cost_per_mtok_usd: None,
        output_cost_per_mtok_usd: None,
        cache_read_cost_per_mtok_usd: None,
        budget_usd: None,
        max_requests: None,
    }
}

/// Built-in Anthropic Messages API plugin (`x-api-key` or `Authorization: Bearer`).
pub struct AnthropicPlugin;

impl LlmProviderPlugin for AnthropicPlugin {
    fn kind(&self) -> &'static str {
        "anthropic"
    }

    fn display_name(&self) -> &'static str {
        "Anthropic (Claude)"
    }

    fn protocol(&self) -> &'static str {
        "anthropic"
    }

    fn default_base_url(&self) -> &'static str {
        "https://api.anthropic.com"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_ANTHROPIC_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        Some("ANTHROPIC_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_ANTHROPIC_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec!["/v1/".to_string()]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![
            ProviderAuthMethodSpec {
                id: "api_key".to_string(),
                label: "Anthropic API Key (x-api-key)".to_string(),
                requires_secret: true,
                prompt_hint: "Enter Anthropic API key (sk-ant-api03-...)".to_string(),
            },
            ProviderAuthMethodSpec {
                id: "bearer_token".to_string(),
                label: "Claude OAuth / Setup Bearer Token".to_string(),
                requires_secret: true,
                prompt_hint: "Enter Claude bearer / OAuth token".to_string(),
            },
        ]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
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

    fn apply_auth_headers(
        &self,
        auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError> {
        let token = secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                LlmProxyError::SecretResolution("Anthropic credential is missing secret".into())
            })?;
        match auth_kind {
            "bearer_token" | "oauth" => {
                insert_header(headers, "authorization", &format!("Bearer {token}"))
            }
            _ => insert_header(headers, "x-api-key", token),
        }
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            insert_header(&mut headers, "anthropic-version", "2023-06-01")?;
            apply_extra_headers(&mut headers, extra_headers)?;
            self.apply_auth_headers(auth_kind, secret, &mut headers)?;

            let url = format!("{}/v1/models", base_url.trim_end_matches('/'));
            let resp = http
                .get(&url)
                .headers(headers)
                .timeout(std::time::Duration::from_secs(10))
                .send()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;

            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "GET {url} returned HTTP {}",
                    resp.status().as_u16()
                )));
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;
            let defaults = self.default_models();
            let mut models = Vec::new();
            if let Some(arr) = body.get("data").and_then(Value::as_array) {
                for item in arr {
                    if let Some(id) = item.get("id").and_then(Value::as_str) {
                        let id = id.trim();
                        if !id.is_empty() {
                            models.push(merge_with_defaults(id.to_string(), &defaults));
                        }
                    }
                }
            }
            Ok(models)
        })
    }
}

/// Built-in OpenRouter plugin (`Authorization: Bearer`, live pricing from `/models`).
pub struct OpenRouterPlugin;

impl LlmProviderPlugin for OpenRouterPlugin {
    fn kind(&self) -> &'static str {
        "openrouter"
    }

    fn display_name(&self) -> &'static str {
        "OpenRouter"
    }

    fn protocol(&self) -> &'static str {
        "openai-compat"
    }

    fn default_base_url(&self) -> &'static str {
        "https://openrouter.ai/api/v1"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_OPENROUTER_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        Some("OPENROUTER_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_OPENROUTER_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec![
            "/chat/".to_string(),
            "/models".to_string(),
            "/responses".to_string(),
        ]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![ProviderAuthMethodSpec {
            id: "api_key".to_string(),
            label: "OpenRouter API Key (Bearer)".to_string(),
            requires_secret: true,
            prompt_hint: "Enter OpenRouter API key (sk-or-v1-...)".to_string(),
        }]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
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

    fn apply_auth_headers(
        &self,
        _auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError> {
        let token = secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                LlmProxyError::SecretResolution("OpenRouter credential is missing secret".into())
            })?;
        insert_header(headers, "authorization", &format!("Bearer {token}"))
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            apply_extra_headers(&mut headers, extra_headers)?;
            self.apply_auth_headers(auth_kind, secret, &mut headers)?;

            let url = format!("{}/models", base_url.trim_end_matches('/'));
            let resp = http
                .get(&url)
                .headers(headers)
                .timeout(std::time::Duration::from_secs(10))
                .send()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;

            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "GET {url} returned HTTP {}",
                    resp.status().as_u16()
                )));
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;
            let defaults = self.default_models();
            let mut models = Vec::new();
            if let Some(arr) = body.get("data").and_then(Value::as_array) {
                for item in arr {
                    let Some(id) = item
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let mut spec = merge_with_defaults(id.to_string(), &defaults);
                    if let Some(ctx) = item.get("context_length").and_then(Value::as_u64) {
                        spec.context_window = u32::try_from(ctx).ok();
                    }
                    if let Some(pricing) = item.get("pricing") {
                        if let Some(p) = parse_openrouter_price_per_mtok(pricing.get("prompt")) {
                            spec.input_cost_per_mtok_usd = Some(p);
                        }
                        if let Some(c) = parse_openrouter_price_per_mtok(pricing.get("completion"))
                        {
                            spec.output_cost_per_mtok_usd = Some(c);
                        }
                        if let Some(r) =
                            parse_openrouter_price_per_mtok(pricing.get("input_cache_read"))
                        {
                            spec.cache_read_cost_per_mtok_usd = Some(r);
                        }
                    }
                    models.push(spec);
                }
            }
            Ok(models)
        })
    }
}

fn parse_openrouter_price_per_mtok(val: Option<&Value>) -> Option<f64> {
    let per_token = match val? {
        Value::String(s) => s.trim().parse::<f64>().ok()?,
        Value::Number(n) => n.as_f64()?,
        _ => return None,
    };
    if !per_token.is_finite() || per_token < 0.0 {
        return None;
    }
    Some(per_token * 1_000_000.0)
}

/// Built-in OpenAI Codex backend plugin (`Authorization: Bearer`).
pub struct OpenAiCodexPlugin;

impl LlmProviderPlugin for OpenAiCodexPlugin {
    fn kind(&self) -> &'static str {
        "openai-codex"
    }

    fn display_name(&self) -> &'static str {
        "OpenAI Codex"
    }

    fn protocol(&self) -> &'static str {
        "openai-codex"
    }

    fn default_base_url(&self) -> &'static str {
        "https://chatgpt.com/backend-api"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_OPENAI_CODEX_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        None
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_OPENAI_CODEX_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec!["/codex/".to_string(), "/v1/".to_string()]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![
            ProviderAuthMethodSpec {
                id: "bearer_token".to_string(),
                label: "ChatGPT / Codex OAuth Bearer Token".to_string(),
                requires_secret: true,
                prompt_hint: "Enter OpenAI Codex OAuth access token".to_string(),
            },
            ProviderAuthMethodSpec {
                id: "api_key".to_string(),
                label: "OpenAI API Key (Bearer)".to_string(),
                requires_secret: true,
                prompt_hint: "Enter OpenAI API key (sk-...)".to_string(),
            },
        ]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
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

    fn apply_auth_headers(
        &self,
        _auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError> {
        let token = secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                LlmProxyError::SecretResolution("OpenAI Codex credential is missing secret".into())
            })?;
        insert_header(headers, "authorization", &format!("Bearer {token}"))
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            apply_extra_headers(&mut headers, extra_headers)?;
            self.apply_auth_headers(auth_kind, secret, &mut headers)?;

            let base = base_url.trim_end_matches('/');
            let defaults = self.default_models();
            for suffix in ["/codex/models", "/v1/models", "/models"] {
                let url = format!("{base}{suffix}");
                let Ok(resp) = http
                    .get(&url)
                    .headers(headers.clone())
                    .timeout(std::time::Duration::from_secs(8))
                    .send()
                    .await
                else {
                    continue;
                };
                if !resp.status().is_success() {
                    continue;
                }
                if let Ok(body) = resp.json::<Value>().await {
                    let list = body
                        .get("models")
                        .or_else(|| body.get("data"))
                        .and_then(Value::as_array);
                    if let Some(arr) = list {
                        let mut models = Vec::new();
                        for item in arr {
                            let id = item
                                .get("slug")
                                .or_else(|| item.get("id"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            if let Some(id) = id {
                                models.push(merge_with_defaults(id.to_string(), &defaults));
                            }
                        }
                        if !models.is_empty() {
                            return Ok(models);
                        }
                    }
                }
            }
            Ok(defaults)
        })
    }
}

/// Built-in local/mesh Ollama plugin (keyless or optional bearer token, live `/api/tags` probe).
pub struct OllamaPlugin;

impl LlmProviderPlugin for OllamaPlugin {
    fn kind(&self) -> &'static str {
        "ollama"
    }

    fn display_name(&self) -> &'static str {
        "Ollama (Local / Mesh)"
    }

    fn protocol(&self) -> &'static str {
        "ollama"
    }

    fn default_base_url(&self) -> &'static str {
        "http://127.0.0.1:11434"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_OLLAMA_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        None
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_OLLAMA_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec!["/api/".to_string(), "/v1/".to_string()]
    }

    fn supports_keyless(&self) -> bool {
        true
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![
            ProviderAuthMethodSpec {
                id: "none".to_string(),
                label: "Keyless (Direct Ollama HTTP)".to_string(),
                requires_secret: false,
                prompt_hint: "No secret required; press Enter to continue".to_string(),
            },
            ProviderAuthMethodSpec {
                id: "bearer_token".to_string(),
                label: "Reverse-Proxy Bearer Token".to_string(),
                requires_secret: true,
                prompt_hint: "Enter bearer token for reverse-proxied Ollama".to_string(),
            },
        ]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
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

    fn apply_auth_headers(
        &self,
        auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError> {
        if auth_kind == "none" {
            return Ok(());
        }
        if let Some(token) = secret.map(str::trim).filter(|s| !s.is_empty()) {
            insert_header(headers, "authorization", &format!("Bearer {token}"))?;
        }
        Ok(())
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            apply_extra_headers(&mut headers, extra_headers)?;
            self.apply_auth_headers(auth_kind, secret, &mut headers)?;

            let url = format!("{}/api/tags", base_url.trim_end_matches('/'));
            let resp = http
                .get(&url)
                .headers(headers)
                .timeout(std::time::Duration::from_secs(8))
                .send()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;

            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "GET {url} returned HTTP {}",
                    resp.status().as_u16()
                )));
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;
            let mut models = Vec::new();
            if let Some(arr) = body.get("models").and_then(Value::as_array) {
                for item in arr {
                    if let Some(name) = item
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let (tier, thinking) = infer_tier_from_model_id(name);
                        models.push(LlmModelSpec {
                            id: name.to_string(),
                            tier: tier.to_string(),
                            default_thinking: thinking,
                            max_tokens: Some(8_192),
                            context_window: Some(65_536),
                            input_cost_per_mtok_usd: Some(0.0),
                            output_cost_per_mtok_usd: Some(0.0),
                            cache_read_cost_per_mtok_usd: Some(0.0),
                            budget_usd: None,
                            max_requests: None,
                        });
                    }
                }
            }
            Ok(models)
        })
    }
}

/// Built-in generic OpenAI-compatible plugin (vLLM, llama.cpp, OpenAI, Moonshot, etc.).
pub struct OpenAiCompatPlugin;

impl LlmProviderPlugin for OpenAiCompatPlugin {
    fn kind(&self) -> &'static str {
        "openai-compat"
    }

    fn display_name(&self) -> &'static str {
        "OpenAI-Compatible (OpenAI / vLLM / Custom)"
    }

    fn protocol(&self) -> &'static str {
        "openai-compat"
    }

    fn default_base_url(&self) -> &'static str {
        "https://api.openai.com/v1"
    }

    fn base_url_env(&self) -> &'static str {
        "OPENAI_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        Some("OPENAI_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("OPENAI_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec![
            "/v1/".to_string(),
            "/chat/".to_string(),
            "/models".to_string(),
            "/responses".to_string(),
        ]
    }

    fn supports_keyless(&self) -> bool {
        true
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![
            ProviderAuthMethodSpec {
                id: "api_key".to_string(),
                label: "Bearer API Key".to_string(),
                requires_secret: true,
                prompt_hint: "Enter API key".to_string(),
            },
            ProviderAuthMethodSpec {
                id: "none".to_string(),
                label: "Keyless (Local vLLM / llama.cpp)".to_string(),
                requires_secret: false,
                prompt_hint: "No secret required".to_string(),
            },
        ]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
        Vec::new()
    }

    fn apply_auth_headers(
        &self,
        auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError> {
        if auth_kind == "none" {
            return Ok(());
        }
        if let Some(token) = secret.map(str::trim).filter(|s| !s.is_empty()) {
            insert_header(headers, "authorization", &format!("Bearer {token}"))?;
        }
        Ok(())
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            apply_extra_headers(&mut headers, extra_headers)?;
            self.apply_auth_headers(auth_kind, secret, &mut headers)?;

            let url = format!("{}/models", base_url.trim_end_matches('/'));
            let resp = http
                .get(&url)
                .headers(headers)
                .timeout(std::time::Duration::from_secs(10))
                .send()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;
            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "GET {url} returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|err| LlmProxyError::UpstreamHttp(err.to_string()))?;
            let mut models = Vec::new();
            if let Some(arr) = body.get("data").and_then(Value::as_array) {
                for item in arr {
                    if let Some(id) = item
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        models.push(merge_with_defaults(id.to_string(), &[]));
                    }
                }
            }
            Ok(models)
        })
    }
}
