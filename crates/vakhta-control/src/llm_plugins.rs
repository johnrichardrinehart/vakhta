use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::sync::Arc;

use axum::http::HeaderMap;
use axum::http::header::{HeaderName, HeaderValue};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vakhta_core::now_ms;

use crate::llm_proxy::{LlmModelSpec, LlmProxyError};

const ANTHROPIC_OAUTH_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const ANTHROPIC_OAUTH_AUTHORIZE_URL: &str = "https://claude.ai/oauth/authorize";
const ANTHROPIC_OAUTH_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
const ANTHROPIC_OAUTH_REDIRECT_URI: &str = "http://localhost:53692/callback";
const ANTHROPIC_OAUTH_SCOPE: &str = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload";
const ANTHROPIC_CLI_USER_AGENT: &str = "claude-cli/2.1.332";
const CLAUDE_CODE_SYSTEM_IDENTITY: &str =
    "You are Claude Code, Anthropic's official CLI for Claude.";
const ANTHROPIC_OAUTH_BETAS: &[&str] = &[
    "claude-code-20250219",
    "oauth-2025-04-20",
    "interleaved-thinking-2025-05-14",
];

const OPENAI_CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const OPENAI_CODEX_AUTHORIZE_URL: &str = "https://auth.openai.com/oauth/authorize";
const OPENAI_CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
const OPENAI_CODEX_REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
const OPENAI_CODEX_SCOPE: &str = "openid profile email offline_access";
const OPENAI_CODEX_JWT_CLAIM_PATH: &str = "https://api.openai.com/auth";

const REFUSELESS_DEFAULT_CONTEXT: u32 = 131_072;
const REFUSELESS_MAX_OUTPUT_TOKENS: u32 = 131_072;

/// Authentication method advertised by a provider plugin to drive client `vakhta login` flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuthMethodSpec {
    pub id: String,
    pub label: String,
    /// Login flow type: `"oauth_pkce"`, `"secret"`, or `"none"`.
    #[serde(default = "default_secret_flow")]
    pub flow: String,
    pub requires_secret: bool,
    pub prompt_hint: String,
}

fn default_secret_flow() -> String {
    "secret".to_string()
}

/// Stateless PKCE authorization start parameters returned by `POST /v1/llm/providers/{name}/oauth/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthStartSpec {
    pub authorize_url: String,
    pub redirect_uri: String,
    pub code_verifier: String,
    pub state: String,
    pub prompt: String,
}

/// Exchanged or refreshed OAuth token pair with expiry timestamp.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthTokenBundle {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_ms: u64,
    pub account_id: Option<String>,
}

impl std::fmt::Debug for OAuthTokenBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenBundle")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("account_id", &self.account_id)
            .finish()
    }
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

/// Pluggable provider adapter encapsulating auth headers, OAuth PKCE, key validation,
/// model discovery, and failover policy.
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

    /// Optional request-body shaping hook for subscription endpoints that require provider-specific
    /// framing (default passes `body_bytes` through untouched).
    fn prepare_request_body(&self, _tail: &str, body_bytes: Vec<u8>) -> Vec<u8> {
        body_bytes
    }

    /// Return a cooldown duration in seconds when an upstream status should trigger automatic
    /// failover to the next configured credential account.
    fn failover_cooldown_secs(&self, status: u16) -> Option<u64> {
        match status {
            429 | 529 => Some(60),
            401..=403 => Some(300),
            _ => None,
        }
    }

    /// Generate a stateless PKCE browser authorization URL for OAuth login flows.
    fn start_oauth(&self) -> Result<OAuthStartSpec, LlmProxyError> {
        Err(LlmProxyError::InvalidRouteConfig(format!(
            "provider plugin '{}' does not support browser OAuth PKCE login",
            self.kind()
        )))
    }

    /// Exchange a pasted redirect URL, `code#state`, or authorization code + PKCE verifier
    /// for OAuth access and refresh tokens.
    fn exchange_oauth_code<'a>(
        &'a self,
        _http: &'a Client,
        _code_input: &'a str,
        _code_verifier: &'a str,
        _expected_state: Option<&'a str>,
        _token_url_override: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthTokenBundle, LlmProxyError>> + Send + 'a>> {
        let kind = self.kind();
        Box::pin(async move {
            Err(LlmProxyError::InvalidRouteConfig(format!(
                "provider plugin '{kind}' does not support OAuth code exchange"
            )))
        })
    }

    /// Refresh an expired or soon-to-expire OAuth access token using its refresh token.
    fn refresh_oauth_token<'a>(
        &'a self,
        _http: &'a Client,
        _refresh_token: &'a str,
        _token_url_override: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthTokenBundle, LlmProxyError>> + Send + 'a>> {
        let kind = self.kind();
        Box::pin(async move {
            Err(LlmProxyError::InvalidRouteConfig(format!(
                "provider plugin '{kind}' does not support OAuth token refresh"
            )))
        })
    }

    /// Optional lightweight upstream credential check executed during login (for example
    /// Refuseless `GET /v1/credits`).
    fn validate_credential<'a>(
        &'a self,
        _http: &'a Client,
        _base_url: &'a str,
        _auth_kind: &'a str,
        _secret: Option<&'a str>,
        _extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<(), LlmProxyError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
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

/// Registry of available provider plugins (`claude-pro-max`, `anthropic`, `openai-codex`,
/// `openai`, `gemini`, `refuseless`, plus any custom plugins registered at runtime).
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
    /// Construct a registry pre-populated with all built-in provider plugins.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut reg = Self::default();
        reg.register(Arc::new(ClaudeProMaxPlugin));
        reg.register(Arc::new(AnthropicPlugin));
        reg.register(Arc::new(OpenAiCodexPlugin));
        reg.register(Arc::new(OpenAiPlugin));
        reg.register(Arc::new(GeminiPlugin));
        reg.register(Arc::new(RefuselessPlugin));
        reg
    }

    /// Register or override a provider plugin by its `kind()`.
    pub fn register(&mut self, plugin: Arc<dyn LlmProviderPlugin>) {
        self.plugins.insert(plugin.kind().to_string(), plugin);
    }

    /// Look up a provider plugin by kind.
    #[must_use]
    pub fn get(&self, kind: &str) -> Option<Arc<dyn LlmProviderPlugin>> {
        self.plugins.get(kind).cloned()
    }

    /// Return public metadata for all registered provider plugins.
    #[must_use]
    pub fn list_metadata(&self) -> Vec<ProviderPluginMetadata> {
        self.plugins.values().map(|p| p.metadata()).collect()
    }
}

// ---- Shared OAuth PKCE & URL Helpers ----

fn random_base64url(num_bytes: usize) -> Result<String, LlmProxyError> {
    let mut buf = vec![0u8; num_bytes];
    let mut file = File::open("/dev/urandom")
        .map_err(|e| LlmProxyError::SecretResolution(format!("open /dev/urandom failed: {e}")))?;
    file.read_exact(&mut buf)
        .map_err(|e| LlmProxyError::SecretResolution(format!("read /dev/urandom failed: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || byte == b'-'
            || byte == b'.'
            || byte == b'_'
            || byte == b'~';
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn form_encode_pairs(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode_component(k), url_encode_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn url_decode_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h1), Some(h2)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h1 << 4) | h2);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query_params(raw: &str) -> BTreeMap<String, String> {
    let query = raw
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or(raw)
        .split('#')
        .next()
        .unwrap_or("");
    let mut out = BTreeMap::new();
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if !k.is_empty() {
                out.insert(k.to_string(), url_decode_component(v));
            }
        }
    }
    out
}

/// Parse pasted Anthropic OAuth callback input (`code#state`, full redirect URL, or bare code).
pub fn parse_anthropic_oauth_input(
    raw: &str,
    expected_state: &str,
) -> Result<(String, String), LlmProxyError> {
    parse_oauth_callback_input(raw, expected_state, true)
}

/// Parse pasted OAuth callback input (redirect URL, `code#state`, or bare code) and verify state.
pub fn parse_oauth_callback_input(
    raw: &str,
    expected_state: &str,
    allow_hash_state: bool,
) -> Result<(String, String), LlmProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LlmProxyError::InvalidRouteConfig(
            "OAuth authorization code cannot be empty".into(),
        ));
    }

    if trimmed.contains("code=") {
        let params = parse_query_params(trimmed);
        let code = params
            .get("code")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                LlmProxyError::InvalidRouteConfig(
                    "redirect URL did not contain a valid 'code' query parameter".into(),
                )
            })?
            .to_string();
        let state = params
            .get("state")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(expected_state)
            .to_string();
        if !expected_state.is_empty() && state != expected_state {
            return Err(LlmProxyError::InvalidRouteConfig(
                "OAuth callback state did not match the pending PKCE session".into(),
            ));
        }
        return Ok((code, state));
    }

    if allow_hash_state {
        if let Some((code_part, state_part)) = trimmed.split_once('#') {
            let code = code_part.trim();
            let state = state_part.trim();
            if code.is_empty() {
                return Err(LlmProxyError::InvalidRouteConfig(
                    "OAuth code before '#' cannot be empty".into(),
                ));
            }
            if !state.is_empty() && !expected_state.is_empty() && state != expected_state {
                return Err(LlmProxyError::InvalidRouteConfig(
                    "OAuth state after '#' did not match the pending PKCE session".into(),
                ));
            }
            let effective_state = if state.is_empty() {
                expected_state.to_string()
            } else {
                state.to_string()
            };
            return Ok((code.to_string(), effective_state));
        }
    }

    Ok((trimmed.to_string(), expected_state.to_string()))
}

fn decode_jwt_payload(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| {
            let mut padded = payload_b64.replace('-', "+").replace('_', "/");
            while !padded.len().is_multiple_of(4) {
                padded.push('=');
            }
            STANDARD.decode(padded)
        })
        .ok()?;
    serde_json::from_slice(&decoded).ok()
}

/// Extract `chatgpt_account_id` from an OpenAI Codex OAuth JWT access token.
pub fn extract_openai_codex_account_id(access_token: &str) -> Option<String> {
    let payload = decode_jwt_payload(access_token)?;
    payload
        .get(OPENAI_CODEX_JWT_CLAIM_PATH)
        .and_then(|v| v.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn merge_anthropic_betas(headers: &mut HeaderMap) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut merged: Vec<String> = Vec::new();

    for existing in headers.get_all("anthropic-beta") {
        if let Ok(raw) = existing.to_str() {
            for token in raw.split(',') {
                let clean = token.trim();
                if !clean.is_empty() && seen.insert(clean.to_string()) {
                    merged.push(clean.to_string());
                }
            }
        }
    }
    for required in ANTHROPIC_OAUTH_BETAS {
        if seen.insert((*required).to_string()) {
            merged.push((*required).to_string());
        }
    }
    if let Ok(val) = HeaderValue::from_str(&merged.join(",")) {
        headers.insert(HeaderName::from_static("anthropic-beta"), val);
    }
}

fn require_secret<'a>(
    provider: &str,
    auth_kind: &str,
    secret: Option<&'a str>,
) -> Result<&'a str, LlmProxyError> {
    secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            LlmProxyError::SecretResolution(format!(
                "missing secret for provider '{provider}' auth_kind '{auth_kind}'"
            ))
        })
}

fn apply_extra_headers(
    headers: &mut HeaderMap,
    extra: &BTreeMap<String, String>,
) -> Result<(), LlmProxyError> {
    for (k, v) in extra {
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
            LlmProxyError::InvalidRouteConfig(format!("invalid header name '{k}': {e}"))
        })?;
        let val = HeaderValue::from_str(v).map_err(|e| {
            LlmProxyError::InvalidRouteConfig(format!("invalid header value for '{k}': {e}"))
        })?;
        headers.insert(name, val);
    }
    Ok(())
}

fn infer_tier_from_model_id(id: &str) -> &'static str {
    let lower = id.to_ascii_lowercase();
    if lower.contains("opus")
        || lower.contains("pro")
        || lower.contains("o1")
        || lower.contains("o3")
        || lower.contains("gpt-5.4")
        || lower.contains("gpt-5.3")
        || lower.contains("r1")
        || lower.contains("reason")
        || lower.contains("thinking")
        || lower.contains("deep")
    {
        "deep"
    } else if lower.contains("haiku")
        || lower.contains("flash-lite")
        || lower.contains("mini")
        || lower.contains("nano")
        || lower.contains("fast")
        || lower.contains("small")
        || lower.contains("8b")
        || lower.contains("7b")
    {
        "fast"
    } else {
        "balanced"
    }
}

fn default_thinking_for_tier(tier: &str) -> Option<String> {
    match tier {
        "deep" => Some("high".to_string()),
        "balanced" => Some("medium".to_string()),
        _ => None,
    }
}

fn anthropic_pricing_for_model(id: &str) -> (Option<f64>, Option<f64>, Option<f64>) {
    let lower = id.to_ascii_lowercase();
    if lower.contains("opus") {
        (Some(15.0), Some(75.0), Some(1.5))
    } else if lower.contains("sonnet") {
        (Some(3.0), Some(15.0), Some(0.3))
    } else if lower.contains("haiku") {
        (Some(0.8), Some(4.0), Some(0.08))
    } else {
        (None, None, None)
    }
}

fn discover_anthropic_models<'a>(
    plugin: &'a dyn LlmProviderPlugin,
    http: &'a Client,
    base_url: &'a str,
    auth_kind: &'a str,
    secret: Option<&'a str>,
    extra_headers: &'a BTreeMap<String, String>,
    include_api_pricing: bool,
) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
    let base = base_url.trim_end_matches('/').to_string();
    let auth_kind = auth_kind.to_string();
    let secret = secret.map(str::to_string);
    let extra = extra_headers.clone();
    Box::pin(async move {
        let mut hdrs = HeaderMap::new();
        plugin.apply_auth_headers(&auth_kind, secret.as_deref(), &mut hdrs)?;
        apply_extra_headers(&mut hdrs, &extra)?;

        let mut models = Vec::new();
        let mut after_id: Option<String> = None;

        for _page in 0..10 {
            let mut url = format!("{base}/v1/models?limit=1000");
            if let Some(ref cursor) = after_id {
                url.push_str("&after_id=");
                url.push_str(&url_encode_component(cursor));
            }
            let resp = http
                .get(&url)
                .headers(hdrs.clone())
                .send()
                .await
                .map_err(|e| LlmProxyError::UpstreamHttp(format!("anthropic /v1/models: {e}")))?;
            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "anthropic /v1/models returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let body: Value = resp.json().await.map_err(|e| {
                LlmProxyError::UpstreamHttp(format!("anthropic /v1/models JSON decode: {e}"))
            })?;
            for item in body
                .get("data")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let tier = infer_tier_from_model_id(id);
                let (in_p, out_p, cache_p) = if include_api_pricing {
                    anthropic_pricing_for_model(id)
                } else {
                    (None, None, None)
                };
                models.push(LlmModelSpec {
                    id: id.to_string(),
                    tier: tier.to_string(),
                    default_thinking: default_thinking_for_tier(tier),
                    max_tokens: Some(if tier == "deep" { 16_384 } else { 8_192 }),
                    context_window: Some(200_000),
                    input_cost_per_mtok_usd: in_p,
                    output_cost_per_mtok_usd: out_p,
                    cache_read_cost_per_mtok_usd: cache_p,
                    budget_usd: None,
                    max_requests: None,
                });
            }
            let has_more = body
                .get("has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let last_id = body
                .get("last_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if !has_more || last_id.is_none() {
                break;
            }
            after_id = last_id;
        }

        if models.is_empty() {
            return Ok(plugin.default_models());
        }
        Ok(models)
    })
}

// ---- 1. Anthropic Claude Pro/Max Subscription Plugin (OAuth PKCE) ----

pub struct ClaudeProMaxPlugin;

impl LlmProviderPlugin for ClaudeProMaxPlugin {
    fn kind(&self) -> &'static str {
        "claude-pro-max"
    }

    fn display_name(&self) -> &'static str {
        "Anthropic Claude Pro/Max Subscription (OAuth PKCE)"
    }

    fn protocol(&self) -> &'static str {
        "anthropic"
    }

    fn default_base_url(&self) -> &'static str {
        "https://api.anthropic.com"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_ANTHROPIC_CLAUDE_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        Some("ANTHROPIC_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_ANTHROPIC_CLAUDE_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec!["/v1/".to_string()]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![ProviderAuthMethodSpec {
            id: "oauth".to_string(),
            label: "Claude Pro/Max Subscription (OAuth PKCE browser setup)".to_string(),
            flow: "oauth_pkce".to_string(),
            requires_secret: false,
            prompt_hint: "Paste the callback URL or code#state from claude.ai".to_string(),
        }]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
        vec![
            LlmModelSpec {
                id: "claude-haiku-4-5".to_string(),
                tier: "fast".to_string(),
                default_thinking: None,
                max_tokens: Some(8_192),
                context_window: Some(200_000),
                input_cost_per_mtok_usd: None,
                output_cost_per_mtok_usd: None,
                cache_read_cost_per_mtok_usd: None,
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "claude-sonnet-4-5".to_string(),
                tier: "balanced".to_string(),
                default_thinking: Some("medium".to_string()),
                max_tokens: Some(8_192),
                context_window: Some(200_000),
                input_cost_per_mtok_usd: None,
                output_cost_per_mtok_usd: None,
                cache_read_cost_per_mtok_usd: None,
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "claude-opus-4-6".to_string(),
                tier: "deep".to_string(),
                default_thinking: Some("high".to_string()),
                max_tokens: Some(16_384),
                context_window: Some(200_000),
                input_cost_per_mtok_usd: None,
                output_cost_per_mtok_usd: None,
                cache_read_cost_per_mtok_usd: None,
                budget_usd: None,
                max_requests: None,
            },
        ]
    }

    fn start_oauth(&self) -> Result<OAuthStartSpec, LlmProxyError> {
        let verifier = random_base64url(32)?;
        let challenge = pkce_s256_challenge(&verifier);
        let state = verifier.clone();
        let query = form_encode_pairs(&[
            ("code", "true"),
            ("client_id", ANTHROPIC_OAUTH_CLIENT_ID),
            ("response_type", "code"),
            ("redirect_uri", ANTHROPIC_OAUTH_REDIRECT_URI),
            ("scope", ANTHROPIC_OAUTH_SCOPE),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", &state),
        ]);
        Ok(OAuthStartSpec {
            authorize_url: format!("{ANTHROPIC_OAUTH_AUTHORIZE_URL}?{query}"),
            redirect_uri: ANTHROPIC_OAUTH_REDIRECT_URI.to_string(),
            code_verifier: verifier,
            state,
            prompt: "Paste the redirect URL or code#state from claude.ai".to_string(),
        })
    }

    fn exchange_oauth_code<'a>(
        &'a self,
        http: &'a Client,
        code_input: &'a str,
        code_verifier: &'a str,
        expected_state: Option<&'a str>,
        token_url_override: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthTokenBundle, LlmProxyError>> + Send + 'a>> {
        let expected = expected_state.unwrap_or(code_verifier).to_string();
        let code_input = code_input.to_string();
        let verifier = code_verifier.to_string();
        let token_url = token_url_override
            .unwrap_or(ANTHROPIC_OAUTH_TOKEN_URL)
            .to_string();
        Box::pin(async move {
            let (code, state) = parse_anthropic_oauth_input(&code_input, &expected)?;
            let resp = http
                .post(&token_url)
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .json(&json!({
                    "grant_type": "authorization_code",
                    "client_id": ANTHROPIC_OAUTH_CLIENT_ID,
                    "code": code,
                    "state": state,
                    "redirect_uri": ANTHROPIC_OAUTH_REDIRECT_URI,
                    "code_verifier": verifier,
                }))
                .send()
                .await
                .map_err(|e| {
                    LlmProxyError::UpstreamHttp(format!("claude OAuth token exchange failed: {e}"))
                })?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "claude OAuth token exchange returned HTTP {}: {text}",
                    status.as_u16()
                )));
            }
            let payload: Value = serde_json::from_str(&text).map_err(|e| {
                LlmProxyError::UpstreamHttp(format!("claude OAuth JSON decode: {e}"))
            })?;
            let access_token = payload
                .get("access_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LlmProxyError::UpstreamHttp("claude OAuth response missing access_token".into())
                })?
                .to_string();
            let refresh_token = payload
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LlmProxyError::UpstreamHttp(
                        "claude OAuth response missing refresh_token".into(),
                    )
                })?
                .to_string();
            let account_id = payload
                .get("account")
                .and_then(|a| a.get("uuid").or_else(|| a.get("email_address")))
                .or_else(|| payload.get("organization").and_then(|o| o.get("uuid")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|id| format!("claude-acct:{id}"));
            let expires_in = payload
                .get("expires_in")
                .and_then(Value::as_u64)
                .unwrap_or(3600);
            let expires_at_ms = now_ms().saturating_add(expires_in.saturating_mul(1000));
            Ok(OAuthTokenBundle {
                access_token,
                refresh_token,
                expires_at_ms,
                account_id,
            })
        })
    }

    fn refresh_oauth_token<'a>(
        &'a self,
        http: &'a Client,
        refresh_token: &'a str,
        token_url_override: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthTokenBundle, LlmProxyError>> + Send + 'a>> {
        let refresh = refresh_token.to_string();
        let token_url = token_url_override
            .unwrap_or(ANTHROPIC_OAUTH_TOKEN_URL)
            .to_string();
        Box::pin(async move {
            let resp = http
                .post(&token_url)
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .json(&json!({
                    "grant_type": "refresh_token",
                    "client_id": ANTHROPIC_OAUTH_CLIENT_ID,
                    "refresh_token": refresh,
                }))
                .send()
                .await
                .map_err(|e| {
                    LlmProxyError::UpstreamHttp(format!("claude OAuth token refresh failed: {e}"))
                })?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "claude OAuth token refresh returned HTTP {}: {text}",
                    status.as_u16()
                )));
            }
            let payload: Value = serde_json::from_str(&text).map_err(|e| {
                LlmProxyError::UpstreamHttp(format!("claude OAuth refresh JSON decode: {e}"))
            })?;
            let access_token = payload
                .get("access_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LlmProxyError::UpstreamHttp(
                        "claude OAuth refresh response missing access_token".into(),
                    )
                })?
                .to_string();
            let next_refresh = payload
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(refresh);
            let expires_in = payload
                .get("expires_in")
                .and_then(Value::as_u64)
                .unwrap_or(3600);
            let expires_at_ms = now_ms().saturating_add(expires_in.saturating_mul(1000));
            Ok(OAuthTokenBundle {
                access_token,
                refresh_token: next_refresh,
                expires_at_ms,
                account_id: None,
            })
        })
    }

    fn apply_auth_headers(
        &self,
        auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError> {
        let token = require_secret(self.kind(), auth_kind, secret)?;
        let val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| LlmProxyError::SecretResolution(e.to_string()))?;
        headers.insert(HeaderName::from_static("authorization"), val);
        headers
            .entry("anthropic-version")
            .or_insert_with(|| HeaderValue::from_static("2023-06-01"));
        headers.insert(
            HeaderName::from_static("anthropic-dangerous-direct-browser-access"),
            HeaderValue::from_static("true"),
        );
        headers.insert(
            HeaderName::from_static("x-app"),
            HeaderValue::from_static("cli"),
        );
        headers.insert(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static(ANTHROPIC_CLI_USER_AGENT),
        );
        merge_anthropic_betas(headers);
        Ok(())
    }

    fn prepare_request_body(&self, tail: &str, body_bytes: Vec<u8>) -> Vec<u8> {
        let clean = tail.trim_matches('/');
        if clean != "v1/messages" && clean != "messages" {
            return body_bytes;
        }
        let Ok(mut payload) = serde_json::from_slice::<Value>(&body_bytes) else {
            return body_bytes;
        };
        let Some(obj) = payload.as_object_mut() else {
            return body_bytes;
        };

        let identity_block = json!({
            "type": "text",
            "text": CLAUDE_CODE_SYSTEM_IDENTITY,
        });

        match obj.get_mut("system") {
            Some(Value::Array(blocks)) => {
                let already_present = blocks.first().is_some_and(|first| {
                    first.get("text").and_then(Value::as_str) == Some(CLAUDE_CODE_SYSTEM_IDENTITY)
                });
                if already_present {
                    return body_bytes;
                }
                blocks.insert(0, identity_block);
            }
            Some(Value::String(existing)) => {
                if existing == CLAUDE_CODE_SYSTEM_IDENTITY {
                    obj.insert("system".to_string(), Value::Array(vec![identity_block]));
                } else {
                    let prev = existing.clone();
                    obj.insert(
                        "system".to_string(),
                        Value::Array(vec![
                            identity_block,
                            json!({ "type": "text", "text": prev }),
                        ]),
                    );
                }
            }
            None | Some(Value::Null) => {
                obj.insert("system".to_string(), Value::Array(vec![identity_block]));
            }
            _ => return body_bytes,
        }

        serde_json::to_vec(&payload).unwrap_or(body_bytes)
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        discover_anthropic_models(
            self,
            http,
            base_url,
            auth_kind,
            secret,
            extra_headers,
            false,
        )
    }
}

// ---- 2. Anthropic Console API Plugin (API Key) ----

pub struct AnthropicPlugin;

impl LlmProviderPlugin for AnthropicPlugin {
    fn kind(&self) -> &'static str {
        "anthropic"
    }

    fn display_name(&self) -> &'static str {
        "Anthropic Console API (API Key)"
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
        vec![ProviderAuthMethodSpec {
            id: "api_key".to_string(),
            label: "Anthropic Console API Key (x-api-key)".to_string(),
            flow: "secret".to_string(),
            requires_secret: true,
            prompt_hint: "Enter Anthropic Console API key (sk-ant-...)".to_string(),
        }]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
        vec![
            LlmModelSpec {
                id: "claude-haiku-4-5".to_string(),
                tier: "fast".to_string(),
                default_thinking: None,
                max_tokens: Some(8_192),
                context_window: Some(200_000),
                input_cost_per_mtok_usd: Some(0.8),
                output_cost_per_mtok_usd: Some(4.0),
                cache_read_cost_per_mtok_usd: Some(0.08),
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "claude-sonnet-4-5".to_string(),
                tier: "balanced".to_string(),
                default_thinking: Some("medium".to_string()),
                max_tokens: Some(8_192),
                context_window: Some(200_000),
                input_cost_per_mtok_usd: Some(3.0),
                output_cost_per_mtok_usd: Some(15.0),
                cache_read_cost_per_mtok_usd: Some(0.3),
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "claude-opus-4-6".to_string(),
                tier: "deep".to_string(),
                default_thinking: Some("high".to_string()),
                max_tokens: Some(16_384),
                context_window: Some(200_000),
                input_cost_per_mtok_usd: Some(15.0),
                output_cost_per_mtok_usd: Some(75.0),
                cache_read_cost_per_mtok_usd: Some(1.5),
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
        let key = require_secret(self.kind(), auth_kind, secret)?;
        let val = HeaderValue::from_str(key)
            .map_err(|e| LlmProxyError::SecretResolution(e.to_string()))?;
        headers.insert(HeaderName::from_static("x-api-key"), val);
        headers
            .entry("anthropic-version")
            .or_insert_with(|| HeaderValue::from_static("2023-06-01"));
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
        discover_anthropic_models(self, http, base_url, auth_kind, secret, extra_headers, true)
    }
}

// ---- 3. OpenAI ChatGPT/Codex Subscription Plugin (OAuth PKCE) ----

pub struct OpenAiCodexPlugin;

impl LlmProviderPlugin for OpenAiCodexPlugin {
    fn kind(&self) -> &'static str {
        "openai-codex"
    }

    fn display_name(&self) -> &'static str {
        "OpenAI ChatGPT/Codex Subscription (OAuth PKCE)"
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
        Some("OPENAI_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_OPENAI_CODEX_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec![
            "/codex/".to_string(),
            "/v1/".to_string(),
            "/responses".to_string(),
        ]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![ProviderAuthMethodSpec {
            id: "oauth".to_string(),
            label: "ChatGPT Plus/Pro / Codex Subscription (OAuth PKCE browser setup)".to_string(),
            flow: "oauth_pkce".to_string(),
            requires_secret: false,
            prompt_hint: "Paste the final redirect URL or authorization code from auth.openai.com"
                .to_string(),
        }]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
        vec![
            LlmModelSpec {
                id: "gpt-5.1-codex-mini".to_string(),
                tier: "fast".to_string(),
                default_thinking: Some("low".to_string()),
                max_tokens: Some(16_384),
                context_window: Some(272_000),
                input_cost_per_mtok_usd: None,
                output_cost_per_mtok_usd: None,
                cache_read_cost_per_mtok_usd: None,
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "gpt-5.3-codex".to_string(),
                tier: "balanced".to_string(),
                default_thinking: Some("medium".to_string()),
                max_tokens: Some(16_384),
                context_window: Some(272_000),
                input_cost_per_mtok_usd: None,
                output_cost_per_mtok_usd: None,
                cache_read_cost_per_mtok_usd: None,
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "gpt-5.4".to_string(),
                tier: "deep".to_string(),
                default_thinking: Some("high".to_string()),
                max_tokens: Some(32_768),
                context_window: Some(272_000),
                input_cost_per_mtok_usd: None,
                output_cost_per_mtok_usd: None,
                cache_read_cost_per_mtok_usd: None,
                budget_usd: None,
                max_requests: None,
            },
        ]
    }

    fn start_oauth(&self) -> Result<OAuthStartSpec, LlmProxyError> {
        let verifier = random_base64url(32)?;
        let challenge = pkce_s256_challenge(&verifier);
        let state = random_base64url(16)?;
        let query = form_encode_pairs(&[
            ("client_id", OPENAI_CODEX_CLIENT_ID),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("codex_cli_simplified_flow", "true"),
            ("id_token_add_organizations", "true"),
            ("originator", "psi"),
            ("redirect_uri", OPENAI_CODEX_REDIRECT_URI),
            ("response_type", "code"),
            ("scope", OPENAI_CODEX_SCOPE),
            ("state", &state),
        ]);
        Ok(OAuthStartSpec {
            authorize_url: format!("{OPENAI_CODEX_AUTHORIZE_URL}?{query}"),
            redirect_uri: OPENAI_CODEX_REDIRECT_URI.to_string(),
            code_verifier: verifier,
            state,
            prompt: "Paste the final redirect URL or authorization code from auth.openai.com"
                .to_string(),
        })
    }

    fn exchange_oauth_code<'a>(
        &'a self,
        http: &'a Client,
        code_input: &'a str,
        code_verifier: &'a str,
        expected_state: Option<&'a str>,
        token_url_override: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthTokenBundle, LlmProxyError>> + Send + 'a>> {
        let expected = expected_state.unwrap_or("").to_string();
        let code_input = code_input.to_string();
        let verifier = code_verifier.to_string();
        let token_url = token_url_override
            .unwrap_or(OPENAI_CODEX_TOKEN_URL)
            .to_string();
        Box::pin(async move {
            let (code, _state) = parse_oauth_callback_input(&code_input, &expected, false)?;
            let form = form_encode_pairs(&[
                ("grant_type", "authorization_code"),
                ("client_id", OPENAI_CODEX_CLIENT_ID),
                ("code", &code),
                ("code_verifier", &verifier),
                ("redirect_uri", OPENAI_CODEX_REDIRECT_URI),
            ]);
            let resp = http
                .post(&token_url)
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(form)
                .send()
                .await
                .map_err(|e| {
                    LlmProxyError::UpstreamHttp(format!(
                        "openai-codex OAuth token exchange failed: {e}"
                    ))
                })?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "openai-codex OAuth token exchange returned HTTP {}: {text}",
                    status.as_u16()
                )));
            }
            let payload: Value = serde_json::from_str(&text).map_err(|e| {
                LlmProxyError::UpstreamHttp(format!("openai-codex OAuth JSON decode: {e}"))
            })?;
            let access_token = payload
                .get("access_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LlmProxyError::UpstreamHttp(
                        "openai-codex OAuth response missing access_token".into(),
                    )
                })?
                .to_string();
            let refresh_token = payload
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LlmProxyError::UpstreamHttp(
                        "openai-codex OAuth response missing refresh_token".into(),
                    )
                })?
                .to_string();
            let Some(codex_account_id) = extract_openai_codex_account_id(&access_token) else {
                return Err(LlmProxyError::UpstreamHttp(
                    "openai-codex access_token JWT did not contain chatgpt_account_id".into(),
                ));
            };
            let expires_in = payload
                .get("expires_in")
                .and_then(Value::as_u64)
                .unwrap_or(3600);
            let expires_at_ms = now_ms().saturating_add(expires_in.saturating_mul(1000));
            Ok(OAuthTokenBundle {
                access_token,
                refresh_token,
                expires_at_ms,
                account_id: Some(format!("codex-acct:{codex_account_id}")),
            })
        })
    }

    fn refresh_oauth_token<'a>(
        &'a self,
        http: &'a Client,
        refresh_token: &'a str,
        token_url_override: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthTokenBundle, LlmProxyError>> + Send + 'a>> {
        let refresh = refresh_token.to_string();
        let token_url = token_url_override
            .unwrap_or(OPENAI_CODEX_TOKEN_URL)
            .to_string();
        Box::pin(async move {
            let form = form_encode_pairs(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh),
                ("client_id", OPENAI_CODEX_CLIENT_ID),
            ]);
            let resp = http
                .post(&token_url)
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(form)
                .send()
                .await
                .map_err(|e| {
                    LlmProxyError::UpstreamHttp(format!(
                        "openai-codex OAuth token refresh failed: {e}"
                    ))
                })?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "openai-codex OAuth token refresh returned HTTP {}: {text}",
                    status.as_u16()
                )));
            }
            let payload: Value = serde_json::from_str(&text).map_err(|e| {
                LlmProxyError::UpstreamHttp(format!("openai-codex OAuth refresh JSON decode: {e}"))
            })?;
            let access_token = payload
                .get("access_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LlmProxyError::UpstreamHttp(
                        "openai-codex OAuth refresh response missing access_token".into(),
                    )
                })?
                .to_string();
            let next_refresh = payload
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(refresh);
            let expires_in = payload
                .get("expires_in")
                .and_then(Value::as_u64)
                .unwrap_or(3600);
            let expires_at_ms = now_ms().saturating_add(expires_in.saturating_mul(1000));
            Ok(OAuthTokenBundle {
                access_token,
                refresh_token: next_refresh,
                expires_at_ms,
                account_id: None,
            })
        })
    }

    fn apply_auth_headers(
        &self,
        auth_kind: &str,
        secret: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<(), LlmProxyError> {
        let token = require_secret(self.kind(), auth_kind, secret)?;
        let val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| LlmProxyError::SecretResolution(e.to_string()))?;
        headers.insert(HeaderName::from_static("authorization"), val);
        if let Some(account_id) = extract_openai_codex_account_id(token) {
            if let Ok(hdr_val) = HeaderValue::from_str(&account_id) {
                headers.insert(HeaderName::from_static("chatgpt-account-id"), hdr_val);
            }
        }
        headers.insert(
            HeaderName::from_static("originator"),
            HeaderValue::from_static("psi"),
        );
        headers.insert(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("psi"),
        );
        headers
            .entry("openai-beta")
            .or_insert_with(|| HeaderValue::from_static("responses=experimental"));
        Ok(())
    }

    fn discover_models<'a>(
        &'a self,
        _http: &'a Client,
        _base_url: &'a str,
        _auth_kind: &'a str,
        _secret: Option<&'a str>,
        _extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        // ChatGPT Codex backend does not expose a standard public /v1/models catalog; return
        // the curated Codex model set directly.
        Box::pin(async move { Ok(self.default_models()) })
    }
}

// ---- 4. OpenAI Platform API Plugin (API Key) ----

pub struct OpenAiPlugin;

impl LlmProviderPlugin for OpenAiPlugin {
    fn kind(&self) -> &'static str {
        "openai"
    }

    fn display_name(&self) -> &'static str {
        "OpenAI Platform API (API Key)"
    }

    fn protocol(&self) -> &'static str {
        "openai"
    }

    fn default_base_url(&self) -> &'static str {
        "https://api.openai.com/v1"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_OPENAI_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        Some("OPENAI_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_OPENAI_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec![
            "/v1/".to_string(),
            "/responses".to_string(),
            "/chat/".to_string(),
            "/models".to_string(),
            "/embeddings".to_string(),
        ]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![ProviderAuthMethodSpec {
            id: "api_key".to_string(),
            label: "OpenAI Platform API Key (Bearer)".to_string(),
            flow: "secret".to_string(),
            requires_secret: true,
            prompt_hint: "Enter OpenAI Platform API key (sk-...)".to_string(),
        }]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
        vec![
            LlmModelSpec {
                id: "gpt-4.1-mini".to_string(),
                tier: "fast".to_string(),
                default_thinking: None,
                max_tokens: Some(16_384),
                context_window: Some(1_000_000),
                input_cost_per_mtok_usd: Some(0.4),
                output_cost_per_mtok_usd: Some(1.6),
                cache_read_cost_per_mtok_usd: Some(0.1),
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "gpt-4.1".to_string(),
                tier: "balanced".to_string(),
                default_thinking: Some("medium".to_string()),
                max_tokens: Some(16_384),
                context_window: Some(1_000_000),
                input_cost_per_mtok_usd: Some(2.0),
                output_cost_per_mtok_usd: Some(8.0),
                cache_read_cost_per_mtok_usd: Some(0.5),
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "o3".to_string(),
                tier: "deep".to_string(),
                default_thinking: Some("high".to_string()),
                max_tokens: Some(32_768),
                context_window: Some(200_000),
                input_cost_per_mtok_usd: Some(2.0),
                output_cost_per_mtok_usd: Some(8.0),
                cache_read_cost_per_mtok_usd: Some(0.5),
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
        let key = require_secret(self.kind(), auth_kind, secret)?;
        let val = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|e| LlmProxyError::SecretResolution(e.to_string()))?;
        headers.insert(HeaderName::from_static("authorization"), val);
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
        let base = base_url.trim_end_matches('/').to_string();
        let auth_kind = auth_kind.to_string();
        let secret = secret.map(str::to_string);
        let extra = extra_headers.clone();
        Box::pin(async move {
            let mut hdrs = HeaderMap::new();
            self.apply_auth_headers(&auth_kind, secret.as_deref(), &mut hdrs)?;
            apply_extra_headers(&mut hdrs, &extra)?;

            let url = format!("{base}/models");
            let resp = http
                .get(&url)
                .headers(hdrs)
                .send()
                .await
                .map_err(|e| LlmProxyError::UpstreamHttp(format!("openai /models: {e}")))?;
            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "openai /models returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| LlmProxyError::UpstreamHttp(format!("openai /models JSON: {e}")))?;
            let mut out = Vec::new();
            for item in body
                .get("data")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let lower = id.to_ascii_lowercase();
                if !lower.starts_with("gpt-")
                    && !lower.starts_with("o1")
                    && !lower.starts_with("o3")
                    && !lower.starts_with("o4")
                    && !lower.contains("codex")
                {
                    continue;
                }
                let tier = infer_tier_from_model_id(id);
                out.push(LlmModelSpec {
                    id: id.to_string(),
                    tier: tier.to_string(),
                    default_thinking: default_thinking_for_tier(tier),
                    max_tokens: Some(16_384),
                    context_window: Some(200_000),
                    input_cost_per_mtok_usd: None,
                    output_cost_per_mtok_usd: None,
                    cache_read_cost_per_mtok_usd: None,
                    budget_usd: None,
                    max_requests: None,
                });
            }
            if out.is_empty() {
                return Ok(self.default_models());
            }
            Ok(out)
        })
    }
}

// ---- 5. Google Gemini API Plugin (API Key only; no AI Ultra OAuth) ----

pub struct GeminiPlugin;

fn gemini_pricing_for_model(id: &str) -> (Option<f64>, Option<f64>, Option<f64>) {
    let lower = id.to_ascii_lowercase();
    if lower.contains("pro") {
        (Some(1.25), Some(10.0), Some(0.31))
    } else if lower.contains("flash-lite") {
        (Some(0.10), Some(0.40), Some(0.025))
    } else if lower.contains("flash") {
        (Some(0.30), Some(2.50), Some(0.075))
    } else {
        (None, None, None)
    }
}

impl LlmProviderPlugin for GeminiPlugin {
    fn kind(&self) -> &'static str {
        "gemini"
    }

    fn display_name(&self) -> &'static str {
        "Google Gemini API (API Key)"
    }

    fn protocol(&self) -> &'static str {
        "gemini"
    }

    fn default_base_url(&self) -> &'static str {
        "https://generativelanguage.googleapis.com/v1beta"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_GEMINI_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        Some("GEMINI_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_GEMINI_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec![
            "/v1beta/".to_string(),
            "/v1/".to_string(),
            "/models".to_string(),
        ]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![ProviderAuthMethodSpec {
            id: "api_key".to_string(),
            label: "Google Gemini API Key (x-goog-api-key)".to_string(),
            flow: "secret".to_string(),
            requires_secret: true,
            prompt_hint: "Enter Google Gemini API key (AIza...)".to_string(),
        }]
    }

    fn default_models(&self) -> Vec<LlmModelSpec> {
        vec![
            LlmModelSpec {
                id: "gemini-2.5-flash-lite".to_string(),
                tier: "fast".to_string(),
                default_thinking: None,
                max_tokens: Some(65_536),
                context_window: Some(1_048_576),
                input_cost_per_mtok_usd: Some(0.10),
                output_cost_per_mtok_usd: Some(0.40),
                cache_read_cost_per_mtok_usd: Some(0.025),
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "gemini-2.5-flash".to_string(),
                tier: "balanced".to_string(),
                default_thinking: Some("medium".to_string()),
                max_tokens: Some(65_536),
                context_window: Some(1_048_576),
                input_cost_per_mtok_usd: Some(0.30),
                output_cost_per_mtok_usd: Some(2.50),
                cache_read_cost_per_mtok_usd: Some(0.075),
                budget_usd: None,
                max_requests: None,
            },
            LlmModelSpec {
                id: "gemini-2.5-pro".to_string(),
                tier: "deep".to_string(),
                default_thinking: Some("high".to_string()),
                max_tokens: Some(65_536),
                context_window: Some(1_048_576),
                input_cost_per_mtok_usd: Some(1.25),
                output_cost_per_mtok_usd: Some(10.0),
                cache_read_cost_per_mtok_usd: Some(0.31),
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
        let key = require_secret(self.kind(), auth_kind, secret)?;
        let val = HeaderValue::from_str(key)
            .map_err(|e| LlmProxyError::SecretResolution(e.to_string()))?;
        headers.insert(HeaderName::from_static("x-goog-api-key"), val);
        Ok(())
    }

    fn validate_credential<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<(), LlmProxyError>> + Send + 'a>> {
        let base = base_url.trim_end_matches('/').to_string();
        let auth_kind = auth_kind.to_string();
        let secret = secret.map(str::to_string);
        let extra = extra_headers.clone();
        Box::pin(async move {
            let mut hdrs = HeaderMap::new();
            self.apply_auth_headers(&auth_kind, secret.as_deref(), &mut hdrs)?;
            apply_extra_headers(&mut hdrs, &extra)?;

            let url = format!("{base}/models?pageSize=1");
            let resp =
                http.get(&url).headers(hdrs).send().await.map_err(|e| {
                    LlmProxyError::UpstreamHttp(format!("gemini /models check: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "gemini API key validation failed with HTTP {}",
                    resp.status().as_u16()
                )));
            }
            Ok(())
        })
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        let base = base_url.trim_end_matches('/').to_string();
        let auth_kind = auth_kind.to_string();
        let secret = secret.map(str::to_string);
        let extra = extra_headers.clone();
        Box::pin(async move {
            let mut hdrs = HeaderMap::new();
            self.apply_auth_headers(&auth_kind, secret.as_deref(), &mut hdrs)?;
            apply_extra_headers(&mut hdrs, &extra)?;

            let url = format!("{base}/models?pageSize=1000");
            let resp = http
                .get(&url)
                .headers(hdrs)
                .send()
                .await
                .map_err(|e| LlmProxyError::UpstreamHttp(format!("gemini /models: {e}")))?;
            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "gemini /models returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| LlmProxyError::UpstreamHttp(format!("gemini /models JSON: {e}")))?;
            let mut out = Vec::new();
            for item in body
                .get("models")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let supports_generate = item
                    .get("supportedGenerationMethods")
                    .and_then(Value::as_array)
                    .is_some_and(|methods| {
                        methods
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|m| m == "generateContent")
                    });
                if !supports_generate {
                    continue;
                }
                let Some(raw_name) = item
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let id = raw_name.strip_prefix("models/").unwrap_or(raw_name);
                if !id.to_ascii_lowercase().contains("gemini") {
                    continue;
                }
                let tier = infer_tier_from_model_id(id);
                let context_window = item
                    .get("inputTokenLimit")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok());
                let max_tokens = item
                    .get("outputTokenLimit")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok());
                let (in_p, out_p, cache_p) = gemini_pricing_for_model(id);
                out.push(LlmModelSpec {
                    id: id.to_string(),
                    tier: tier.to_string(),
                    default_thinking: default_thinking_for_tier(tier),
                    max_tokens,
                    context_window,
                    input_cost_per_mtok_usd: in_p,
                    output_cost_per_mtok_usd: out_p,
                    cache_read_cost_per_mtok_usd: cache_p,
                    budget_usd: None,
                    max_requests: None,
                });
            }
            if out.is_empty() {
                return Ok(self.default_models());
            }
            Ok(out)
        })
    }
}

// ---- 6. Refuseless Plugin (API Key validated via /v1/credits + live /v1/models) ----

pub struct RefuselessPlugin;

fn parse_refuseless_default_thinking(item: &Value) -> Option<String> {
    let supported: Vec<String> = item
        .get("reasoning_efforts")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .collect()
        })
        .unwrap_or_default();

    let non_off: Vec<&str> = supported
        .iter()
        .map(String::as_str)
        .filter(|lvl| *lvl != "off")
        .collect();
    if non_off.is_empty() {
        return None;
    }

    if let Some(default_lvl) = item
        .get("reasoning_default")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(str::to_ascii_lowercase)
    {
        if default_lvl != "off" && non_off.contains(&default_lvl.as_str()) {
            return Some(default_lvl);
        }
    }

    for preferred in ["high", "medium", "low", "max"] {
        if non_off.contains(&preferred) {
            return Some(preferred.to_string());
        }
    }
    non_off.first().map(|s| (*s).to_string())
}

impl LlmProviderPlugin for RefuselessPlugin {
    fn kind(&self) -> &'static str {
        "refuseless"
    }

    fn display_name(&self) -> &'static str {
        "Refuseless (API Key)"
    }

    fn protocol(&self) -> &'static str {
        "openai"
    }

    fn default_base_url(&self) -> &'static str {
        "https://api.refuseless.com/v1"
    }

    fn base_url_env(&self) -> &'static str {
        "PSI_REFUSELESS_BASE_URL"
    }

    fn api_key_env(&self) -> Option<&'static str> {
        Some("REFUSELESS_API_KEY")
    }

    fn model_env(&self) -> Option<&'static str> {
        Some("PSI_REFUSELESS_MODEL")
    }

    fn allowed_path_prefixes(&self) -> Vec<String> {
        vec![
            "/v1/".to_string(),
            "/chat/".to_string(),
            "/models".to_string(),
            "/credits".to_string(),
            "/responses".to_string(),
        ]
    }

    fn auth_methods(&self) -> Vec<ProviderAuthMethodSpec> {
        vec![ProviderAuthMethodSpec {
            id: "api_key".to_string(),
            label: "Refuseless API Key (Bearer; validated via /v1/credits)".to_string(),
            flow: "secret".to_string(),
            requires_secret: true,
            prompt_hint: "Enter Refuseless API key".to_string(),
        }]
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
        let key = require_secret(self.kind(), auth_kind, secret)?;
        let val = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|e| LlmProxyError::SecretResolution(e.to_string()))?;
        headers.insert(HeaderName::from_static("authorization"), val);
        Ok(())
    }

    fn validate_credential<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<(), LlmProxyError>> + Send + 'a>> {
        let base = base_url.trim_end_matches('/').to_string();
        let auth_kind = auth_kind.to_string();
        let secret = secret.map(str::to_string);
        let extra = extra_headers.clone();
        Box::pin(async move {
            let mut hdrs = HeaderMap::new();
            self.apply_auth_headers(&auth_kind, secret.as_deref(), &mut hdrs)?;
            apply_extra_headers(&mut hdrs, &extra)?;

            let url = format!("{base}/credits");
            let resp =
                http.get(&url).headers(hdrs).send().await.map_err(|e| {
                    LlmProxyError::UpstreamHttp(format!("refuseless /credits: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "refuseless /credits rejected credential with HTTP {}",
                    resp.status().as_u16()
                )));
            }
            Ok(())
        })
    }

    fn discover_models<'a>(
        &'a self,
        http: &'a Client,
        base_url: &'a str,
        auth_kind: &'a str,
        secret: Option<&'a str>,
        extra_headers: &'a BTreeMap<String, String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LlmModelSpec>, LlmProxyError>> + Send + 'a>> {
        let base = base_url.trim_end_matches('/').to_string();
        let auth_kind = auth_kind.to_string();
        let secret = secret.map(str::to_string);
        let extra = extra_headers.clone();
        Box::pin(async move {
            let mut hdrs = HeaderMap::new();
            self.apply_auth_headers(&auth_kind, secret.as_deref(), &mut hdrs)?;
            apply_extra_headers(&mut hdrs, &extra)?;

            let url = format!("{base}/models");
            let resp = http
                .get(&url)
                .headers(hdrs)
                .send()
                .await
                .map_err(|e| LlmProxyError::UpstreamHttp(format!("refuseless /models: {e}")))?;
            if !resp.status().is_success() {
                return Err(LlmProxyError::UpstreamHttp(format!(
                    "refuseless /models returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let body: Value = resp.json().await.map_err(|e| {
                LlmProxyError::UpstreamHttp(format!("refuseless /models JSON: {e}"))
            })?;

            let mut out = Vec::new();
            for item in body
                .get("data")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let context_window = item
                    .get("context_length")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .unwrap_or(REFUSELESS_DEFAULT_CONTEXT);
                let max_tokens = context_window.min(REFUSELESS_MAX_OUTPUT_TOKENS);
                let default_thinking = parse_refuseless_default_thinking(item);
                let tier = if default_thinking.is_some() {
                    "deep"
                } else {
                    infer_tier_from_model_id(id)
                };
                out.push(LlmModelSpec {
                    id: id.to_string(),
                    tier: tier.to_string(),
                    default_thinking,
                    max_tokens: Some(max_tokens),
                    context_window: Some(context_window),
                    input_cost_per_mtok_usd: None,
                    output_cost_per_mtok_usd: None,
                    cache_read_cost_per_mtok_usd: None,
                    budget_usd: None,
                    max_requests: None,
                });
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_registry_contains_exact_six_providers() {
        let reg = LlmPluginRegistry::with_builtins();
        let kinds: Vec<String> = reg.list_metadata().into_iter().map(|m| m.kind).collect();
        assert_eq!(
            kinds,
            vec![
                "anthropic".to_string(),
                "claude-pro-max".to_string(),
                "gemini".to_string(),
                "openai".to_string(),
                "openai-codex".to_string(),
                "refuseless".to_string(),
            ]
        );
    }

    #[test]
    fn claude_pro_max_and_openai_codex_generate_pkce_specs() {
        let claude = ClaudeProMaxPlugin.start_oauth().expect("claude oauth");
        assert!(
            claude
                .authorize_url
                .starts_with("https://claude.ai/oauth/authorize?")
        );
        assert!(claude.authorize_url.contains("code_challenge_method=S256"));
        assert_eq!(claude.redirect_uri, "http://localhost:53692/callback");

        let codex = OpenAiCodexPlugin.start_oauth().expect("codex oauth");
        assert!(
            codex
                .authorize_url
                .starts_with("https://auth.openai.com/oauth/authorize?")
        );
        assert!(codex.authorize_url.contains("code_challenge_method=S256"));
        assert!(
            codex
                .authorize_url
                .contains("codex_cli_simplified_flow=true")
        );
        assert_eq!(codex.redirect_uri, "http://localhost:1455/auth/callback");
        assert_ne!(codex.state, codex.code_verifier);
    }

    #[test]
    fn extracts_openai_codex_chatgpt_account_id_from_jwt() {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD
            .encode(r#"{"https://api.openai.com/auth":{"chatgpt_account_id":"acct_codex_42"}}"#);
        let jwt = format!("{header}.{payload}.sig");
        assert_eq!(
            extract_openai_codex_account_id(&jwt).as_deref(),
            Some("acct_codex_42")
        );

        let mut hdrs = HeaderMap::new();
        OpenAiCodexPlugin
            .apply_auth_headers("oauth", Some(&jwt), &mut hdrs)
            .expect("headers");
        assert_eq!(
            hdrs.get("chatgpt-account-id").and_then(|v| v.to_str().ok()),
            Some("acct_codex_42")
        );
        assert_eq!(
            hdrs.get("originator").and_then(|v| v.to_str().ok()),
            Some("psi")
        );
    }

    #[test]
    fn parses_anthropic_oauth_input_variants() {
        let (code, state) = parse_anthropic_oauth_input(
            "http://localhost:53692/callback?code=abc123&state=verifier-1",
            "verifier-1",
        )
        .expect("redirect url");
        assert_eq!(code, "abc123");
        assert_eq!(state, "verifier-1");

        let (code2, state2) =
            parse_anthropic_oauth_input("abc123#verifier-1", "verifier-1").expect("code#state");
        assert_eq!(code2, "abc123");
        assert_eq!(state2, "verifier-1");

        assert!(parse_anthropic_oauth_input("abc123#wrong-state", "verifier-1").is_err());
    }

    #[test]
    fn claude_pro_max_prepends_system_identity_idempotently() {
        let raw = br#"{"model":"claude-sonnet-4-6","system":"Be concise.","messages":[]}"#;
        let shaped = ClaudeProMaxPlugin.prepare_request_body("v1/messages", raw.to_vec());
        let parsed: Value = serde_json::from_slice(&shaped).expect("json");
        let sys = parsed["system"].as_array().expect("system array");
        assert_eq!(sys.len(), 2);
        assert_eq!(sys[0]["text"], CLAUDE_CODE_SYSTEM_IDENTITY);
        assert_eq!(sys[1]["text"], "Be concise.");

        // Second pass is idempotent (no duplicate block).
        let shaped_again = ClaudeProMaxPlugin.prepare_request_body("v1/messages", shaped.clone());
        assert_eq!(shaped_again, shaped);

        // Plain Anthropic Console API leaves request bytes untouched.
        let api_bytes = AnthropicPlugin.prepare_request_body("v1/messages", raw.to_vec());
        assert_eq!(api_bytes, raw);
    }
}
