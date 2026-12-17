pub mod llm_shim;
pub use llm_shim::LlmLoopbackShim;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::Duration;

use reqwest::{Client, Identity, Method};
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("invalid server URL (expected http:// or https://): {0}")]
    InvalidUrl(String),
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("server returned HTTP {status}: {body}")]
    Server { status: u16, body: String },
    #[error("invalid argument: {0}")]
    InvalidArg(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<reqwest::Error> for CliError {
    fn from(err: reqwest::Error) -> Self {
        CliError::Http(error_chain(&err))
    }
}

/// Format `err` and its `source()` chain. reqwest's own message omits the cause, such as a
/// connect timeout, a refused connection, or a TLS verification failure.
pub fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut msg = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        msg.push_str(": ");
        msg.push_str(&cause.to_string());
        source = cause.source();
    }
    msg
}

/// Bounds TCP and TLS connection setup. Without it, a request to an unreachable control plane
/// blocks for the kernel SYN retry period of about two minutes.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct ClientConnectionConfig {
    pub server: String,
    pub tls_ca: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

#[derive(Clone)]
pub struct VakhtaClient {
    base_url: String,
    http: Client,
}

fn ensure_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = aws_lc_rs::default_provider().install_default();
    });
}

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, CliError> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|err| {
        CliError::InvalidArg(format!("read PEM certificate {}: {err}", path.display()))
    })?;
    let mut certs = Vec::new();
    for item in iter {
        let cert = item.map_err(|err| {
            CliError::InvalidArg(format!("decode PEM certificate {}: {err}", path.display()))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(CliError::InvalidArg(format!(
            "certificate file {} contains no certificates",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_pem_key(path: &Path) -> Result<PrivateKeyDer<'static>, CliError> {
    PrivateKeyDer::from_pem_file(path).map_err(|err| {
        CliError::InvalidArg(format!("read PEM private key {}: {err}", path.display()))
    })
}

fn parse_pem_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, CliError> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| CliError::InvalidArg(format!("decode in-memory PEM certificate: {err}")))?;
    if chain.is_empty() {
        return Err(CliError::InvalidArg(
            "in-memory PEM certificate chain is empty".to_string(),
        ));
    }
    Ok(chain)
}

fn parse_pem_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, CliError> {
    PrivateKeyDer::from_pem_slice(pem)
        .map_err(|err| CliError::InvalidArg(format!("decode in-memory PEM private key: {err}")))
}

enum ClientIdentity<'a> {
    None,
    Files { cert: &'a Path, key: &'a Path },
    Pem { cert: &'a str, key: &'a str },
}

fn build_http_client(
    server: &str,
    tls_ca: Option<&Path>,
    client_identity: ClientIdentity<'_>,
) -> Result<VakhtaClient, CliError> {
    let base_url = server.trim().trim_end_matches('/').to_string();
    if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
        return Err(CliError::InvalidUrl(server.to_string()));
    }

    ensure_crypto_provider();
    let mut builder = Client::builder().connect_timeout(CONNECT_TIMEOUT);

    if let Some(ca_path) = tls_ca {
        let ca_certs = load_pem_certs(ca_path)?;
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| CliError::InvalidArg(format!("invalid CA certificate: {err}")))?;
        }
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            kx_group::X25519MLKEM768,
            kx_group::MLKEM1024,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP384R1,
        ];
        provider.cipher_suites = vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        let tls_builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| CliError::Http(format!("configure TLS 1.3 client: {err}")))?
            .with_root_certificates(roots);
        let mut tls_cfg = match client_identity {
            ClientIdentity::None => tls_builder.with_no_client_auth(),
            ClientIdentity::Files { cert, key } => {
                let chain = load_pem_certs(cert)?;
                let priv_key = load_pem_key(key)?;
                tls_builder
                    .with_client_auth_cert(chain, priv_key)
                    .map_err(|err| {
                        CliError::InvalidArg(format!("invalid client mTLS key: {err}"))
                    })?
            }
            ClientIdentity::Pem { cert, key } => {
                let chain = parse_pem_certs(cert.as_bytes())?;
                let priv_key = parse_pem_key(key.as_bytes())?;
                tls_builder
                    .with_client_auth_cert(chain, priv_key)
                    .map_err(|err| {
                        CliError::InvalidArg(format!("invalid client mTLS key: {err}"))
                    })?
            }
        };
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        builder = builder.use_preconfigured_tls(tls_cfg);
    } else {
        match client_identity {
            ClientIdentity::None => {}
            ClientIdentity::Files { cert, key } => {
                let mut combined = fs::read(cert)?;
                combined.push(b'\n');
                combined.extend_from_slice(&fs::read(key)?);
                let identity = Identity::from_pem(&combined).map_err(|err| {
                    CliError::InvalidArg(format!("load mTLS client identity PEM: {err}"))
                })?;
                builder = builder.identity(identity);
            }
            ClientIdentity::Pem { cert, key } => {
                let mut combined = cert.as_bytes().to_vec();
                combined.push(b'\n');
                combined.extend_from_slice(key.as_bytes());
                let identity = Identity::from_pem(&combined).map_err(|err| {
                    CliError::InvalidArg(format!("load in-memory mTLS identity PEM: {err}"))
                })?;
                builder = builder.identity(identity);
            }
        }
    }

    let http = builder
        .build()
        .map_err(|err| CliError::Http(format!("build HTTP client: {err}")))?;
    Ok(VakhtaClient { base_url, http })
}

fn apply_headers(
    mut req: reqwest::RequestBuilder,
    extra_headers: &[(&str, String)],
) -> reqwest::RequestBuilder {
    for (name, value) in extra_headers {
        req = req.header(*name, value.as_str());
    }
    req
}

impl VakhtaClient {
    pub fn connect(cfg: &ClientConnectionConfig) -> Result<Self, CliError> {
        let client_identity = match (&cfg.tls_cert, &cfg.tls_key) {
            (Some(cert), Some(key)) => ClientIdentity::Files {
                cert: cert.as_path(),
                key: key.as_path(),
            },
            (None, None) => ClientIdentity::None,
            _ => {
                return Err(CliError::InvalidArg(
                    "--tls-cert and --tls-key must both be provided".to_string(),
                ));
            }
        };
        build_http_client(&cfg.server, cfg.tls_ca.as_deref(), client_identity)
    }

    /// Build an mTLS client from in-memory PEM certificate chain and private key strings.
    pub fn connect_with_pem(
        server: &str,
        tls_ca: Option<&Path>,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<Self, CliError> {
        build_http_client(
            server,
            tls_ca,
            ClientIdentity::Pem {
                cert: cert_pem,
                key: key_pem,
            },
        )
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    pub fn http(&self) -> &Client {
        &self.http
    }

    pub fn for_test(base_url: impl Into<String>) -> Self {
        ensure_crypto_provider();
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: Client::new(),
        }
    }

    async fn send_checked(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, CliError> {
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = resp.bytes().await.unwrap_or_default();
            return Err(CliError::Server {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        Ok(resp)
    }

    pub async fn open_sse(
        &self,
        path: &str,
        extra_headers: &[(&str, String)],
    ) -> Result<reqwest::Response, CliError> {
        let req = apply_headers(
            self.http
                .get(self.url(path))
                .header("accept", "text/event-stream"),
            extra_headers,
        );
        self.send_checked(req).await
    }
}

/// Byte-buffered Server-Sent Events (SSE) line splitter.
///
/// Accumulates raw bytes until `\n` before decoding UTF-8 so multi-byte characters split across
/// HTTP chunks never produce `U+FFFD` replacement characters, strips `\r\n` endings, and compacts
/// its buffer at most once per chunk.
#[derive(Debug, Default)]
pub struct SseLineReader {
    buf: Vec<u8>,
}

impl SseLineReader {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a raw byte chunk and return all complete lines terminated by `\n` (with optional
    /// preceding `\r` removed).
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(chunk);
        let mut lines = Vec::new();
        let mut start = 0;
        while let Some(rel) = self.buf[start..].iter().position(|&b| b == b'\n') {
            let nl = start + rel;
            let mut line_bytes = &self.buf[start..nl];
            if line_bytes.ends_with(b"\r") {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            lines.push(String::from_utf8_lossy(line_bytes).into_owned());
            start = nl + 1;
        }
        if start >= self.buf.len() {
            self.buf.clear();
        } else if start > 0 {
            self.buf.drain(..start);
        }
        lines
    }

    /// Flush any remaining unterminated trailing line at stream EOF.
    pub fn finish(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        if self.buf.ends_with(b"\r") {
            self.buf.pop();
        }
        let line = String::from_utf8_lossy(&self.buf).into_owned();
        self.buf.clear();
        Some(line)
    }
}

/// Stream an HTTP SSE response body line-by-line with UTF-8 chunk-boundary safety.
pub async fn consume_sse_lines<F>(
    mut resp: reqwest::Response,
    mut on_line: F,
) -> Result<(), CliError>
where
    F: FnMut(&str),
{
    let mut reader = SseLineReader::new();
    while let Some(chunk) = resp.chunk().await? {
        for line in reader.push_chunk(&chunk) {
            on_line(&line);
        }
    }
    if let Some(tail) = reader.finish() {
        on_line(&tail);
    }
    Ok(())
}

pub fn build_auth_headers(
    spiffe_id: Option<&str>,
    step_up_token: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = Vec::new();
    if let Some(spiffe) = spiffe_id.map(str::trim).filter(|s| !s.is_empty()) {
        headers.push(("x-spiffe-id", spiffe.to_string()));
    }
    if let Some(tok) = step_up_token.map(str::trim).filter(|s| !s.is_empty()) {
        headers.push(("x-step-up-token", tok.to_string()));
    }
    headers
}

pub async fn send_json_request_with_headers(
    client: &VakhtaClient,
    method: Method,
    path: &str,
    body: Option<Value>,
    extra_headers: &[(&str, String)],
) -> Result<Value, CliError> {
    let mut req = apply_headers(client.http.request(method, client.url(path)), extra_headers);
    if let Some(val) = body {
        req = req.json(&val);
    }

    let bytes = client.send_checked(req).await?.bytes().await?;
    if bytes.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(serde_json::from_slice(&bytes)?)
    }
}

pub async fn get_raw_bytes_with_headers(
    client: &VakhtaClient,
    path: &str,
    extra_headers: &[(&str, String)],
) -> Result<Vec<u8>, CliError> {
    let req = apply_headers(client.http.get(client.url(path)), extra_headers);
    Ok(client.send_checked(req).await?.bytes().await?.to_vec())
}

/// Upload raw binary bytes to `path` (for example `/v1/cas`) and parse the JSON response.
pub async fn post_raw_bytes_with_headers(
    client: &VakhtaClient,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
    extra_headers: &[(&str, String)],
) -> Result<Value, CliError> {
    let req = apply_headers(
        client
            .http
            .post(client.url(path))
            .header("content-type", content_type)
            .body(body),
        extra_headers,
    );
    let bytes = client.send_checked(req).await?.bytes().await?;
    Ok(serde_json::from_slice(&bytes)?)
}

// ---- Shared Public LLM Gateway DTOs & Formatting ----

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmModelSpec {
    pub id: String,
    pub tier: String,
    #[serde(default)]
    pub default_thinking: Option<String>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub context_window: Option<u32>,
    #[serde(default)]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub output_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub cache_read_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicLlmRoute {
    pub name: String,
    pub protocol: String,
    pub base_url_env: String,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub model_env: Option<String>,
    #[serde(default)]
    pub models: Vec<LlmModelSpec>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub window_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PublicLlmRoutesResponse {
    #[serde(default)]
    pub routes: Vec<PublicLlmRoute>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelRecommendation {
    pub route: String,
    pub model: String,
    #[serde(default)]
    pub thinking: Option<String>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    pub tier: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub available_models: Vec<String>,
    #[serde(default)]
    pub remaining_budget_usd: Option<f64>,
    #[serde(default)]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub output_cost_per_mtok_usd: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmModelBudgetStatus {
    pub id: String,
    pub tier: String,
    #[serde(default)]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub output_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub cache_read_cost_per_mtok_usd: Option<f64>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub spent_usd: f64,
    #[serde(default)]
    pub remaining_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub remaining_requests: Option<u64>,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub exhausted: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmRouteBudgetStatus {
    pub name: String,
    pub protocol: String,
    #[serde(default)]
    pub window_secs: Option<u64>,
    #[serde(default)]
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub spent_usd: f64,
    #[serde(default)]
    pub remaining_usd: Option<f64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub remaining_requests: Option<u64>,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub exhausted: bool,
    #[serde(default)]
    pub models: Vec<LlmModelBudgetStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmBudgetReport {
    #[serde(default)]
    pub generated_at_ms: u64,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub total_spent_usd: f64,
    #[serde(default)]
    pub total_requests: u64,
    #[serde(default)]
    pub routes: Vec<LlmRouteBudgetStatus>,
}

pub async fn fetch_public_routes(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
) -> Result<Option<Vec<PublicLlmRoute>>, CliError> {
    match send_json_request_with_headers(client, Method::GET, "/v1/llm/routes", None, auth_headers)
        .await
    {
        Ok(val) => {
            let parsed: PublicLlmRoutesResponse = serde_json::from_value(val)?;
            Ok(Some(parsed.routes))
        }
        Err(CliError::Server { status: 404, .. }) => Ok(None),
        Err(err) => Err(err),
    }
}

pub fn parse_public_routes_value(val: &Value) -> Result<Vec<PublicLlmRoute>, CliError> {
    let parsed: PublicLlmRoutesResponse = serde_json::from_value(val.clone())?;
    Ok(parsed.routes)
}

pub fn parse_budget_report_value(val: &Value) -> Result<LlmBudgetReport, CliError> {
    Ok(serde_json::from_value(val.clone())?)
}

pub fn format_routes_summary(routes: &[PublicLlmRoute]) -> String {
    routes
        .iter()
        .map(|route| {
            if route.models.is_empty() {
                format!("{}({})", route.name, route.protocol)
            } else {
                format!("{}({} models)", route.name, route.models.len())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn format_llm_routes_styled(routes: &[PublicLlmRoute], color: bool) -> String {
    if routes.is_empty() {
        return "No brokered LLM routes configured.\n".to_string();
    }

    let (bold, green, cyan, dim, reset) = if color {
        ("\x1b[1m", "\x1b[32m", "\x1b[36m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let max_name_len = routes.iter().map(|r| r.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for route in routes {
        let models_label = if route.models.is_empty() {
            "-".to_string()
        } else {
            route
                .models
                .iter()
                .map(
                    |m| match (m.input_cost_per_mtok_usd, m.output_cost_per_mtok_usd) {
                        (Some(i), Some(o)) => format!("{} ({}) [${i:.2}/${o:.2}/M]", m.id, m.tier),
                        _ => format!("{} ({})", m.id, m.tier),
                    },
                )
                .collect::<Vec<_>>()
                .join(", ")
        };
        let name = &route.name;
        out.push_str(&format!(
            "  {green}●{reset} {bold}{name:<max_name_len$}{reset}  {cyan}{models_label}{reset}\n"
        ));

        let mut meta = vec![
            format!("protocol={}", route.protocol),
            format!("base_url_env={}", route.base_url_env),
        ];
        if let Some(ref key_env) = route.api_key_env {
            meta.push(format!("api_key_env={key_env}"));
        }
        if let Some(ref model_env) = route.model_env {
            meta.push(format!("model_env={model_env}"));
        }
        if let Some(budget) = route.budget_usd {
            meta.push(format!("budget=${budget:.2}"));
        }
        if let Some(max_req) = route.max_requests {
            meta.push(format!("max_requests={max_req}"));
        }
        out.push_str(&format!("    {dim}{}{reset}\n", meta.join(" · ")));
    }
    out
}

pub fn format_llm_budgets_styled(report: &LlmBudgetReport, color: bool) -> String {
    if report.routes.is_empty() {
        return "No brokered LLM routes configured.\n".to_string();
    }

    let (bold, green, red, cyan, dim, reset) = if color {
        (
            "\x1b[1m", "\x1b[32m", "\x1b[31m", "\x1b[36m", "\x1b[2m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "")
    };

    let mut out = format!(
        "{bold}LLM Budgets{reset} {dim}(source={}, spent=${:.4}, requests={}){reset}\n",
        report.source, report.total_spent_usd, report.total_requests
    );

    for route in &report.routes {
        let (dot_color, state) = if route.exhausted {
            (red, "EXHAUSTED")
        } else {
            (green, "ok")
        };
        let cap = route
            .budget_usd
            .map(|b| format!(" / ${b:.2}"))
            .unwrap_or_default();
        let req_cap = route
            .max_requests
            .map(|m| format!(" / {m}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "  {dot_color}●{reset} {bold}{}{reset} {dim}({}){reset}  spent=${:.4}{cap}  req={}{req_cap}  [{dot_color}{state}{reset}]\n",
            route.name, route.protocol, route.spent_usd, route.requests
        ));

        let max_id_len = route.models.iter().map(|m| m.id.len()).max().unwrap_or(0);
        for m in &route.models {
            let m_cap = m
                .budget_usd
                .map(|b| format!("/${b:.2}"))
                .unwrap_or_default();
            let rate = match (m.input_cost_per_mtok_usd, m.output_cost_per_mtok_usd) {
                (Some(i), Some(o)) => format!("${i:.2}/${o:.2}/M"),
                _ => "-".to_string(),
            };
            let m_state = if m.exhausted {
                format!(" {red}[exhausted]{reset}")
            } else {
                String::new()
            };
            let id = &m.id;
            out.push_str(&format!(
                "      {cyan}{id:<max_id_len$}{reset}  {dim}{:<8}{reset}  {rate:<14}  spent=${:.4}{m_cap}  req={}  tok={}/{}/{}{m_state}\n",
                m.tier,
                m.spent_usd,
                m.requests,
                m.input_tokens,
                m.output_tokens,
                m.cache_read_tokens
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt;

    #[derive(Debug)]
    struct TestError {
        msg: &'static str,
        source: Option<Box<TestError>>,
    }

    impl fmt::Display for TestError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.msg)
        }
    }

    impl std::error::Error for TestError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source
                .as_deref()
                .map(|s| s as &(dyn std::error::Error + 'static))
        }
    }

    #[test]
    fn error_chain_joins_all_sources() {
        let err = TestError {
            msg: "error sending request",
            source: Some(Box::new(TestError {
                msg: "tcp connect error",
                source: Some(Box::new(TestError {
                    msg: "operation timed out",
                    source: None,
                })),
            })),
        };
        assert_eq!(
            error_chain(&err),
            "error sending request: tcp connect error: operation timed out"
        );
    }

    #[tokio::test]
    async fn refused_local_port_http_error_includes_underlying_cause() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        drop(listener);

        let client = VakhtaClient::connect(&ClientConnectionConfig {
            server: format!("http://{addr}"),
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
        })
        .expect("connect");

        let err = send_json_request_with_headers(&client, Method::GET, "/healthz", None, &[])
            .await
            .expect_err("expected refused connection");
        match err {
            CliError::Http(msg) => {
                let lower = msg.to_ascii_lowercase();
                assert!(
                    lower.contains("connection refused") || lower.contains("tcp connect error"),
                    "expected underlying OS cause in Http error, got: {msg}"
                );
            }
            other => panic!("expected CliError::Http, got {other:?}"),
        }
    }

    #[test]
    fn connect_validates_scheme_mtls_pair_and_empty_ca_pem() {
        let bad_scheme = VakhtaClient::connect(&ClientConnectionConfig {
            server: "ftp://127.0.0.1:8443".to_string(),
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
        });
        assert!(matches!(bad_scheme, Err(CliError::InvalidUrl(_))));

        let missing_key = VakhtaClient::connect(&ClientConnectionConfig {
            server: "https://127.0.0.1:8443".to_string(),
            tls_ca: None,
            tls_cert: Some(PathBuf::from("/tmp/cert.pem")),
            tls_key: None,
        });
        assert!(matches!(missing_key, Err(CliError::InvalidArg(_))));

        let missing_cert = VakhtaClient::connect(&ClientConnectionConfig {
            server: "https://127.0.0.1:8443".to_string(),
            tls_ca: None,
            tls_cert: None,
            tls_key: Some(PathBuf::from("/tmp/key.pem")),
        });
        assert!(matches!(missing_cert, Err(CliError::InvalidArg(_))));

        let empty_ca =
            std::env::temp_dir().join(format!("vakhta-client-empty-ca-{}.pem", std::process::id()));
        fs::write(&empty_ca, b"").expect("write empty ca");
        let empty_ca_res = VakhtaClient::connect(&ClientConnectionConfig {
            server: "https://127.0.0.1:8443".to_string(),
            tls_ca: Some(empty_ca.clone()),
            tls_cert: None,
            tls_key: None,
        });
        let _ = fs::remove_file(&empty_ca);
        assert!(matches!(empty_ca_res, Err(CliError::InvalidArg(_))));
    }

    #[test]
    fn sse_line_reader_handles_split_utf8_crlf_and_trailing_line() {
        let mut reader = SseLineReader::new();
        // Multi-byte UTF-8: '🚀' = [0xF0, 0x9F, 0x9A, 0x80], 'π' = [0xCF, 0x80], '世' = [0xE4, 0xB8, 0x96]
        let payload = "event: delta\r\ndata: hi 🚀 π 世\r\n\ndata: tail";
        let bytes = payload.as_bytes();
        // Split right inside '🚀', 'π', and between '\r' and '\n'.
        let rocket_pos = payload.find('🚀').unwrap();
        let pi_pos = payload.find('π').unwrap();
        let cr_pos = payload.find("\r\n").unwrap();

        let splits = [
            0,
            cr_pos + 1,     // split between \r and \n
            rocket_pos + 2, // split inside 4-byte emoji
            pi_pos + 1,     // split inside 2-byte greek letter
            bytes.len(),
        ];
        let mut lines = Vec::new();
        for w in splits.windows(2) {
            lines.extend(reader.push_chunk(&bytes[w[0]..w[1]]));
        }
        assert_eq!(lines, vec!["event: delta", "data: hi 🚀 π 世", ""]);
        assert!(
            lines.iter().all(|l| !l.contains('\u{FFFD}')),
            "split UTF-8 must not produce replacement chars: {lines:?}"
        );
        assert_eq!(reader.finish().as_deref(), Some("data: tail"));
        assert_eq!(reader.finish(), None);
    }
}
