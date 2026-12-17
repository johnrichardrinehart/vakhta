use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::SeekFrom;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use hmac::{Hmac, Mac};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use vakhta_client::{ClientConnectionConfig, VakhtaClient};
use vakhta_core::identity::{SpiffeIdentity, SpiffePrincipal};
use vakhta_core::now_ms;
use vakhta_core::util::{constant_time_eq, from_hex_digit, hex_decode, hex_lower, sha256_hex};

use crate::ws::{
    DEFAULT_MAX_FRAME_SIZE, WsError, WsMessage, WsRole, WsStream, compute_accept_key,
    connect_websocket, find_header_end,
};

type HmacSha256 = Hmac<Sha256>;

/// Default guest relay ticket lifetime (15 minutes).
pub const DEFAULT_TICKET_TTL_SECS: u64 = 15 * 60;

/// Maximum guest relay ticket lifetime (60 minutes).
pub const MAX_TICKET_TTL_SECS: u64 = 60 * 60;

/// Default per-session byte quota (256 MiB for full client-side Nebula VPN sessions).
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Hard ceiling for per-session byte quota (1 GiB).
pub const MAX_BYTES_CEILING: u64 = 1024 * 1024 * 1024;

/// Maximum UDP datagram payload accepted in a single relay frame.
pub const MAX_UDP_PAYLOAD: usize = 65_507;

/// 4-byte application-level WebSocket heartbeat frame echoed by `/ws/udp`.
///
/// Strictly shorter than the 6-byte UDP frame header so it never collides with
/// tunneled datagrams, allowing browser clients to detect half-open sockets
/// across Wi-Fi/cellular handovers and intermittent tunnels.
pub const RELAY_HEARTBEAT_FRAME: &[u8] = b"VKHB";

static TICKET_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Errors returned by relay ticket signing, HTTP onboarding, or UDP-over-WS forwarding.
#[derive(Debug, Error)]
pub enum RelayError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WebSocket error: {0}")]
    Ws(#[from] WsError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid relay frame: {0}")]
    InvalidFrame(String),
    #[error("invalid relay URL: {0}")]
    InvalidUrl(String),
    #[error("invalid relay ticket: {0}")]
    InvalidTicket(String),
    #[error("relay ticket has expired")]
    TicketExpired,
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

/// Outer wire framing: `[4-byte IPv4][2-byte big-endian port][opaque UDP ciphertext]`.
#[must_use]
pub fn encode_udp_frame(peer: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(&peer.ip().octets());
    out.extend_from_slice(&peer.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode the 6-byte outer destination header without inspecting the opaque payload.
pub fn decode_udp_frame(frame: &[u8]) -> Result<(SocketAddrV4, &[u8]), RelayError> {
    if frame.len() < 6 {
        return Err(RelayError::InvalidFrame(format!(
            "UDP relay frame shorter than 6-byte header ({} bytes)",
            frame.len()
        )));
    }
    let ip = Ipv4Addr::new(frame[0], frame[1], frame[2], frame[3]);
    let port = u16::from_be_bytes([frame[4], frame[5]]);
    if port == 0 {
        return Err(RelayError::InvalidFrame(
            "destination UDP port cannot be 0".into(),
        ));
    }
    let payload = &frame[6..];
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(RelayError::InvalidFrame(format!(
            "UDP payload exceeds {MAX_UDP_PAYLOAD} bytes"
        )));
    }
    Ok((SocketAddrV4::new(ip, port), payload))
}

/// Short-lived HMAC-authenticated ticket authorizing a blind guest UDP relay session
/// and read-only tabnet browser monitoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicket {
    pub ticket_id: String,
    pub guest_spiffe_id: SpiffeIdentity,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_bytes: u64,
    pub allowed_peers: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_session_id: Option<String>,
}

/// Sign a `RelayTicket` with HMAC-SHA256 into `<base64url(json)>.<hex-mac>`.
pub fn sign_ticket(ticket: &RelayTicket, secret: &[u8]) -> Result<String, RelayError> {
    if secret.is_empty() {
        return Err(RelayError::InvalidConfig(
            "ticket signing secret must not be empty".into(),
        ));
    }
    let payload_bytes = serde_json::to_vec(ticket)?;
    let encoded_payload = BASE64_URL.encode(&payload_bytes);
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key length");
    mac.update(encoded_payload.as_bytes());
    let sig_hex = hex_lower(&mac.finalize().into_bytes());
    Ok(format!("{encoded_payload}.{sig_hex}"))
}

/// Verify HMAC-SHA256 signature, guest SPIFFE principal, expiry, and quotas on a signed ticket.
pub fn verify_ticket(
    raw_token: &str,
    secret: &[u8],
    current_ms: u64,
) -> Result<RelayTicket, RelayError> {
    let (encoded_payload, sig_hex) = raw_token
        .trim()
        .split_once('.')
        .ok_or_else(|| RelayError::InvalidTicket("missing signature separator".into()))?;
    let sig_bytes = hex_decode(sig_hex)
        .ok()
        .ok_or_else(|| RelayError::InvalidTicket("malformed hex signature".into()))?;

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key length");
    mac.update(encoded_payload.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| RelayError::InvalidTicket("HMAC verification failed".into()))?;

    let payload_bytes = BASE64_URL
        .decode(encoded_payload)
        .map_err(|_| RelayError::InvalidTicket("invalid base64url ticket payload".into()))?;
    let ticket: RelayTicket = serde_json::from_slice(&payload_bytes)
        .map_err(|e| RelayError::InvalidTicket(format!("malformed ticket JSON: {e}")))?;

    if !matches!(
        ticket.guest_spiffe_id.principal,
        SpiffePrincipal::Guest { .. }
    ) {
        return Err(RelayError::InvalidTicket(
            "relay ticket principal must be SpiffePrincipal::Guest".into(),
        ));
    }
    if ticket.max_bytes == 0 {
        return Err(RelayError::InvalidTicket(
            "ticket max_bytes must be > 0".into(),
        ));
    }
    if ticket.allowed_peers.is_empty() {
        return Err(RelayError::InvalidTicket(
            "ticket allowed_peers must not be empty".into(),
        ));
    }
    if current_ms >= ticket.expires_at_ms {
        return Err(RelayError::TicketExpired);
    }

    Ok(ticket)
}

/// Server configuration for the blind WebSocket-to-UDP edge relay.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Explicit allowlist of Nebula lighthouse or C2 gateway UDP endpoints.
    pub allowed_peers: Vec<SocketAddr>,
    /// HMAC-SHA256 secret used to sign and verify short-lived relay tickets.
    pub signing_secret: String,
    /// Shared invite secret required to mint tickets via `POST /v1/guest/onboard`.
    pub invite_secret: String,
    /// Default ticket lifetime in seconds (bounded by `max_ttl_secs`).
    pub default_ttl_secs: u64,
    /// Hard maximum ticket lifetime in seconds (capped at `MAX_TICKET_TTL_SECS`).
    pub max_ttl_secs: u64,
    /// Default per-session byte quota.
    pub default_max_bytes: u64,
    /// Hard ceiling for per-session byte quota.
    pub max_bytes_ceiling: u64,
    /// Optional public WebSocket base URL (defaults to `ws://<Host>/ws/udp`).
    pub public_ws_base: Option<String>,
    /// Optional directory containing compiled tabnet WASM artifacts (`tabnet.wasm`, `wasm_exec.js`).
    pub tabnet_dir: Option<PathBuf>,
    /// Optional upstream `vakhtad` mTLS connection config (using a strictly read-only guest cert)
    /// backing `/v1/tabnet/*` browser monitoring endpoints.
    pub control_plane: Option<ClientConnectionConfig>,
    /// Optional doorbell code required on public `POST /v1/tabnet/knock` requests.
    pub doorbell_code: Option<String>,
}

impl RelayConfig {
    /// Build a relay config with safe short-lived defaults for the given allowlisted UDP peers.
    #[must_use]
    pub fn new(
        allowed_peers: Vec<SocketAddr>,
        signing_secret: impl Into<String>,
        invite_secret: impl Into<String>,
    ) -> Self {
        Self {
            allowed_peers,
            signing_secret: signing_secret.into(),
            invite_secret: invite_secret.into(),
            default_ttl_secs: DEFAULT_TICKET_TTL_SECS,
            max_ttl_secs: MAX_TICKET_TTL_SECS,
            default_max_bytes: DEFAULT_MAX_BYTES,
            max_bytes_ceiling: MAX_BYTES_CEILING,
            public_ws_base: None,
            tabnet_dir: None,
            control_plane: None,
            doorbell_code: None,
        }
    }

    /// Validate that allowlist and secrets are properly configured.
    pub fn validate(&self) -> Result<(), RelayError> {
        if self.allowed_peers.is_empty() {
            return Err(RelayError::InvalidConfig(
                "at least one --allow-peer UDP address is required".into(),
            ));
        }
        if self.allowed_peers.iter().any(|a| !a.is_ipv4()) {
            return Err(RelayError::InvalidConfig(
                "allowed UDP peers must be IPv4 socket addresses".into(),
            ));
        }
        if self.signing_secret.trim().is_empty() || self.invite_secret.trim().is_empty() {
            return Err(RelayError::InvalidConfig(
                "signing_secret and invite_secret must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Request payload for `POST /v1/guest/onboard`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardRequest {
    pub invite_secret: String,
    pub guest_spiffe_id: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<u64>,
    #[serde(default)]
    pub requested_peers: Option<Vec<SocketAddr>>,
    #[serde(default)]
    pub scoped_session_id: Option<String>,
}

/// Response payload returned by `POST /v1/guest/onboard`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardResponse {
    pub ticket_id: String,
    pub ticket: String,
    pub ws_url: String,
    pub portal_url: String,
    pub guest_spiffe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_session_id: Option<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_bytes: u64,
    pub allowed_peers: Vec<SocketAddr>,
    pub firewall_group: String,
    pub step_up_required_for_mutations: bool,
}

/// Static HTML `tabnet` portal page served at `GET /portal`.
pub const TABNET_PORTAL_HTML: &str = include_str!("../../../tabnet/web/index.html");

/// Built-in browser application script served at `GET /tabnet/app.js`.
pub const TABNET_APP_JS: &str = include_str!("../../../tabnet/web/app.js");

/// Built-in unkernel blind WebSocket-to-UDP NetBackend served at `GET /tabnet/relay-net.js`.
pub const TABNET_RELAY_NET_JS: &str = include_str!("../../../tabnet/web/relay-net.js");

/// Built-in unkernel SMP Web Worker host served at `GET /tabnet/vm-worker.js`.
pub const TABNET_VM_WORKER_JS: &str = include_str!("../../../tabnet/web/vm-worker.js");

/// Built-in VT100 screen-grid terminal renderer served at `GET /tabnet/vt100.js`.
pub const TABNET_VT100_JS: &str = include_str!("../../../tabnet/web/vt100.js");

/// Built-in browser stylesheet served at `GET /tabnet/styles.css`.
pub const TABNET_STYLES_CSS: &str = include_str!("../../../tabnet/web/styles.css");

const KNOCK_RATE_LIMIT_MAX: usize = 10;
const KNOCK_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const KNOCK_RATE_LIMIT_PRUNE_THRESHOLD: usize = 512;
const HTTP_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(15);

struct KnockRateLimiterState {
    hits: BTreeMap<String, VecDeque<Instant>>,
    last_prune: Instant,
}

struct KnockRateLimiter {
    state: Mutex<KnockRateLimiterState>,
}

impl KnockRateLimiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(KnockRateLimiterState {
                hits: BTreeMap::new(),
                last_prune: Instant::now(),
            }),
        }
    }

    fn allow(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.state.lock().expect("rate limiter poisoned");
        if now.duration_since(guard.last_prune) >= KNOCK_RATE_LIMIT_WINDOW
            || guard.hits.len() >= KNOCK_RATE_LIMIT_PRUNE_THRESHOLD
        {
            guard.hits.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|ts| now.duration_since(*ts) > KNOCK_RATE_LIMIT_WINDOW)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            guard.last_prune = now;
        }
        let queue = guard.hits.entry(ip.to_string()).or_default();
        while queue
            .front()
            .is_some_and(|ts| now.duration_since(*ts) > KNOCK_RATE_LIMIT_WINDOW)
        {
            queue.pop_front();
        }
        if queue.len() >= KNOCK_RATE_LIMIT_MAX {
            return false;
        }
        queue.push_back(now);
        true
    }
}

/// Bound blind WebSocket-to-UDP edge relay server.
pub struct RelayServer {
    listener: TcpListener,
    config: Arc<RelayConfig>,
    upstream: Option<VakhtaClient>,
    rate_limiter: Arc<KnockRateLimiter>,
}

impl RelayServer {
    /// Bind the relay HTTP/WebSocket listener on `listen_addr`.
    pub async fn bind(listen_addr: SocketAddr, config: RelayConfig) -> Result<Self, RelayError> {
        config.validate()?;
        let upstream =
            match &config.control_plane {
                Some(cfg) => Some(VakhtaClient::connect(cfg).map_err(|err| {
                    RelayError::InvalidConfig(format!("control plane TLS: {err}"))
                })?),
                None => None,
            };
        let listener = TcpListener::bind(listen_addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            upstream,
            rate_limiter: Arc::new(KnockRateLimiter::new()),
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .expect("bound TcpListener has local_addr")
    }

    /// Run the accept loop until the listener fails or the task is aborted.
    pub async fn serve(self) -> Result<(), RelayError> {
        loop {
            let (stream, peer) = self.listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let cfg = Arc::clone(&self.config);
            let upstream = self.upstream.clone();
            let limiter = Arc::clone(&self.rate_limiter);
            tokio::spawn(async move {
                let _ = handle_connection(stream, peer, cfg, upstream, limiter).await;
            });
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    trailing: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, RelayError> {
    tokio::time::timeout(HTTP_REQUEST_READ_TIMEOUT, read_http_request_inner(stream))
        .await
        .map_err(|_| RelayError::InvalidFrame("HTTP request timed out".into()))?
}

async fn read_http_request_inner(stream: &mut TcpStream) -> Result<ParsedHttpRequest, RelayError> {
    let mut raw = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(RelayError::InvalidFrame(
                "EOF before HTTP request headers completed".into(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() > 32 * 1024 {
            return Err(RelayError::InvalidFrame(
                "HTTP request headers too large".into(),
            ));
        }
    };

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| RelayError::InvalidFrame("non-UTF-8 HTTP request headers".into()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| RelayError::InvalidFrame("empty HTTP request".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| RelayError::InvalidFrame("missing HTTP method".into()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| RelayError::InvalidFrame("missing HTTP target".into()))?
        .to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > 1024 * 1024 {
        return Err(RelayError::InvalidFrame("HTTP body exceeds 1 MiB".into()));
    }

    let mut remaining = raw[header_end + 4..].to_vec();
    if content_length > 0 {
        while remaining.len() < content_length {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(RelayError::InvalidFrame(
                    "EOF before HTTP request body completed".into(),
                ));
            }
            remaining.extend_from_slice(&tmp[..n]);
        }
        let body = remaining[..content_length].to_vec();
        let trailing = remaining[content_length..].to_vec();
        Ok(ParsedHttpRequest {
            method,
            target,
            headers,
            body,
            trailing,
        })
    } else {
        Ok(ParsedHttpRequest {
            method,
            target,
            headers,
            body: Vec::new(),
            trailing: remaining,
        })
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), RelayError> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let mut buf = Vec::with_capacity(head.len() + body.len());
    buf.extend_from_slice(head.as_bytes());
    buf.extend_from_slice(body);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    message: &str,
) -> Result<(), RelayError> {
    let body = serde_json::to_vec(&serde_json::json!({ "error": message }))?;
    write_http_response(stream, status, reason, "application/json", &body).await
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: Arc<RelayConfig>,
    upstream: Option<VakhtaClient>,
    rate_limiter: Arc<KnockRateLimiter>,
) -> Result<(), RelayError> {
    let req = read_http_request(&mut stream).await?;
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    match (req.method.as_str(), path) {
        ("GET", "/healthz") => {
            let unkernel_ready = config
                .tabnet_dir
                .as_ref()
                .is_some_and(|dir| dir.join("unkernel").join("unkernel.wasm").is_file());
            let guest_rootfs_ready = config
                .tabnet_dir
                .as_ref()
                .is_some_and(|dir| dir.join("vakhta-guest.erofs").is_file());
            let body = serde_json::to_vec(&serde_json::json!({
                "status": "ok",
                "service": "vakhta-relay",
                "allowed_peers": config.allowed_peers,
                "tabnet_wasm": config
                    .tabnet_dir
                    .as_ref()
                    .is_some_and(|dir| dir.join("tabnet.wasm").is_file()),
                "unkernel_ready": unkernel_ready,
                "guest_rootfs_ready": guest_rootfs_ready,
                "control_plane_bridge": upstream.is_some(),
                "sandbox_shell": false,
                "client_linux_mode": true,
                "doorbell_required": config.doorbell_code.as_deref().is_some_and(|s| !s.is_empty()),
            }))?;
            write_http_response(&mut stream, 200, "OK", "application/json", &body).await
        }
        ("GET" | "HEAD", "/portal") | ("GET" | "HEAD", "/") | ("GET" | "HEAD", "/request") => {
            handle_tabnet_asset(
                &mut stream,
                &req,
                "/tabnet/index.html",
                config.tabnet_dir.as_deref(),
            )
            .await
        }
        ("GET" | "HEAD", p) if p.starts_with("/tabnet/") => {
            handle_tabnet_asset(&mut stream, &req, p, config.tabnet_dir.as_deref()).await
        }
        ("POST", "/v1/guest/onboard") => handle_onboard(&mut stream, &req, &config).await,
        ("GET", "/ws/udp") => handle_ws_udp(stream, &req, query, config).await,
        ("GET", "/v1/tabnet/knock/config") => {
            let unkernel_ready = config
                .tabnet_dir
                .as_ref()
                .is_some_and(|dir| dir.join("unkernel").join("unkernel.wasm").is_file());
            let guest_rootfs_ready = config
                .tabnet_dir
                .as_ref()
                .is_some_and(|dir| dir.join("vakhta-guest.erofs").is_file());
            let body = serde_json::to_vec(&serde_json::json!({
                "doorbell_required": config.doorbell_code.as_deref().is_some_and(|s| !s.is_empty()),
                "shell_enabled": false,
                "client_linux_mode": true,
                "unkernel_ready": unkernel_ready,
                "guest_rootfs_ready": guest_rootfs_ready,
                "control_plane_bridge": upstream.is_some(),
            }))?;
            write_http_response(&mut stream, 200, "OK", "application/json", &body).await
        }
        ("POST", "/v1/tabnet/knock") => {
            handle_tabnet_knock(
                &mut stream,
                peer,
                &req,
                &config,
                upstream.as_ref(),
                &rate_limiter,
            )
            .await
        }
        ("POST", "/v1/tabnet/device/challenge") => {
            handle_tabnet_device_challenge(
                &mut stream,
                peer,
                &req,
                upstream.as_ref(),
                &rate_limiter,
            )
            .await
        }
        ("POST", "/v1/tabnet/device/exchange") => {
            handle_tabnet_device_exchange(
                &mut stream,
                peer,
                &req,
                &config,
                upstream.as_ref(),
                &rate_limiter,
            )
            .await
        }
        ("GET", p) if p.starts_with("/v1/tabnet/knock/") && p.ends_with("/events") => {
            let id = p
                .trim_start_matches("/v1/tabnet/knock/")
                .trim_end_matches("/events");
            handle_tabnet_knock_events(stream, id, query, &config, upstream.as_ref()).await
        }
        ("POST", p) if p.starts_with("/v1/tabnet/knock/") && p.ends_with("/credentials") => {
            let id = p
                .trim_start_matches("/v1/tabnet/knock/")
                .trim_end_matches("/credentials");
            handle_tabnet_knock_credentials(
                &mut stream,
                id,
                &req,
                query,
                &config,
                upstream.as_ref(),
            )
            .await
        }
        ("POST", p) if p.starts_with("/v1/tabnet/knock/") && p.ends_with("/disconnect") => {
            let id = p
                .trim_start_matches("/v1/tabnet/knock/")
                .trim_end_matches("/disconnect");
            handle_tabnet_knock_disconnect(&mut stream, id, &req, query, upstream.as_ref()).await
        }
        ("GET", p) if p.starts_with("/v1/tabnet/") => {
            handle_tabnet_api_get(stream, &req, p, query, &config, upstream.as_ref()).await
        }
        ("POST", p) if p.starts_with("/v1/tabnet/sessions/") && p.ends_with("/steer") => {
            let sid = p
                .trim_start_matches("/v1/tabnet/sessions/")
                .trim_end_matches("/steer");
            handle_tabnet_session_steer(&mut stream, &req, sid, query, &config, upstream.as_ref())
                .await
        }
        ("POST", "/v1/tabnet/stepup/challenge") => {
            handle_tabnet_stepup_challenge(&mut stream, &req, query, &config, upstream.as_ref())
                .await
        }
        _ => write_json_error(&mut stream, 404, "Not Found", "route not found").await,
    }
}

fn client_ip_from_request(req: &ParsedHttpRequest, peer: SocketAddr) -> String {
    if let Some(xff) = req.headers.get("x-forwarded-for") {
        if let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return first.to_string();
        }
    }
    peer.ip().to_string()
}

async fn handle_tabnet_knock(
    stream: &mut TcpStream,
    peer: SocketAddr,
    req: &ParsedHttpRequest,
    config: &RelayConfig,
    upstream: Option<&VakhtaClient>,
    rate_limiter: &KnockRateLimiter,
) -> Result<(), RelayError> {
    let client_ip = client_ip_from_request(req, peer);
    if !rate_limiter.allow(&client_ip) {
        return write_json_error(
            stream,
            429,
            "Too Many Requests",
            "rate limit exceeded for access requests; wait a minute before retrying",
        )
        .await;
    }

    let Some(client) = upstream else {
        return write_json_error(
            stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };

    let mut payload: serde_json::Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(err) => {
            return write_json_error(
                stream,
                400,
                "Bad Request",
                &format!("invalid knock JSON: {err}"),
            )
            .await;
        }
    };

    if let Some(expected_code) = config
        .doorbell_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let provided = payload
            .get("doorbell_code")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected_code.as_bytes()) {
            return write_json_error(stream, 401, "Unauthorized", "invalid doorbell code").await;
        }
    }

    if let Some(obj) = payload.as_object_mut() {
        obj.remove("doorbell_code");
        obj.insert("client_ip".to_string(), serde_json::json!(client_ip));
        if let Some(ua) = req.headers.get("user-agent") {
            obj.insert("user_agent".to_string(), serde_json::json!(ua));
        }
    }

    let resp = match client
        .http()
        .post(client.url("/v1/tab-requests"))
        .json(&payload)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                stream,
                502,
                "Bad Gateway",
                &format!("failed to submit knock to control plane: {err}"),
            )
            .await;
        }
    };
    let status = resp.status().as_u16();
    let reason = resp.status().canonical_reason().unwrap_or("OK");
    let bytes = resp.bytes().await.unwrap_or_default();
    write_http_response(stream, status, reason, "application/json", &bytes).await
}

async fn handle_tabnet_device_challenge(
    stream: &mut TcpStream,
    peer: SocketAddr,
    req: &ParsedHttpRequest,
    upstream: Option<&VakhtaClient>,
    rate_limiter: &KnockRateLimiter,
) -> Result<(), RelayError> {
    let client_ip = client_ip_from_request(req, peer);
    if !rate_limiter.allow(&client_ip) {
        return write_json_error(
            stream,
            429,
            "Too Many Requests",
            "rate limit exceeded for device auth challenges; wait a minute before retrying",
        )
        .await;
    }
    let Some(client) = upstream else {
        return write_json_error(
            stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };
    let payload: serde_json::Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(err) => {
            return write_json_error(
                stream,
                400,
                "Bad Request",
                &format!("invalid device challenge JSON: {err}"),
            )
            .await;
        }
    };
    let resp = match client
        .http()
        .post(client.url("/v1/auth/device/challenge"))
        .json(&payload)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                stream,
                502,
                "Bad Gateway",
                &format!("failed to request device challenge from control plane: {err}"),
            )
            .await;
        }
    };
    let status = resp.status().as_u16();
    let reason = resp.status().canonical_reason().unwrap_or("OK");
    let bytes = resp.bytes().await.unwrap_or_default();
    write_http_response(stream, status, reason, "application/json", &bytes).await
}

async fn handle_tabnet_device_exchange(
    stream: &mut TcpStream,
    peer: SocketAddr,
    req: &ParsedHttpRequest,
    config: &RelayConfig,
    upstream: Option<&VakhtaClient>,
    rate_limiter: &KnockRateLimiter,
) -> Result<(), RelayError> {
    let client_ip = client_ip_from_request(req, peer);
    if !rate_limiter.allow(&client_ip) {
        return write_json_error(
            stream,
            429,
            "Too Many Requests",
            "rate limit exceeded for device auth exchange; wait a minute before retrying",
        )
        .await;
    }
    let Some(client) = upstream else {
        return write_json_error(
            stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };
    let mut payload: serde_json::Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(err) => {
            return write_json_error(
                stream,
                400,
                "Bad Request",
                &format!("invalid device exchange JSON: {err}"),
            )
            .await;
        }
    };
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "grant_mode".to_string(),
            serde_json::Value::String("tab_grant".to_string()),
        );
        obj.insert("client_ip".to_string(), serde_json::json!(client_ip));
        if let Some(ua) = req.headers.get("user-agent") {
            obj.insert("user_agent".to_string(), serde_json::json!(ua));
        }
    }
    let resp = match client
        .http()
        .post(client.url("/v1/auth/device/exchange"))
        .json(&payload)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                stream,
                502,
                "Bad Gateway",
                &format!("failed to verify device signature with control plane: {err}"),
            )
            .await;
        }
    };
    let status = resp.status().as_u16();
    let reason = resp.status().canonical_reason().unwrap_or("OK");
    let bytes = resp.bytes().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        return write_http_response(stream, status, reason, "application/json", &bytes).await;
    }
    let mut val: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            return write_http_response(stream, status, reason, "application/json", &bytes).await;
        }
    };
    if let Some(relay_ticket) = mint_relay_ticket_for_tab_grant(config, &val["request"]) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "relay_ticket".to_string(),
                serde_json::Value::String(relay_ticket),
            );
        }
    }
    let body = serde_json::to_vec(&val)?;
    write_http_response(stream, status, reason, "application/json", &body).await
}

fn mint_relay_ticket_for_tab_grant(
    config: &RelayConfig,
    req_obj: &serde_json::Value,
) -> Option<String> {
    let spiffe_str = req_obj.get("grant_spiffe_id")?.as_str()?;
    let guest_id = SpiffeIdentity::parse(spiffe_str).ok()?;
    let issued_at_ms = now_ms();
    let expires_at_ms = req_obj
        .get("grant_expires_at_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| issued_at_ms.saturating_add(config.default_ttl_secs * 1_000));
    let scoped_session_id = req_obj
        .get("granted_session_ids")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| {
            if arr.len() == 1 {
                arr[0].as_str().map(ToString::to_string)
            } else {
                None
            }
        });
    let seq = TICKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ticket = RelayTicket {
        ticket_id: format!("rly-tab-{seq:06}"),
        guest_spiffe_id: guest_id,
        issued_at_ms,
        expires_at_ms,
        max_bytes: config.default_max_bytes,
        allowed_peers: config.allowed_peers.clone(),
        scoped_session_id,
    };
    sign_ticket(&ticket, config.signing_secret.as_bytes()).ok()
}

async fn handle_tabnet_knock_events(
    mut stream: TcpStream,
    raw_id: &str,
    query: Option<&str>,
    config: &RelayConfig,
    upstream: Option<&VakhtaClient>,
) -> Result<(), RelayError> {
    let id = percent_decode(raw_id);
    if id.is_empty() || id.contains('/') {
        return write_json_error(&mut stream, 400, "Bad Request", "invalid request_id").await;
    }
    let Some(claim_secret) = query.and_then(|q| extract_query_param(q, "claim_secret")) else {
        return write_json_error(&mut stream, 401, "Unauthorized", "missing claim_secret").await;
    };
    let Some(client) = upstream else {
        return write_json_error(
            &mut stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };

    let upstream_path = format!(
        "/v1/tab-requests/{}/events?claim_secret={}",
        percent_encode(&id),
        percent_encode(&claim_secret)
    );
    let mut upstream_resp = match client
        .http()
        .get(client.url(&upstream_path))
        .header("accept", "text/event-stream")
        .header("x-tab-claim-secret", &claim_secret)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                &mut stream,
                502,
                "Bad Gateway",
                &format!("failed to open knock SSE stream: {err}"),
            )
            .await;
        }
    };
    if !upstream_resp.status().is_success() {
        let status = upstream_resp.status().as_u16();
        let reason = upstream_resp.status().canonical_reason().unwrap_or("Error");
        let body = upstream_resp.bytes().await.unwrap_or_default();
        return write_http_response(&mut stream, status, reason, "application/json", &body).await;
    }

    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream; charset=utf-8\r\n\
                Cache-Control: no-cache\r\n\
                Connection: keep-alive\r\n\
                Transfer-Encoding: chunked\r\n\r\n";
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;

    let mut pending = String::new();
    while let Ok(Some(chunk)) = upstream_resp.chunk().await {
        if chunk.is_empty() {
            continue;
        }
        pending.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(pos) = pending.find('\n') {
            let line = pending[..pos].trim_end_matches('\r').to_string();
            pending.drain(..=pos);
            let out_line = if let Some(raw_json) = line.strip_prefix("data:") {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw_json.trim()) {
                    if val["request"]["status"].as_str() == Some("approved")
                        && !val["grant_token"].is_null()
                    {
                        if let Some(relay_ticket) =
                            mint_relay_ticket_for_tab_grant(config, &val["request"])
                        {
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert(
                                    "relay_ticket".to_string(),
                                    serde_json::Value::String(relay_ticket),
                                );
                            }
                        }
                    }
                    format!(
                        "data: {}\n",
                        serde_json::to_string(&val).unwrap_or_default()
                    )
                } else {
                    format!("{line}\n")
                }
            } else {
                format!("{line}\n")
            };
            if write_http_chunk(&mut stream, out_line.as_bytes())
                .await
                .is_err()
            {
                return Ok(());
            }
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
struct TabGrantCredentialsView {
    request: TabGrantRequestSummary,
    spiffe_id: String,
    #[serde(default)]
    client_cert_pem: Option<String>,
    #[serde(default)]
    client_key_pem: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TabGrantRequestSummary {
    #[serde(default)]
    granted_permissions: Vec<String>,
    #[serde(default)]
    granted_session_ids: Option<Vec<String>>,
}

async fn handle_tabnet_knock_disconnect(
    stream: &mut TcpStream,
    raw_id: &str,
    req: &ParsedHttpRequest,
    query: Option<&str>,
    upstream: Option<&VakhtaClient>,
) -> Result<(), RelayError> {
    let id = percent_decode(raw_id);
    if id.is_empty() || id.contains('/') {
        return write_json_error(stream, 400, "Bad Request", "invalid request_id").await;
    }

    let body_json: serde_json::Value =
        serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
    let secret = req
        .headers
        .get("x-tab-claim-secret")
        .or_else(|| req.headers.get("x-tab-grant-token"))
        .cloned()
        .or_else(|| query.and_then(|q| extract_query_param(q, "grant_token")))
        .or_else(|| query.and_then(|q| extract_query_param(q, "claim_secret")))
        .or_else(|| {
            body_json
                .get("grant_token")
                .or_else(|| body_json.get("claim_secret"))
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string)
        });
    let Some(secret) = secret.filter(|s| !s.trim().is_empty()) else {
        return write_json_error(
            stream,
            401,
            "Unauthorized",
            "missing grant_token or claim_secret",
        )
        .await;
    };

    if let Some(client) = upstream {
        let resp = client
            .http()
            .post(client.url(&format!("/v1/tab-requests/{}/revoke", percent_encode(&id))))
            .header("x-tab-claim-secret", &secret)
            .header("x-tab-grant-token", &secret)
            .json(&serde_json::json!({ "reason": "disconnected by client" }))
            .send()
            .await;
        if let Ok(r) = resp {
            let status = r.status().as_u16();
            let reason = r.status().canonical_reason().unwrap_or("OK");
            let bytes = r.bytes().await.unwrap_or_default();
            return write_http_response(stream, status, reason, "application/json", &bytes).await;
        }
    }

    let body = serde_json::to_vec(&serde_json::json!({ "disconnected": true, "request_id": id }))?;
    write_http_response(stream, 200, "OK", "application/json", &body).await
}

async fn handle_tabnet_knock_credentials(
    stream: &mut TcpStream,
    raw_id: &str,
    req: &ParsedHttpRequest,
    query: Option<&str>,
    config: &RelayConfig,
    upstream: Option<&VakhtaClient>,
) -> Result<(), RelayError> {
    let id = percent_decode(raw_id);
    if id.is_empty() || id.contains('/') {
        return write_json_error(stream, 400, "Bad Request", "invalid request_id").await;
    }
    let Some(client) = upstream else {
        return write_json_error(
            stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };

    let body_json: serde_json::Value =
        serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
    let grant_token = req
        .headers
        .get("x-tab-grant-token")
        .cloned()
        .or_else(|| query.and_then(|q| extract_query_param(q, "grant_token")))
        .or_else(|| {
            body_json
                .get("grant_token")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string)
        });
    let Some(grant_token) = grant_token.filter(|s| !s.trim().is_empty()) else {
        return write_json_error(stream, 401, "Unauthorized", "missing grant_token").await;
    };

    let creds_resp = match client
        .http()
        .post(client.url(&format!(
            "/v1/tab-requests/{}/credentials",
            percent_encode(&id)
        )))
        .json(&serde_json::json!({ "grant_token": grant_token }))
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                stream,
                502,
                "Bad Gateway",
                &format!("failed to fetch client credentials from control plane: {err}"),
            )
            .await;
        }
    };
    let status = creds_resp.status().as_u16();
    let reason = creds_resp
        .status()
        .canonical_reason()
        .unwrap_or("Forbidden");
    let bytes = creds_resp.bytes().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        return write_http_response(stream, status, reason, "application/json", &bytes).await;
    }

    let mut val: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            return write_http_response(stream, status, reason, "application/json", &bytes).await;
        }
    };
    if let Some(relay_ticket) = mint_relay_ticket_for_tab_grant(config, &val["request"]) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "relay_ticket".to_string(),
                serde_json::Value::String(relay_ticket),
            );
        }
    }
    let body = serde_json::to_vec(&val)?;
    write_http_response(stream, 200, "OK", "application/json", &body).await
}

fn sanitize_tabnet_relpath(raw: &str) -> Option<PathBuf> {
    let decoded = percent_decode(raw);
    if decoded.is_empty() || decoded.contains('\\') || decoded.contains('\0') {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in Path::new(&decoded).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn content_type_for_tabnet_path(rel: &Path) -> Option<&'static str> {
    let ext = rel.extension().and_then(|e| e.to_str())?;
    match ext {
        "html" => Some("text/html; charset=utf-8"),
        "js" | "mjs" => Some("application/javascript; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "wasm" => Some("application/wasm"),
        "json" => Some("application/json; charset=utf-8"),
        "erofs" | "img" | "bin" | "gz" => Some("application/octet-stream"),
        "svg" => Some("image/svg+xml"),
        "png" => Some("image/png"),
        "txt" => Some("text/plain; charset=utf-8"),
        _ => None,
    }
}

fn parse_single_byte_range(header: &str, total_len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') || total_len == 0 {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total_len.saturating_sub(suffix);
        return Ok(Some((start, total_len - 1)));
    }
    let start: u64 = start_s.parse().map_err(|_| ())?;
    if start >= total_len {
        return Err(());
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        let parsed: u64 = end_s.parse().map_err(|_| ())?;
        if parsed < start {
            return Err(());
        }
        parsed.min(total_len - 1)
    };
    Ok(Some((start, end)))
}

const TABNET_ASSET_SECURITY_HEADERS: &str = "Accept-Ranges: bytes\r\n\
    Cross-Origin-Opener-Policy: same-origin\r\n\
    Cross-Origin-Embedder-Policy: require-corp\r\n\
    Cross-Origin-Resource-Policy: same-origin\r\n";

fn cache_control_for_tabnet_asset(rel_path: &Path, target: &str) -> &'static str {
    if rel_path == Path::new("vakhta-vm.snap.meta.json") || rel_path == Path::new("version.json") {
        "no-store"
    } else if target.contains("?v=") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=300"
    }
}

fn etag_for_bytes(bytes: &[u8]) -> String {
    let digest = sha256_hex(bytes);
    format!("\"{}\"", &digest[..16])
}

fn etag_for_metadata(meta: &std::fs::Metadata) -> String {
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    format!("W/\"{:x}-{:x}-{:x}\"", meta.len(), secs, nanos)
}

fn if_none_match_matches(header: &str, etag: &str) -> bool {
    fn strip_weak(raw: &str) -> &str {
        let trimmed = raw.trim();
        trimmed.strip_prefix("W/").unwrap_or(trimmed)
    }
    let target = strip_weak(etag);
    header.split(',').any(|candidate| {
        let trimmed = candidate.trim();
        trimmed == "*" || strip_weak(trimmed) == target
    })
}

enum AssetResponsePlan {
    NotModified { head: String },
    RangeNotSatisfiable { head: String },
    Partial { head: String, start: u64, len: u64 },
    Full { head: String },
}

fn plan_tabnet_asset_response(
    content_type: &str,
    total_len: u64,
    etag: &str,
    cache_control: &str,
    if_none_match: Option<&str>,
    range_header: Option<&str>,
) -> AssetResponsePlan {
    let allow_not_modified = cache_control != "no-store";
    if allow_not_modified
        && range_header.is_none()
        && if_none_match.is_some_and(|inm| if_none_match_matches(inm, etag))
    {
        let head = format!(
            "HTTP/1.1 304 Not Modified\r\n\
             ETag: {etag}\r\n\
             Cache-Control: {cache_control}\r\n\
             Content-Length: 0\r\n\
             {TABNET_ASSET_SECURITY_HEADERS}\
             Connection: close\r\n\r\n"
        );
        return AssetResponsePlan::NotModified { head };
    }

    if let Some(rh) = range_header {
        match parse_single_byte_range(rh, total_len) {
            Ok(Some((start, end))) => {
                let len = end - start + 1;
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\n\
                     Content-Type: {content_type}\r\n\
                     Content-Range: bytes {start}-{end}/{total_len}\r\n\
                     Content-Length: {len}\r\n\
                     ETag: {etag}\r\n\
                     Cache-Control: {cache_control}\r\n\
                     {TABNET_ASSET_SECURITY_HEADERS}\
                     Connection: close\r\n\r\n"
                );
                return AssetResponsePlan::Partial { head, start, len };
            }
            Err(()) => {
                let head = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\n\
                     Content-Range: bytes */{total_len}\r\n\
                     Content-Length: 0\r\n\
                     ETag: {etag}\r\n\
                     Cache-Control: {cache_control}\r\n\
                     {TABNET_ASSET_SECURITY_HEADERS}\
                     Connection: close\r\n\r\n"
                );
                return AssetResponsePlan::RangeNotSatisfiable { head };
            }
            Ok(None) => {}
        }
    }

    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {total_len}\r\n\
         ETag: {etag}\r\n\
         Cache-Control: {cache_control}\r\n\
         {TABNET_ASSET_SECURITY_HEADERS}\
         Connection: close\r\n\r\n"
    );
    AssetResponsePlan::Full { head }
}

async fn write_asset_headers_and_slice(
    stream: &mut TcpStream,
    is_head: bool,
    content_type: &str,
    cache_control: &str,
    if_none_match: Option<&str>,
    range_header: Option<&str>,
    bytes: &[u8],
) -> Result<(), RelayError> {
    let etag = etag_for_bytes(bytes);
    match plan_tabnet_asset_response(
        content_type,
        bytes.len() as u64,
        &etag,
        cache_control,
        if_none_match,
        range_header,
    ) {
        AssetResponsePlan::NotModified { head }
        | AssetResponsePlan::RangeNotSatisfiable { head } => {
            stream.write_all(head.as_bytes()).await?;
        }
        AssetResponsePlan::Partial { head, start, len } => {
            if is_head {
                stream.write_all(head.as_bytes()).await?;
            } else {
                let slice = &bytes[start as usize..(start + len) as usize];
                let mut buf = Vec::with_capacity(head.len() + slice.len());
                buf.extend_from_slice(head.as_bytes());
                buf.extend_from_slice(slice);
                stream.write_all(&buf).await?;
            }
        }
        AssetResponsePlan::Full { head } => {
            if is_head {
                stream.write_all(head.as_bytes()).await?;
            } else {
                let mut buf = Vec::with_capacity(head.len() + bytes.len());
                buf.extend_from_slice(head.as_bytes());
                buf.extend_from_slice(bytes);
                stream.write_all(&buf).await?;
            }
        }
    }
    stream.flush().await?;
    Ok(())
}

async fn handle_tabnet_asset(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    path: &str,
    tabnet_dir: Option<&std::path::Path>,
) -> Result<(), RelayError> {
    let Some(raw_rel) = path.strip_prefix("/tabnet/") else {
        return write_json_error(stream, 404, "Not Found", "asset not found").await;
    };
    let Some(rel_path) = sanitize_tabnet_relpath(raw_rel) else {
        return write_json_error(stream, 400, "Bad Request", "invalid asset path").await;
    };
    let Some(content_type) = content_type_for_tabnet_path(&rel_path) else {
        return write_json_error(stream, 404, "Not Found", "unknown tabnet asset").await;
    };
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let if_none_match = req.headers.get("if-none-match").map(String::as_str);
    let range_header = req.headers.get("range").map(String::as_str);
    let cache_control = cache_control_for_tabnet_asset(&rel_path, &req.target);

    if let Some(dir) = tabnet_dir {
        let candidate = dir.join(&rel_path);
        if let Ok(mut file) = tokio::fs::File::open(&candidate).await {
            if let Ok(meta) = file.metadata().await {
                if meta.is_file() {
                    let etag = etag_for_metadata(&meta);
                    match plan_tabnet_asset_response(
                        content_type,
                        meta.len(),
                        &etag,
                        cache_control,
                        if_none_match,
                        range_header,
                    ) {
                        AssetResponsePlan::NotModified { head }
                        | AssetResponsePlan::RangeNotSatisfiable { head } => {
                            stream.write_all(head.as_bytes()).await?;
                        }
                        AssetResponsePlan::Partial { head, start, len } => {
                            stream.write_all(head.as_bytes()).await?;
                            if !is_head {
                                file.seek(SeekFrom::Start(start)).await?;
                                let mut limited = file.take(len);
                                tokio::io::copy(&mut limited, stream).await?;
                            }
                        }
                        AssetResponsePlan::Full { head } => {
                            stream.write_all(head.as_bytes()).await?;
                            if !is_head {
                                tokio::io::copy(&mut file, stream).await?;
                            }
                        }
                    }
                    stream.flush().await?;
                    return Ok(());
                }
            }
        }
    }

    let embedded = match rel_path.to_str() {
        Some("app.js") => Some(TABNET_APP_JS.as_bytes()),
        Some("relay-net.js") => Some(TABNET_RELAY_NET_JS.as_bytes()),
        Some("vm-worker.js") => Some(TABNET_VM_WORKER_JS.as_bytes()),
        Some("vt100.js") => Some(TABNET_VT100_JS.as_bytes()),
        Some("styles.css") => Some(TABNET_STYLES_CSS.as_bytes()),
        Some("index.html") => Some(TABNET_PORTAL_HTML.as_bytes()),
        _ => None,
    };
    match embedded {
        Some(bytes) => {
            write_asset_headers_and_slice(
                stream,
                is_head,
                content_type,
                cache_control,
                if_none_match,
                range_header,
                bytes,
            )
            .await
        }
        None if rel_path == Path::new("version.json") => {
            let fallback = serde_json::to_vec(&serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "gitShortRev": "embedded",
                "gitDirty": false,
            }))?;
            write_asset_headers_and_slice(
                stream,
                is_head,
                content_type,
                cache_control,
                if_none_match,
                range_header,
                &fallback,
            )
            .await
        }
        None => write_json_error(stream, 404, "Not Found", "tabnet asset not bundled").await,
    }
}

fn authenticate_tabnet_ticket(
    req: &ParsedHttpRequest,
    query: Option<&str>,
    config: &RelayConfig,
) -> Result<RelayTicket, (u16, &'static str, String)> {
    let raw_ticket = req
        .headers
        .get("x-vakhta-relay-ticket")
        .cloned()
        .or_else(|| query.and_then(|q| extract_query_param(q, "ticket")))
        .ok_or_else(|| (401, "Unauthorized", "missing relay ticket".to_string()))?;

    verify_ticket(&raw_ticket, config.signing_secret.as_bytes(), now_ms()).map_err(
        |err| match err {
            RelayError::TicketExpired => (403, "Forbidden", "relay ticket has expired".to_string()),
            other => (401, "Unauthorized", other.to_string()),
        },
    )
}

fn check_session_scope(
    ticket: &RelayTicket,
    session_id: &str,
) -> Result<(), (u16, &'static str, String)> {
    if let Some(ref scoped) = ticket.scoped_session_id {
        if scoped != session_id {
            return Err((
                403,
                "Forbidden",
                format!("ephemeral ticket is scoped to session '{scoped}'"),
            ));
        }
    }
    Ok(())
}

async fn handle_tabnet_api_get(
    mut stream: TcpStream,
    req: &ParsedHttpRequest,
    path: &str,
    query: Option<&str>,
    config: &RelayConfig,
    upstream: Option<&VakhtaClient>,
) -> Result<(), RelayError> {
    let ticket = match authenticate_tabnet_ticket(req, query, config) {
        Ok(t) => t,
        Err((code, reason, msg)) => return write_json_error(&mut stream, code, reason, &msg).await,
    };
    let Some(client) = upstream else {
        return write_json_error(
            &mut stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };

    let guest_uri = ticket.guest_spiffe_id.to_uri();
    let rest = path.trim_start_matches("/v1/tabnet/");

    // 1. Live SSE stream: GET /v1/tabnet/sessions/{id}/events
    if let Some(sid_part) = rest.strip_prefix("sessions/") {
        if let Some(sid) = sid_part.strip_suffix("/events") {
            let sid = percent_decode(sid);
            if sid.is_empty() || sid.contains('/') {
                return write_json_error(&mut stream, 400, "Bad Request", "invalid session_id")
                    .await;
            }
            if let Err((code, reason, msg)) = check_session_scope(&ticket, &sid) {
                return write_json_error(&mut stream, code, reason, &msg).await;
            }
            let since_seq = query
                .and_then(|q| extract_query_param(q, "since_seq"))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            return proxy_tabnet_sse(stream, client, &sid, since_seq, &ticket).await;
        }

        // 2. Single session metadata + deltas: GET /v1/tabnet/sessions/{id}
        if !sid_part.contains('/') && !sid_part.is_empty() {
            let sid = percent_decode(sid_part);
            if let Err((code, reason, msg)) = check_session_scope(&ticket, &sid) {
                return write_json_error(&mut stream, code, reason, &msg).await;
            }
            return proxy_upstream_get(
                &mut stream,
                client,
                &format!("/v1/sessions/{}", percent_encode(&sid)),
                &guest_uri,
                "application/json",
            )
            .await;
        }
    }

    // 3. Session list (filtered to scoped_session_id if ticket is scoped): GET /v1/tabnet/sessions
    if rest == "sessions" {
        let resp = match client
            .http()
            .get(client.url("/v1/sessions"))
            .header("x-spiffe-id", &guest_uri)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                return write_json_error(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    &format!("upstream control plane request failed: {err}"),
                )
                .await;
            }
        };
        let status = resp.status().as_u16();
        let reason = resp.status().canonical_reason().unwrap_or("OK");
        let bytes = resp.bytes().await.unwrap_or_default();
        if status == 200 {
            if let Some(ref scoped) = ticket.scoped_session_id {
                if let Ok(mut list) = serde_json::from_slice::<Vec<serde_json::Value>>(&bytes) {
                    list.retain(|item| item["session"]["session_id"].as_str() == Some(scoped));
                    let filtered = serde_json::to_vec(&list)?;
                    return write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json",
                        &filtered,
                    )
                    .await;
                }
            }
        }
        return write_http_response(&mut stream, status, reason, "application/json", &bytes).await;
    }

    // 4. Read-only runner list: GET /v1/tabnet/runners
    if rest == "runners" {
        return proxy_upstream_get(
            &mut stream,
            client,
            "/v1/runners",
            &guest_uri,
            "application/json",
        )
        .await;
    }

    // 5. Read-only full CAS turn transcript artifact: GET /v1/tabnet/cas/{digest}
    if let Some(digest) = rest.strip_prefix("cas/") {
        if digest.is_empty()
            || digest.contains('/')
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return write_json_error(&mut stream, 400, "Bad Request", "invalid CAS digest").await;
        }
        return proxy_upstream_get(
            &mut stream,
            client,
            &format!("/v1/cas/{digest}"),
            &guest_uri,
            "text/plain; charset=utf-8",
        )
        .await;
    }

    write_json_error(&mut stream, 404, "Not Found", "tabnet route not found").await
}

async fn proxy_upstream_get(
    stream: &mut TcpStream,
    client: &VakhtaClient,
    upstream_path: &str,
    guest_uri: &str,
    default_ct: &str,
) -> Result<(), RelayError> {
    let resp = match client
        .http()
        .get(client.url(upstream_path))
        .header("x-spiffe-id", guest_uri)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                stream,
                502,
                "Bad Gateway",
                &format!("upstream control plane request failed: {err}"),
            )
            .await;
        }
    };
    let status = resp.status().as_u16();
    let reason = resp.status().canonical_reason().unwrap_or("OK");
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(default_ct)
        .to_string();
    let bytes = resp.bytes().await.unwrap_or_default();
    write_http_response(stream, status, reason, &content_type, &bytes).await
}

async fn proxy_tabnet_sse(
    mut stream: TcpStream,
    client: &VakhtaClient,
    session_id: &str,
    since_seq: u64,
    ticket: &RelayTicket,
) -> Result<(), RelayError> {
    let guest_uri = ticket.guest_spiffe_id.to_uri();
    let upstream_path = format!(
        "/v1/sessions/{}/events?since_seq={since_seq}",
        percent_encode(session_id)
    );
    let mut upstream_resp = match client
        .http()
        .get(client.url(&upstream_path))
        .header("accept", "text/event-stream")
        .header("x-spiffe-id", &guest_uri)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                &mut stream,
                502,
                "Bad Gateway",
                &format!("failed to open upstream SSE stream: {err}"),
            )
            .await;
        }
    };

    if !upstream_resp.status().is_success() {
        let status = upstream_resp.status().as_u16();
        let reason = upstream_resp.status().canonical_reason().unwrap_or("Error");
        let body = upstream_resp.bytes().await.unwrap_or_default();
        return write_http_response(&mut stream, status, reason, "application/json", &body).await;
    }

    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream; charset=utf-8\r\n\
                Cache-Control: no-cache\r\n\
                Connection: keep-alive\r\n\
                Transfer-Encoding: chunked\r\n\r\n";
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;

    let remaining_ms = ticket.expires_at_ms.saturating_sub(now_ms());
    let deadline = tokio::time::sleep(Duration::from_millis(remaining_ms));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            () = &mut deadline => {
                let _ = write_http_chunk(&mut stream, b"event: expired\ndata: {\"reason\":\"ticket expired\"}\n\n").await;
                break;
            }
            chunk_res = upstream_resp.chunk() => {
                match chunk_res {
                    Ok(Some(chunk)) if !chunk.is_empty() => {
                        if write_http_chunk(&mut stream, &chunk).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;
    Ok(())
}

async fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> Result<(), RelayError> {
    let prefix = format!("{:x}\r\n", data.len());
    let mut buf = Vec::with_capacity(prefix.len() + data.len() + 2);
    buf.extend_from_slice(prefix.as_bytes());
    buf.extend_from_slice(data);
    buf.extend_from_slice(b"\r\n");
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct TabnetSteerRequest {
    prompt: String,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    tab_request_id: Option<String>,
    #[serde(default)]
    grant_token: Option<String>,
    #[serde(default)]
    step_up_token: Option<String>,
}

async fn handle_tabnet_session_steer(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    raw_sid: &str,
    query: Option<&str>,
    config: &RelayConfig,
    upstream: Option<&VakhtaClient>,
) -> Result<(), RelayError> {
    let ticket = match authenticate_tabnet_ticket(req, query, config) {
        Ok(t) => t,
        Err((code, reason, msg)) => return write_json_error(stream, code, reason, &msg).await,
    };
    let sid = percent_decode(raw_sid);
    if sid.is_empty() || sid.contains('/') {
        return write_json_error(stream, 400, "Bad Request", "invalid session_id").await;
    }
    if let Err((code, reason, msg)) = check_session_scope(&ticket, &sid) {
        return write_json_error(stream, code, reason, &msg).await;
    }
    let Some(client) = upstream else {
        return write_json_error(
            stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };

    let body: TabnetSteerRequest = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(err) => {
            return write_json_error(
                stream,
                400,
                "Bad Request",
                &format!("invalid steer request JSON: {err}"),
            )
            .await;
        }
    };
    let prompt = body.prompt.trim();
    if prompt.is_empty() {
        return write_json_error(stream, 400, "Bad Request", "prompt must not be empty").await;
    }

    let request_id = body
        .request_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("tabnet-{}", now_ms()));
    let steer_path = format!("/v1/sessions/{}/steer", percent_encode(&sid));

    // Path 1: Approved ephemeral tab grant with `session:steer` — present the tab's own
    // ephemeral mTLS client certificate so vakhtad/Cedar enforces its attenuated permissions.
    if let (Some(tab_req_id), Some(grant_token)) = (
        body.tab_request_id.as_deref().filter(|s| !s.is_empty()),
        body.grant_token.as_deref().filter(|s| !s.is_empty()),
    ) {
        let creds_resp = match client
            .http()
            .post(client.url(&format!(
                "/v1/tab-requests/{}/credentials",
                percent_encode(tab_req_id)
            )))
            .json(&serde_json::json!({ "grant_token": grant_token }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                return write_json_error(
                    stream,
                    502,
                    "Bad Gateway",
                    &format!("failed to verify tab grant credentials: {err}"),
                )
                .await;
            }
        };
        if !creds_resp.status().is_success() {
            let status = creds_resp.status().as_u16();
            let reason = creds_resp
                .status()
                .canonical_reason()
                .unwrap_or("Forbidden");
            let bytes = creds_resp.bytes().await.unwrap_or_default();
            return write_http_response(stream, status, reason, "application/json", &bytes).await;
        }
        let creds: TabGrantCredentialsView = match creds_resp.json().await {
            Ok(c) => c,
            Err(err) => {
                return write_json_error(
                    stream,
                    502,
                    "Bad Gateway",
                    &format!("invalid tab grant credentials payload: {err}"),
                )
                .await;
            }
        };
        if !creds
            .request
            .granted_permissions
            .iter()
            .any(|p| p == "session:steer")
        {
            return write_json_error(
                stream,
                403,
                "Forbidden",
                "approved tab grant does not include session:steer",
            )
            .await;
        }
        if let Some(ref allowed_sessions) = creds.request.granted_session_ids {
            if !allowed_sessions.iter().any(|s| s == &sid) {
                return write_json_error(
                    stream,
                    403,
                    "Forbidden",
                    &format!("approved tab grant is not scoped to session '{sid}'"),
                )
                .await;
            }
        }

        let payload = serde_json::json!({
            "request_id": request_id,
            "prompt": prompt,
            "requested_by": creds.spiffe_id,
        });
        let resp = if let (Some(cert_pem), Some(key_pem)) = (
            creds.client_cert_pem.as_deref(),
            creds.client_key_pem.as_deref(),
        ) {
            let tls_ca = config
                .control_plane
                .as_ref()
                .and_then(|c| c.tls_ca.as_deref());
            let tab_client = match VakhtaClient::connect_with_pem(
                client.base_url(),
                tls_ca,
                cert_pem,
                key_pem,
            ) {
                Ok(c) => c,
                Err(err) => {
                    return write_json_error(
                        stream,
                        502,
                        "Bad Gateway",
                        &format!("failed to build ephemeral tab mTLS client: {err}"),
                    )
                    .await;
                }
            };
            tab_client
                .http()
                .request(Method::POST, tab_client.url(&steer_path))
                .json(&payload)
                .send()
                .await
        } else {
            client
                .http()
                .request(Method::POST, client.url(&steer_path))
                .header("x-spiffe-id", &creds.spiffe_id)
                .json(&payload)
                .send()
                .await
        };
        return match resp {
            Ok(r) => {
                let status = r.status().as_u16();
                let reason = r.status().canonical_reason().unwrap_or("OK");
                let bytes = r.bytes().await.unwrap_or_default();
                write_http_response(stream, status, reason, "application/json", &bytes).await
            }
            Err(err) => {
                write_json_error(
                    stream,
                    502,
                    "Bad Gateway",
                    &format!("upstream steer request failed: {err}"),
                )
                .await
            }
        };
    }

    // Path 2: Read-only guest with an explicit verified step-up token.
    let step_up_token = body
        .step_up_token
        .as_deref()
        .or_else(|| req.headers.get("x-step-up-token").map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(token) = step_up_token else {
        return write_json_error(
            stream,
            403,
            "Forbidden",
            "steering requires an approved session:steer grant or a verified step-up token",
        )
        .await;
    };

    let guest_uri = ticket.guest_spiffe_id.to_uri();
    let payload = serde_json::json!({
        "request_id": request_id,
        "prompt": prompt,
        "requested_by": guest_uri,
    });
    match client
        .http()
        .request(Method::POST, client.url(&steer_path))
        .header("x-spiffe-id", &guest_uri)
        .header("x-step-up-token", token)
        .json(&payload)
        .send()
        .await
    {
        Ok(r) => {
            let status = r.status().as_u16();
            let reason = r.status().canonical_reason().unwrap_or("OK");
            let bytes = r.bytes().await.unwrap_or_default();
            write_http_response(stream, status, reason, "application/json", &bytes).await
        }
        Err(err) => {
            write_json_error(
                stream,
                502,
                "Bad Gateway",
                &format!("upstream step-up steer request failed: {err}"),
            )
            .await
        }
    }
}

async fn handle_tabnet_stepup_challenge(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    query: Option<&str>,
    config: &RelayConfig,
    upstream: Option<&VakhtaClient>,
) -> Result<(), RelayError> {
    let ticket = match authenticate_tabnet_ticket(req, query, config) {
        Ok(t) => t,
        Err((code, reason, msg)) => return write_json_error(stream, code, reason, &msg).await,
    };
    let Some(client) = upstream else {
        return write_json_error(
            stream,
            503,
            "Service Unavailable",
            "control-plane bridge is not configured on vakhta-relay",
        )
        .await;
    };

    let mut payload: serde_json::Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(err) => {
            return write_json_error(
                stream,
                400,
                "Bad Request",
                &format!("invalid step-up challenge JSON: {err}"),
            )
            .await;
        }
    };
    let guest_uri = ticket.guest_spiffe_id.to_uri();
    if let Some(obj) = payload.as_object_mut() {
        // Never allow client-supplied guest_spiffe_id to mismatch the mTLS peer identity.
        obj.remove("guest_spiffe_id");
    }

    let resp = match client
        .http()
        .request(Method::POST, client.url("/v1/stepup/challenge"))
        .header("x-spiffe-id", &guest_uri)
        .json(&payload)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return write_json_error(
                stream,
                502,
                "Bad Gateway",
                &format!("step-up challenge upstream error: {err}"),
            )
            .await;
        }
    };
    let status = resp.status().as_u16();
    let reason = resp.status().canonical_reason().unwrap_or("OK");
    let bytes = resp.bytes().await.unwrap_or_default();
    write_http_response(stream, status, reason, "application/json", &bytes).await
}

async fn handle_onboard(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    config: &RelayConfig,
) -> Result<(), RelayError> {
    let payload: OnboardRequest = match serde_json::from_slice(&req.body) {
        Ok(val) => val,
        Err(err) => {
            return write_json_error(
                stream,
                400,
                "Bad Request",
                &format!("invalid onboard JSON: {err}"),
            )
            .await;
        }
    };

    if !constant_time_eq(
        payload.invite_secret.as_bytes(),
        config.invite_secret.as_bytes(),
    ) {
        return write_json_error(stream, 401, "Unauthorized", "invalid invite secret").await;
    }

    let guest_id = match SpiffeIdentity::parse(&payload.guest_spiffe_id) {
        Ok(id) if matches!(id.principal, SpiffePrincipal::Guest { .. }) => id,
        Ok(id) => {
            return write_json_error(
                stream,
                403,
                "Forbidden",
                &format!("only SpiffePrincipal::Guest may onboard: {id}"),
            )
            .await;
        }
        Err(err) => {
            return write_json_error(stream, 400, "Bad Request", &err.to_string()).await;
        }
    };

    let max_ttl = config.max_ttl_secs.min(MAX_TICKET_TTL_SECS);
    let ttl_secs = payload.ttl_secs.unwrap_or(config.default_ttl_secs);
    if ttl_secs == 0 || ttl_secs > max_ttl {
        return write_json_error(
            stream,
            400,
            "Bad Request",
            &format!("requested ttl_secs {ttl_secs} exceeds allowed range 1..={max_ttl}"),
        )
        .await;
    }

    let max_bytes_cap = config.max_bytes_ceiling.min(MAX_BYTES_CEILING);
    let max_bytes = payload.max_bytes.unwrap_or(config.default_max_bytes);
    if max_bytes == 0 || max_bytes > max_bytes_cap {
        return write_json_error(
            stream,
            400,
            "Bad Request",
            &format!("requested max_bytes {max_bytes} exceeds allowed range 1..={max_bytes_cap}"),
        )
        .await;
    }

    let server_set: HashSet<SocketAddr> = config.allowed_peers.iter().copied().collect();
    let allowed_peers = match payload.requested_peers {
        Some(requested) => {
            if requested.is_empty() {
                return write_json_error(
                    stream,
                    400,
                    "Bad Request",
                    "requested_peers cannot be empty",
                )
                .await;
            }
            for peer in &requested {
                if !server_set.contains(peer) {
                    return write_json_error(
                        stream,
                        403,
                        "Forbidden",
                        &format!("peer {peer} is not in relay allowlist"),
                    )
                    .await;
                }
            }
            requested
        }
        None => config.allowed_peers.clone(),
    };

    let issued_at_ms = now_ms();
    let expires_at_ms = issued_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
    let seq = TICKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ticket_id = format!("rly-{seq:06}");

    let scoped_session_id = payload
        .scoped_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let ticket = RelayTicket {
        ticket_id: ticket_id.clone(),
        guest_spiffe_id: guest_id.clone(),
        issued_at_ms,
        expires_at_ms,
        max_bytes,
        allowed_peers: allowed_peers.clone(),
        scoped_session_id: scoped_session_id.clone(),
    };
    let signed = sign_ticket(&ticket, config.signing_secret.as_bytes())?;

    let host_header = req
        .headers
        .get("host")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:8444".to_string());
    let ws_base = config
        .public_ws_base
        .clone()
        .unwrap_or_else(|| format!("ws://{host_header}/ws/udp"));
    let ws_url = format!("{ws_base}?ticket={}", percent_encode(&signed));
    let http_scheme = if ws_base.starts_with("wss://") {
        "https"
    } else {
        "http"
    };
    let portal_query = match scoped_session_id.as_deref() {
        Some(sid) => format!("?session={}", percent_encode(sid)),
        None => String::new(),
    };
    let portal_url = format!(
        "{http_scheme}://{host_header}/portal{portal_query}#ticket={}",
        percent_encode(&signed)
    );

    let resp = OnboardResponse {
        ticket_id,
        ticket: signed,
        ws_url,
        portal_url,
        guest_spiffe_id: guest_id.to_uri(),
        scoped_session_id,
        issued_at_ms,
        expires_at_ms,
        max_bytes,
        allowed_peers,
        firewall_group: "guest-ephemeral".to_string(),
        step_up_required_for_mutations: true,
    };
    let body = serde_json::to_vec(&resp)?;
    write_http_response(stream, 200, "OK", "application/json", &body).await
}

async fn handle_ws_udp(
    mut stream: TcpStream,
    req: &ParsedHttpRequest,
    query: Option<&str>,
    config: Arc<RelayConfig>,
) -> Result<(), RelayError> {
    let Some(raw_ticket) = query.and_then(|q| extract_query_param(q, "ticket")) else {
        return write_json_error(&mut stream, 401, "Unauthorized", "missing relay ticket").await;
    };

    let ticket = match verify_ticket(&raw_ticket, config.signing_secret.as_bytes(), now_ms()) {
        Ok(t) => t,
        Err(RelayError::TicketExpired) => {
            return write_json_error(&mut stream, 403, "Forbidden", "relay ticket has expired")
                .await;
        }
        Err(err) => {
            return write_json_error(&mut stream, 401, "Unauthorized", &err.to_string()).await;
        }
    };

    let server_set: HashSet<SocketAddr> = config.allowed_peers.iter().copied().collect();
    let effective_peers: HashSet<SocketAddr> = ticket
        .allowed_peers
        .iter()
        .copied()
        .filter(|addr| server_set.contains(addr))
        .collect();
    if effective_peers.is_empty() {
        return write_json_error(
            &mut stream,
            403,
            "Forbidden",
            "ticket has no allowlisted UDP peers",
        )
        .await;
    }

    let is_ws = req
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(ws_key) = req.headers.get("sec-websocket-key") else {
        return write_json_error(
            &mut stream,
            400,
            "Bad Request",
            "missing Sec-WebSocket-Key header",
        )
        .await;
    };
    if !is_ws {
        return write_json_error(
            &mut stream,
            400,
            "Bad Request",
            "expected Upgrade: websocket header",
        )
        .await;
    }

    let accept = compute_accept_key(ws_key);
    let upgrade_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(upgrade_resp.as_bytes()).await?;
    stream.flush().await?;

    let ws = WsStream::from_tcp(
        stream,
        WsRole::Server,
        DEFAULT_MAX_FRAME_SIZE,
        req.trailing.clone(),
    );
    let (mut ws_reader, mut ws_writer) = ws.into_split();

    let udp = UdpSocket::bind("0.0.0.0:0").await?;
    let mut udp_buf = vec![0u8; MAX_UDP_PAYLOAD + 64];
    let mut bytes_transferred: u64 = 0;

    let remaining_ms = ticket.expires_at_ms.saturating_sub(now_ms());
    let deadline = tokio::time::sleep(Duration::from_millis(remaining_ms));
    tokio::pin!(deadline);

    // Send periodic WebSocket Ping frames so reverse proxies and NATs keep idle
    // `/ws/udp` tunnels alive and half-open peers are detected promptly.
    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(25),
        Duration::from_secs(25),
    );
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            () = &mut deadline => {
                let _ = ws_writer
                    .write_message(&WsMessage::Close(Some((4001, "relay ticket expired".into()))))
                    .await;
                break;
            }
            _ = keepalive.tick() => {
                if ws_writer
                    .write_message(&WsMessage::Ping(b"keepalive".to_vec()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ws_res = ws_reader.read_message() => {
                match ws_res {
                    Ok(Some(WsMessage::Binary(frame))) => {
                        if frame.as_slice() == RELAY_HEARTBEAT_FRAME {
                            if ws_writer
                                .write_message(&WsMessage::Binary(RELAY_HEARTBEAT_FRAME.to_vec()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        let Ok((dest_v4, payload)) = decode_udp_frame(&frame) else {
                            continue;
                        };
                        let dest = SocketAddr::V4(dest_v4);
                        // Strictly enforce destination allowlist to prevent open UDP relay abuse.
                        if !effective_peers.contains(&dest) {
                            continue;
                        }
                        let next_bytes = bytes_transferred.saturating_add(payload.len() as u64);
                        if next_bytes > ticket.max_bytes {
                            let _ = ws_writer
                                .write_message(&WsMessage::Close(Some((
                                    4002,
                                    "byte quota exceeded".into(),
                                ))))
                                .await;
                            break;
                        }
                        bytes_transferred = next_bytes;
                        let _ = udp.send_to(payload, dest).await;
                    }
                    Ok(Some(WsMessage::Ping(data))) => {
                        if ws_writer.write_message(&WsMessage::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(WsMessage::Pong(_))) => {}
                    Ok(Some(WsMessage::Close(detail))) => {
                        let _ = ws_writer.write_message(&WsMessage::Close(detail)).await;
                        break;
                    }
                    Ok(Some(WsMessage::Text(_))) => {
                        let _ = ws_writer
                            .write_message(&WsMessage::Close(Some((
                                1003,
                                "binary UDP frames required".into(),
                            ))))
                            .await;
                        break;
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            udp_res = udp.recv_from(&mut udp_buf) => {
                let Ok((n, src)) = udp_res else {
                    break;
                };
                if !effective_peers.contains(&src) {
                    continue;
                }
                let SocketAddr::V4(src_v4) = src else {
                    continue;
                };
                let next_bytes = bytes_transferred.saturating_add(n as u64);
                if next_bytes > ticket.max_bytes {
                    let _ = ws_writer
                        .write_message(&WsMessage::Close(Some((
                            4002,
                            "byte quota exceeded".into(),
                        ))))
                        .await;
                    break;
                }
                bytes_transferred = next_bytes;
                let frame = encode_udp_frame(src_v4, &udp_buf[..n]);
                if ws_writer.write_message(&WsMessage::Binary(frame)).await.is_err() {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Running handle for a zero-root local UDP-to-WebSocket guest tunnel bridge.
pub struct GuestTunnelHandle {
    pub local_addr: SocketAddr,
    pub task: JoinHandle<Result<(), RelayError>>,
}

/// Start a zero-root local UDP socket bridging opaque Nebula UDP datagrams over `vakhta-relay`.
pub async fn start_guest_tunnel(
    relay_url: &str,
    ticket: &str,
    local_udp_bind: SocketAddr,
    remote_peer: SocketAddrV4,
) -> Result<GuestTunnelHandle, RelayError> {
    let (host, port, base_path) = parse_relay_url(relay_url)?;
    let path_and_query = format!(
        "{base_path}/ws/udp?ticket={}",
        percent_encode(ticket.trim())
    );
    let ws = connect_websocket(&host, port, &path_and_query).await?;
    let udp = UdpSocket::bind(local_udp_bind).await?;
    let local_addr = udp.local_addr()?;

    let task = tokio::spawn(async move {
        let (mut ws_reader, mut ws_writer) = ws.into_split();
        let mut udp_buf = vec![0u8; MAX_UDP_PAYLOAD + 64];
        let mut last_local_client: Option<SocketAddr> = None;

        loop {
            tokio::select! {
                udp_res = udp.recv_from(&mut udp_buf) => {
                    let (n, src) = udp_res?;
                    last_local_client = Some(src);
                    let frame = encode_udp_frame(remote_peer, &udp_buf[..n]);
                    ws_writer.write_message(&WsMessage::Binary(frame)).await?;
                }
                ws_res = ws_reader.read_message() => {
                    match ws_res? {
                        Some(WsMessage::Binary(frame)) => {
                            let Ok((_src, payload)) = decode_udp_frame(&frame) else {
                                continue;
                            };
                            if let Some(client_addr) = last_local_client {
                                let _ = udp.send_to(payload, client_addr).await;
                            }
                        }
                        Some(WsMessage::Ping(p)) => {
                            ws_writer.write_message(&WsMessage::Pong(p)).await?;
                        }
                        Some(WsMessage::Pong(_)) => {}
                        Some(WsMessage::Close(_)) | None => break,
                        Some(WsMessage::Text(_)) => {}
                    }
                }
            }
        }
        Ok(())
    });

    Ok(GuestTunnelHandle { local_addr, task })
}

/// Parse an `http://` or `ws://` relay base URL into `(host, port, base_path)`.
pub fn parse_relay_url(url: &str) -> Result<(String, u16, String), RelayError> {
    let stripped = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("ws://"))
        .ok_or_else(|| {
            RelayError::InvalidUrl(format!("expected http:// or ws:// URL, got: {url}"))
        })?;
    let (host_port, base_path) = match stripped.split_once('/') {
        Some((hp, rest)) => {
            let trimmed = rest.trim_end_matches('/');
            if trimmed.is_empty() {
                (hp, String::new())
            } else {
                (hp, format!("/{trimmed}"))
            }
        }
        None => (stripped, String::new()),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => {
            let port_num = p
                .parse::<u16>()
                .map_err(|_| RelayError::InvalidUrl(format!("invalid port in {url}")))?;
            (h.to_string(), port_num)
        }
        None => (host_port.to_string(), 80),
    };
    if host.is_empty() {
        return Err(RelayError::InvalidUrl(format!("empty host in {url}")));
    }
    Ok((host, port, base_path))
}

fn extract_query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) =
                (from_hex_digit(bytes[i + 1]), from_hex_digit(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_frame_roundtrips_without_altering_opaque_ciphertext() {
        let peer = SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 1), 4242);
        let ciphertext = vec![0x00, 0xff, 0x13, 0x37, 0xde, 0xad, 0xbe, 0xef];
        let encoded = encode_udp_frame(peer, &ciphertext);
        assert_eq!(encoded.len(), 6 + ciphertext.len());
        let (decoded_peer, decoded_payload) = decode_udp_frame(&encoded).expect("decode");
        assert_eq!(decoded_peer, peer);
        assert_eq!(decoded_payload, ciphertext.as_slice());

        assert!(decode_udp_frame(&[10, 77, 0]).is_err());
        assert!(decode_udp_frame(&[10, 77, 0, 1, 0, 0]).is_err());
    }

    #[test]
    fn relay_ticket_signs_verifies_and_rejects_tampering_or_expiry() {
        let secret = b"relay-hmac-secret";
        let guest = SpiffeIdentity::parse("spiffe://vakhta.internal/guest/g1").expect("guest");
        let ticket = RelayTicket {
            ticket_id: "rly-000001".to_string(),
            guest_spiffe_id: guest,
            issued_at_ms: 10_000,
            expires_at_ms: 70_000,
            max_bytes: 4096,
            allowed_peers: vec![SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(127, 0, 0, 1),
                4242,
            ))],
            scoped_session_id: Some("sess-1".to_string()),
        };
        let signed = sign_ticket(&ticket, secret).expect("sign");
        let verified = verify_ticket(&signed, secret, 20_000).expect("verify");
        assert_eq!(verified, ticket);

        assert!(matches!(
            verify_ticket(&signed, secret, 70_000),
            Err(RelayError::TicketExpired)
        ));
        assert!(verify_ticket(&signed, b"wrong-secret", 20_000).is_err());
        assert!(verify_ticket(&format!("{signed}00"), secret, 20_000).is_err());
    }

    #[test]
    fn tabnet_asset_cache_control_respects_snapshot_meta_and_versioned_urls() {
        let meta_cc = cache_control_for_tabnet_asset(
            Path::new("vakhta-vm.snap.meta.json"),
            "/tabnet/vakhta-vm.snap.meta.json",
        );
        assert_eq!(meta_cc, "no-store");
        assert_eq!(
            cache_control_for_tabnet_asset(Path::new("version.json"), "/tabnet/version.json"),
            "no-store"
        );
        // no-store must never short-circuit to 304 even on matching ETag.
        match plan_tabnet_asset_response(
            "application/json",
            128,
            "\"abc\"",
            meta_cc,
            Some("\"abc\""),
            None,
        ) {
            AssetResponsePlan::Full { head } => {
                assert!(head.contains("Cache-Control: no-store\r\n"));
            }
            _ => panic!("expected Full 200 response for no-store asset"),
        }

        let versioned_cc = cache_control_for_tabnet_asset(
            Path::new("vakhta-vm.snap.gz"),
            "/tabnet/vakhta-vm.snap.gz?v=deadbeef",
        );
        assert_eq!(versioned_cc, "public, max-age=31536000, immutable");
        match plan_tabnet_asset_response(
            "application/octet-stream",
            1024,
            "\"snap\"",
            versioned_cc,
            None,
            None,
        ) {
            AssetResponsePlan::Full { head } => {
                assert!(head.contains("Cache-Control: public, max-age=31536000, immutable\r\n"));
            }
            _ => panic!("expected Full 200 response"),
        }

        let default_cc = cache_control_for_tabnet_asset(Path::new("app.js"), "/tabnet/app.js");
        assert_eq!(default_cc, "public, max-age=300");
        match plan_tabnet_asset_response(
            "application/javascript",
            512,
            "\"app\"",
            default_cc,
            Some("\"app\""),
            None,
        ) {
            AssetResponsePlan::NotModified { head } => {
                assert!(head.contains("304 Not Modified"));
                assert!(head.contains("Cache-Control: public, max-age=300\r\n"));
            }
            _ => panic!("expected 304 Not Modified for default cacheable asset"),
        }
    }
}
