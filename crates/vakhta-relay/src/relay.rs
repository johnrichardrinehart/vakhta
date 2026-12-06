use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use vakhta_core::identity::{SpiffeIdentity, SpiffePrincipal};
use vakhta_core::now_ms;

use crate::ws::{
    DEFAULT_MAX_FRAME_SIZE, WsError, WsMessage, WsRole, WsStream, compute_accept_key,
    connect_websocket, find_header_end,
};

type HmacSha256 = Hmac<Sha256>;

/// Default guest relay ticket lifetime (10 minutes).
pub const DEFAULT_TICKET_TTL_SECS: u64 = 10 * 60;

/// Maximum guest relay ticket lifetime (15 minutes).
pub const MAX_TICKET_TTL_SECS: u64 = 15 * 60;

/// Default per-session byte quota (16 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Hard ceiling for per-session byte quota (64 MiB).
pub const MAX_BYTES_CEILING: u64 = 64 * 1024 * 1024;

/// Maximum UDP datagram payload accepted in a single relay frame.
pub const MAX_UDP_PAYLOAD: usize = 65_507;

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

/// Short-lived HMAC-authenticated ticket authorizing a blind guest UDP relay session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicket {
    pub ticket_id: String,
    pub guest_spiffe_id: SpiffeIdentity,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_bytes: u64,
    pub allowed_peers: Vec<SocketAddr>,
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
}

/// Response payload returned by `POST /v1/guest/onboard`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardResponse {
    pub ticket_id: String,
    pub ticket: String,
    pub ws_url: String,
    pub guest_spiffe_id: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_bytes: u64,
    pub allowed_peers: Vec<SocketAddr>,
    pub firewall_group: String,
    pub step_up_required_for_mutations: bool,
}

/// Static HTML/JS `tabnet` portal page served at `GET /portal`.
pub const TABNET_PORTAL_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>vakhta tabnet guest portal</title>
  <style>
    :root { color-scheme: dark; }
    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0a0a0c; color: #e6e6eb; margin: 2rem auto; max-width: 52rem; line-height: 1.5; padding: 0 1rem; }
    h1, h2 { color: #ffffff; }
    section { border: 1px solid #26262e; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; background: #111116; }
    code, pre { background: #191920; padding: 0.15rem 0.4rem; border-radius: 4px; }
    pre { padding: 0.75rem; overflow-x: auto; }
    label { display: block; margin-top: 0.6rem; font-size: 0.9rem; color: #b8b8c4; }
    input, button { font: inherit; padding: 0.45rem 0.65rem; border-radius: 4px; border: 1px solid #32323d; background: #16161d; color: #fff; }
    input { width: 100%; box-sizing: border-box; margin-top: 0.25rem; }
    button { margin-top: 0.8rem; cursor: pointer; background: #243b55; border-color: #3a5c84; }
    button:hover { background: #2e4b6c; }
    .warn { color: #f6c177; }
  </style>
</head>
<body>
  <h1>vakhta tabnet — Zero-Install Guest Portal</h1>
  <section>
    <h2>1. Blind Nebula-WASM Transport (gvisor/netstack)</h2>
    <p>This portal bootstraps an ephemeral Nebula-WASM userspace tunnel inside the browser tab using <code>gvisor/netstack</code> over WebSocket <code>/ws/udp</code>.</p>
    <ul>
      <li>Outer frame format: <code>[4B IPv4][2B big-endian port][opaque Nebula UDP ciphertext]</code>.</li>
      <li>The edge relay never decrypts inner Noise/Nebula packets and enforces an explicit UDP peer allowlist.</li>
      <li>Guest certificates belong to firewall group <code>guest-ephemeral</code> (C2 gateway HTTPS only; zero lateral movement to Mycelium hosts).</li>
    </ul>
  </section>
  <section>
    <h2>2. Mint Short-Lived Relay Ticket</h2>
    <label>Guest SPIFFE ID
      <input id="spiffeId" value="spiffe://vakhta.internal/guest/browser-1" />
    </label>
    <label>Invite Secret
      <input id="inviteSecret" type="password" placeholder="ephemeral invite secret" />
    </label>
    <button id="onboardBtn" type="button">Request Relay Ticket</button>
    <pre id="ticketOut">Waiting for onboarding request...</pre>
  </section>
  <section>
    <h2>3. Read-Only Default and Step-Up Authentication</h2>
    <p class="warn">Guest sessions can observe session streams immediately. Privileged actions (<code>steer</code>, <code>approve</code>, <code>trust</code>, <code>scrub</code>) require a human-verified <code>X-Step-Up-Token</code>.</p>
    <pre>vakhta stepup challenge --spiffe-id spiffe://vakhta.internal/guest/browser-1 --action steer --resource &lt;session-id&gt;
# Approve from owned device:
vakhta stepup verify &lt;challenge-id&gt; --approver-spiffe-id spiffe://vakhta.internal/human/&lt;user&gt; --method fido2</pre>
  </section>
  <script>
    document.getElementById('onboardBtn').addEventListener('click', async () => {
      const out = document.getElementById('ticketOut');
      const guest_spiffe_id = document.getElementById('spiffeId').value.trim();
      const invite_secret = document.getElementById('inviteSecret').value;
      out.textContent = 'Requesting short-lived relay ticket...';
      try {
        const res = await fetch('/v1/guest/onboard', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ guest_spiffe_id, invite_secret })
        });
        const text = await res.text();
        out.textContent = res.status + ' ' + res.statusText + '\n' + text;
      } catch (err) {
        out.textContent = 'Request failed: ' + err;
      }
    });
  </script>
</body>
</html>
"#;

/// Bound blind WebSocket-to-UDP edge relay server.
pub struct RelayServer {
    listener: TcpListener,
    config: Arc<RelayConfig>,
}

impl RelayServer {
    /// Bind the relay HTTP/WebSocket listener on `listen_addr`.
    pub async fn bind(listen_addr: SocketAddr, config: RelayConfig) -> Result<Self, RelayError> {
        config.validate()?;
        let listener = TcpListener::bind(listen_addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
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
            let (stream, _peer) = self.listener.accept().await?;
            let cfg = Arc::clone(&self.config);
            tokio::spawn(async move {
                let _ = handle_connection(stream, cfg).await;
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
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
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
    config: Arc<RelayConfig>,
) -> Result<(), RelayError> {
    let req = read_http_request(&mut stream).await?;
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    match (req.method.as_str(), path) {
        ("GET", "/healthz") => {
            let body = serde_json::to_vec(&serde_json::json!({
                "status": "ok",
                "service": "vakhta-relay",
                "allowed_peers": config.allowed_peers,
            }))?;
            write_http_response(&mut stream, 200, "OK", "application/json", &body).await
        }
        ("GET", "/portal") | ("GET", "/") => {
            write_http_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                TABNET_PORTAL_HTML.as_bytes(),
            )
            .await
        }
        ("POST", "/v1/guest/onboard") => handle_onboard(&mut stream, &req, &config).await,
        ("GET", "/ws/udp") => handle_ws_udp(stream, &req, query, config).await,
        _ => write_json_error(&mut stream, 404, "Not Found", "route not found").await,
    }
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

    let ticket = RelayTicket {
        ticket_id: ticket_id.clone(),
        guest_spiffe_id: guest_id.clone(),
        issued_at_ms,
        expires_at_ms,
        max_bytes,
        allowed_peers: allowed_peers.clone(),
    };
    let signed = sign_ticket(&ticket, config.signing_secret.as_bytes())?;

    let ws_base = config.public_ws_base.clone().unwrap_or_else(|| {
        let host = req
            .headers
            .get("host")
            .cloned()
            .unwrap_or_else(|| "127.0.0.1:8443".to_string());
        format!("ws://{host}/ws/udp")
    });
    let ws_url = format!("{ws_base}?ticket={}", percent_encode(&signed));

    let resp = OnboardResponse {
        ticket_id,
        ticket: signed,
        ws_url,
        guest_spiffe_id: guest_id.to_uri(),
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

    loop {
        tokio::select! {
            () = &mut deadline => {
                let _ = ws_writer
                    .write_message(&WsMessage::Close(Some((4001, "relay ticket expired".into()))))
                    .await;
                break;
            }
            ws_res = ws_reader.read_message() => {
                match ws_res {
                    Ok(Some(WsMessage::Binary(frame))) => {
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
            if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let bytes = raw.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        out.push((from_hex(pair[0])? << 4) | from_hex(pair[1])?);
    }
    Some(out)
}

const fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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
}
