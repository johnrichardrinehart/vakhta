use std::fs::File;
use std::io::Read as _;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Default maximum WebSocket frame payload size (256 KiB, above max IPv4 UDP datagram).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 256 * 1024;

/// Fast non-blocking PRNG (`xoshiro256**`) seeded once from `/dev/urandom` so WebSocket
/// frame masking never executes per-frame file open/read syscalls.
struct FastPrng {
    state: [u64; 4],
}

impl FastPrng {
    fn from_os_entropy() -> Self {
        let mut seed_bytes = [0u8; 32];
        let got_os = File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed_bytes))
            .is_ok();
        let mut state = [0u64; 4];
        if got_os {
            for (i, chunk) in seed_bytes.as_chunks::<8>().0.iter().enumerate() {
                state[i] = u64::from_le_bytes(*chunk);
            }
        }
        if state == [0; 4] {
            let mut z = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9e37_79b9_7f4a_7c15)
                ^ u64::from(std::process::id()).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            for slot in &mut state {
                z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut x = z;
                x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *slot = x ^ (x >> 31);
            }
        }
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut offset = 0;
        while offset < dst.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (dst.len() - offset).min(word.len());
            dst[offset..offset + take].copy_from_slice(&word[..take]);
            offset += take;
        }
    }
}

static FRAME_PRNG: OnceLock<Mutex<FastPrng>> = OnceLock::new();

/// Errors returned by RFC 6455 WebSocket handshake and framing operations.
#[derive(Debug, Error)]
pub enum WsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WebSocket handshake rejected with HTTP {status}: {body}")]
    RejectedStatus { status: u16, body: String },
    #[error("invalid WebSocket handshake: {0}")]
    Handshake(String),
    #[error("WebSocket frame exceeds maximum size of {max} bytes (got {actual})")]
    FrameTooLarge { actual: usize, max: usize },
    #[error("unmasked frame received from WebSocket client")]
    UnmaskedClientFrame,
    #[error("masked frame received from WebSocket server")]
    MaskedServerFrame,
    #[error("invalid WebSocket protocol frame: {0}")]
    Protocol(String),
    #[error("invalid UTF-8 in WebSocket text or close payload")]
    InvalidUtf8,
}

/// Endpoint role controlling RFC 6455 frame masking requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsRole {
    Server,
    Client,
}

/// Decoded RFC 6455 WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Binary(Vec<u8>),
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(u16, String)>),
}

/// Compute a 20-byte RFC 3174 SHA-1 digest for RFC 6455 `Sec-WebSocket-Accept`.
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute the RFC 6455 `Sec-WebSocket-Accept` header value from a client key.
#[must_use]
pub fn compute_accept_key(sec_websocket_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_websocket_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    BASE64_STD.encode(sha1(&input))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    let prng = FRAME_PRNG.get_or_init(|| Mutex::new(FastPrng::from_os_entropy()));
    let mut guard = prng
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.fill_bytes(&mut buf);
    buf
}

/// Reading half of an RFC 6455 WebSocket connection.
///
/// `read_message` is cancel-safe: raw bytes read from `reader` accumulate in
/// `buf` and `pos` only advances once a complete frame is buffered, so
/// cancelling `read_message` inside `tokio::select!` never discards partial
/// frame headers or payload bytes.
pub struct WsReader<R> {
    reader: R,
    role: WsRole,
    max_frame_size: usize,
    buf: Vec<u8>,
    pos: usize,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

struct ParsedFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WsReader<R> {
    /// Wrap an async reader with optional pre-buffered bytes already read from the socket.
    #[must_use]
    pub fn new(reader: R, role: WsRole, max_frame_size: usize, prefix: Vec<u8>) -> Self {
        Self {
            reader,
            role,
            max_frame_size,
            buf: prefix,
            pos: 0,
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    fn compact_buf(&mut self) {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn try_parse_frame(&mut self) -> Result<Option<ParsedFrame>, WsError> {
        let avail = &self.buf[self.pos..];
        if avail.len() < 2 {
            return Ok(None);
        }

        let fin = (avail[0] & 0x80) != 0;
        let rsv = avail[0] & 0x70;
        if rsv != 0 {
            return Err(WsError::Protocol(format!(
                "non-zero RSV bits in frame: 0x{rsv:02x}"
            )));
        }
        let opcode = avail[0] & 0x0f;
        let masked = (avail[1] & 0x80) != 0;

        match self.role {
            WsRole::Server if !masked => return Err(WsError::UnmaskedClientFrame),
            WsRole::Client if masked => return Err(WsError::MaskedServerFrame),
            _ => {}
        }

        let len_code = avail[1] & 0x7f;
        let mut cursor = 2usize;
        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                if avail.len() < cursor + 2 {
                    return Ok(None);
                }
                let ext = [avail[cursor], avail[cursor + 1]];
                cursor += 2;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                if avail.len() < cursor + 8 {
                    return Ok(None);
                }
                let ext: [u8; 8] = avail[cursor..cursor + 8].try_into().unwrap();
                cursor += 8;
                let raw = u64::from_be_bytes(ext);
                if (raw & (1u64 << 63)) != 0 {
                    return Err(WsError::Protocol("64-bit length has MSB set".into()));
                }
                usize::try_from(raw).map_err(|_| WsError::FrameTooLarge {
                    actual: usize::MAX,
                    max: self.max_frame_size,
                })?
            }
            _ => unreachable!(),
        };

        if payload_len > self.max_frame_size {
            return Err(WsError::FrameTooLarge {
                actual: payload_len,
                max: self.max_frame_size,
            });
        }

        let mask_key = if masked {
            if avail.len() < cursor + 4 {
                return Ok(None);
            }
            let key = [
                avail[cursor],
                avail[cursor + 1],
                avail[cursor + 2],
                avail[cursor + 3],
            ];
            cursor += 4;
            Some(key)
        } else {
            None
        };

        let Some(frame_len) = cursor.checked_add(payload_len) else {
            return Err(WsError::FrameTooLarge {
                actual: usize::MAX,
                max: self.max_frame_size,
            });
        };
        if avail.len() < frame_len {
            return Ok(None);
        }

        let mut payload = avail[cursor..frame_len].to_vec();
        if let Some(key) = mask_key {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[i & 3];
            }
        }
        self.pos += frame_len;
        self.compact_buf();

        Ok(Some(ParsedFrame {
            fin,
            opcode,
            payload,
        }))
    }

    /// Read the next complete RFC 6455 message, or `Ok(None)` on clean EOF.
    ///
    /// Cancel-safe for use inside `tokio::select!`.
    pub async fn read_message(&mut self) -> Result<Option<WsMessage>, WsError> {
        let mut tmp = [0u8; 8192];
        loop {
            let Some(ParsedFrame {
                fin,
                opcode,
                payload,
            }) = self.try_parse_frame()?
            else {
                let n = self.reader.read(&mut tmp).await?;
                if n == 0 {
                    if self.pos < self.buf.len() || self.frag_opcode.is_some() {
                        return Err(WsError::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF inside WebSocket frame",
                        )));
                    }
                    return Ok(None);
                }
                self.buf.extend_from_slice(&tmp[..n]);
                continue;
            };

            // Control frames (0x8..=0xA) must not be fragmented and have payload <= 125 bytes.
            if opcode >= 0x8 {
                if !fin || payload.len() > 125 {
                    return Err(WsError::Protocol("invalid WebSocket control frame".into()));
                }
                return match opcode {
                    0x8 => {
                        let detail = if payload.len() >= 2 {
                            let code = u16::from_be_bytes([payload[0], payload[1]]);
                            let reason = String::from_utf8(payload[2..].to_vec())
                                .map_err(|_| WsError::InvalidUtf8)?;
                            Some((code, reason))
                        } else if payload.is_empty() {
                            None
                        } else {
                            return Err(WsError::Protocol(
                                "1-byte close frame payload is invalid".into(),
                            ));
                        };
                        Ok(Some(WsMessage::Close(detail)))
                    }
                    0x9 => Ok(Some(WsMessage::Ping(payload))),
                    0xA => Ok(Some(WsMessage::Pong(payload))),
                    _ => Err(WsError::Protocol(format!(
                        "unsupported control opcode 0x{opcode:x}"
                    ))),
                };
            }

            match opcode {
                0x1 | 0x2 => {
                    if self.frag_opcode.is_some() {
                        return Err(WsError::Protocol(
                            "new data frame started before prior fragmented message finished"
                                .into(),
                        ));
                    }
                    if fin {
                        return decode_data_message(opcode, payload).map(Some);
                    }
                    self.frag_opcode = Some(opcode);
                    self.frag_buf = payload;
                }
                0x0 => {
                    let Some(base_opcode) = self.frag_opcode else {
                        return Err(WsError::Protocol("unexpected continuation frame".into()));
                    };
                    if self.frag_buf.len().saturating_add(payload.len()) > self.max_frame_size {
                        return Err(WsError::FrameTooLarge {
                            actual: self.frag_buf.len().saturating_add(payload.len()),
                            max: self.max_frame_size,
                        });
                    }
                    self.frag_buf.extend_from_slice(&payload);
                    if fin {
                        self.frag_opcode = None;
                        let combined = std::mem::take(&mut self.frag_buf);
                        return decode_data_message(base_opcode, combined).map(Some);
                    }
                }
                _ => {
                    return Err(WsError::Protocol(format!(
                        "unsupported data opcode 0x{opcode:x}"
                    )));
                }
            }
        }
    }
}

fn decode_data_message(opcode: u8, payload: Vec<u8>) -> Result<WsMessage, WsError> {
    match opcode {
        0x1 => {
            let text = String::from_utf8(payload).map_err(|_| WsError::InvalidUtf8)?;
            Ok(WsMessage::Text(text))
        }
        0x2 => Ok(WsMessage::Binary(payload)),
        _ => Err(WsError::Protocol(format!(
            "unexpected data opcode 0x{opcode:x}"
        ))),
    }
}

/// Writing half of an RFC 6455 WebSocket connection.
pub struct WsWriter<W> {
    writer: W,
    role: WsRole,
}

impl<W: AsyncWrite + Unpin> WsWriter<W> {
    #[must_use]
    pub fn new(writer: W, role: WsRole) -> Self {
        Self { writer, role }
    }

    /// Encode and write one complete RFC 6455 message frame.
    pub async fn write_message(&mut self, msg: &WsMessage) -> Result<(), WsError> {
        let (opcode, owned_payload);
        let payload: &[u8] = match msg {
            WsMessage::Text(s) => {
                opcode = 0x1;
                s.as_bytes()
            }
            WsMessage::Binary(b) => {
                opcode = 0x2;
                b.as_slice()
            }
            WsMessage::Ping(b) => {
                opcode = 0x9;
                b.as_slice()
            }
            WsMessage::Pong(b) => {
                opcode = 0xA;
                b.as_slice()
            }
            WsMessage::Close(detail) => {
                opcode = 0x8;
                owned_payload = match detail {
                    Some((code, reason)) => {
                        let mut buf = Vec::with_capacity(2 + reason.len());
                        buf.extend_from_slice(&code.to_be_bytes());
                        buf.extend_from_slice(reason.as_bytes());
                        buf
                    }
                    None => Vec::new(),
                };
                owned_payload.as_slice()
            }
        };

        let mask_bit = if self.role == WsRole::Client {
            0x80u8
        } else {
            0x00u8
        };

        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);

        let len = payload.len();
        if len <= 125 {
            frame.push(mask_bit | (len as u8));
        } else if len <= usize::from(u16::MAX) {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }

        if self.role == WsRole::Client {
            let key = random_bytes::<4>();
            frame.extend_from_slice(&key);
            for (i, &byte) in payload.iter().enumerate() {
                frame.push(byte ^ key[i & 3]);
            }
        } else {
            frame.extend_from_slice(payload);
        }

        self.writer.write_all(&frame).await?;
        self.writer.flush().await?;
        Ok(())
    }
}

/// Full-duplex RFC 6455 WebSocket stream over `TcpStream`.
pub struct WsStream {
    reader: WsReader<OwnedReadHalf>,
    writer: WsWriter<OwnedWriteHalf>,
}

impl WsStream {
    /// Wrap an upgraded `TcpStream` with any trailing buffered bytes from the HTTP handshake.
    #[must_use]
    pub fn from_tcp(
        stream: TcpStream,
        role: WsRole,
        max_frame_size: usize,
        prefix: Vec<u8>,
    ) -> Self {
        let (read_half, write_half) = stream.into_split();
        Self {
            reader: WsReader::new(read_half, role, max_frame_size, prefix),
            writer: WsWriter::new(write_half, role),
        }
    }

    pub async fn read_message(&mut self) -> Result<Option<WsMessage>, WsError> {
        self.reader.read_message().await
    }

    pub async fn write_message(&mut self, msg: &WsMessage) -> Result<(), WsError> {
        self.writer.write_message(msg).await
    }

    #[must_use]
    pub fn into_split(self) -> (WsReader<OwnedReadHalf>, WsWriter<OwnedWriteHalf>) {
        (self.reader, self.writer)
    }
}

/// Perform an RFC 6455 HTTP/1.1 client WebSocket upgrade handshake.
pub async fn connect_websocket(
    host: &str,
    port: u16,
    path_and_query: &str,
) -> Result<WsStream, WsError> {
    let mut stream = TcpStream::connect((host, port)).await?;
    let _ = stream.set_nodelay(true);
    let key = BASE64_STD.encode(random_bytes::<16>());
    let expected_accept = compute_accept_key(&key);

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(WsError::Handshake(
                "connection closed before HTTP upgrade response completed".into(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() > 16 * 1024 {
            return Err(WsError::Handshake(
                "HTTP upgrade response headers too large".into(),
            ));
        }
    };

    let header_bytes = &raw[..header_end];
    let trailing = raw[header_end + 4..].to_vec();
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| WsError::Handshake("non-UTF-8 HTTP response headers".into()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| WsError::Handshake("empty HTTP response".into()))?;
    let status_code = parse_http_status(status_line)?;

    let mut accept_header: Option<String> = None;
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let trimmed = val.trim();
            if lower == "sec-websocket-accept" {
                accept_header = Some(trimmed.to_string());
            } else if lower == "content-length" {
                content_length = trimmed.parse().unwrap_or(0);
            }
        }
    }

    if status_code != 101 {
        let mut body_bytes = trailing;
        if content_length > body_bytes.len() && content_length <= 64 * 1024 {
            let need = content_length - body_bytes.len();
            let mut rest = vec![0u8; need];
            let _ = stream.read_exact(&mut rest).await;
            body_bytes.extend_from_slice(&rest);
        }
        return Err(WsError::RejectedStatus {
            status: status_code,
            body: String::from_utf8_lossy(&body_bytes).into_owned(),
        });
    }

    match accept_header {
        Some(actual) if actual == expected_accept => Ok(WsStream::from_tcp(
            stream,
            WsRole::Client,
            DEFAULT_MAX_FRAME_SIZE,
            trailing,
        )),
        Some(actual) => Err(WsError::Handshake(format!(
            "Sec-WebSocket-Accept mismatch: expected {expected_accept}, got {actual}"
        ))),
        None => Err(WsError::Handshake(
            "missing Sec-WebSocket-Accept header in 101 response".into(),
        )),
    }
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_status(status_line: &str) -> Result<u16, WsError> {
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let code_str = parts
        .next()
        .ok_or_else(|| WsError::Handshake(format!("malformed status line: {status_line}")))?;
    code_str
        .parse::<u16>()
        .map_err(|_| WsError::Handshake(format!("invalid HTTP status code: {code_str}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn sha1_matches_rfc3174_and_rfc6455_accept_vector() {
        // FIPS 180-4 / RFC 3174 test vectors.
        assert_eq!(
            vakhta_core::util::hex_lower(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            vakhta_core::util::hex_lower(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // RFC 6455 Section 1.3 example.
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn roundtrips_binary_text_ping_pong_and_close_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 2048];
            let n = sock.read(&mut buf).await.expect("read upgrade");
            let req = std::str::from_utf8(&buf[..n]).expect("utf8");
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("sec-websocket-key") {
                        Some(v.trim())
                    } else {
                        None
                    }
                })
                .expect("ws key");
            let accept = compute_accept_key(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.expect("write 101");

            let mut ws = WsStream::from_tcp(sock, WsRole::Server, DEFAULT_MAX_FRAME_SIZE, vec![]);
            while let Some(msg) = ws.read_message().await.expect("read msg") {
                match msg {
                    WsMessage::Ping(p) => ws.write_message(&WsMessage::Pong(p)).await.unwrap(),
                    WsMessage::Binary(b) => ws.write_message(&WsMessage::Binary(b)).await.unwrap(),
                    WsMessage::Text(t) => ws.write_message(&WsMessage::Text(t)).await.unwrap(),
                    WsMessage::Close(c) => {
                        ws.write_message(&WsMessage::Close(c)).await.unwrap();
                        break;
                    }
                    WsMessage::Pong(_) => {}
                }
            }
        });

        let mut client = connect_websocket("127.0.0.1", addr.port(), "/ws")
            .await
            .expect("client upgrade");

        // Test payload > 125 bytes (16-bit extended length) + ping + text + close.
        let large = vec![0xAB; 1500];
        client
            .write_message(&WsMessage::Binary(large.clone()))
            .await
            .expect("send binary");
        assert_eq!(
            client.read_message().await.expect("recv binary"),
            Some(WsMessage::Binary(large))
        );

        client
            .write_message(&WsMessage::Ping(b"hb".to_vec()))
            .await
            .expect("send ping");
        assert_eq!(
            client.read_message().await.expect("recv pong"),
            Some(WsMessage::Pong(b"hb".to_vec()))
        );

        client
            .write_message(&WsMessage::Text("hello tabnet".into()))
            .await
            .expect("send text");
        assert_eq!(
            client.read_message().await.expect("recv text"),
            Some(WsMessage::Text("hello tabnet".into()))
        );

        client
            .write_message(&WsMessage::Close(Some((1000, "done".into()))))
            .await
            .expect("send close");
        assert_eq!(
            client.read_message().await.expect("recv close"),
            Some(WsMessage::Close(Some((1000, "done".into()))))
        );

        server.await.expect("server join");
    }

    #[tokio::test]
    async fn read_message_is_cancel_safe_across_split_frames_in_select() {
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let mut reader = WsReader::new(server_io, WsRole::Server, DEFAULT_MAX_FRAME_SIZE, vec![]);

        // Build two valid masked client frames (16-bit extended length + small frame).
        let payload1: Vec<u8> = (0..300u32).map(|i| (i & 0xff) as u8).collect();
        let payload2 = b"second-frame-ok".to_vec();
        let mut wire = Vec::new();
        for payload in [&payload1, &payload2] {
            let mask = [0x12u8, 0x34, 0x56, 0x78];
            wire.push(0x82); // FIN + Binary
            if payload.len() <= 125 {
                wire.push(0x80 | (payload.len() as u8));
            } else {
                wire.push(0x80 | 126);
                wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            wire.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                wire.push(b ^ mask[i & 3]);
            }
        }

        // Trickle the wire stream in tiny chunks while a competing channel fires
        // continuously to cancel in-flight `read_message()` futures inside `select!`.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(64);
        let writer_task = tokio::spawn(async move {
            for chunk in wire.chunks(3) {
                client_io.write_all(chunk).await.expect("write chunk");
                let _ = tx.send(()).await;
                tokio::task::yield_now().await;
            }
        });

        let mut received = Vec::new();
        while received.len() < 2 {
            tokio::select! {
                biased;
                Some(()) = rx.recv() => {
                    // Competing event cancels in-flight read_message() mid-frame.
                }
                res = reader.read_message() => {
                    let msg = res.expect("cancel-safe read must not fail").expect("frame");
                    received.push(msg);
                }
            }
        }

        writer_task.await.expect("writer join");
        assert_eq!(
            received,
            vec![WsMessage::Binary(payload1), WsMessage::Binary(payload2)]
        );
    }
}
