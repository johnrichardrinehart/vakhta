use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use vakhta_core::identity::SpiffeIdentity;
use vakhta_core::now_ms;
use vakhta_relay::relay::{
    OnboardResponse, RelayConfig, RelayServer, RelayTicket, decode_udp_frame, encode_udp_frame,
    sign_ticket, start_guest_tunnel,
};
use vakhta_relay::ws::{WsError, WsMessage, connect_websocket};

async fn raw_http(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect relay");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").expect("HTTP response split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status code");
    (status, body_part.to_string())
}

#[tokio::test]
async fn blind_ws_udp_relay_and_guest_tunnel_enforces_allowlist_tickets_and_quota() {
    // 1. Spawn allowlisted Nebula echo peer and a disallowed trap peer.
    let echo_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo udp");
    let echo_addr = echo_udp.local_addr().expect("echo addr");
    let SocketAddr::V4(echo_v4) = echo_addr else {
        panic!("expected IPv4 echo addr");
    };
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, src)) = echo_udp.recv_from(&mut buf).await {
            let _ = echo_udp.send_to(&buf[..n], src).await;
        }
    });

    let trap_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind trap udp");
    let SocketAddr::V4(trap_v4) = trap_udp.local_addr().expect("trap addr") else {
        panic!("expected IPv4 trap addr");
    };

    // 2. Spawn live vakhta-relay server allowing ONLY `echo_addr`.
    let signing_secret = "test-relay-signing-secret";
    let invite_secret = "test-guest-invite-secret";
    let config = RelayConfig::new(vec![echo_addr], signing_secret, invite_secret);
    let server = RelayServer::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .expect("bind relay server");
    let relay_addr = server.local_addr();
    let server_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    // 3. Verify /healthz and /portal static tabnet bootstrap page.
    let (status, health_body) = raw_http(relay_addr, "GET", "/healthz", None).await;
    assert_eq!(status, 200);
    assert!(health_body.contains("vakhta-relay"));

    let (status, portal_html) = raw_http(relay_addr, "GET", "/portal", None).await;
    assert_eq!(status, 200);
    assert!(portal_html.contains("gvisor/netstack"));
    assert!(portal_html.contains("/ws/udp"));
    assert!(portal_html.contains("guest-ephemeral"));
    assert!(portal_html.contains("X-Step-Up-Token"));

    // 4. Reject invalid invite secret (401) and non-guest SPIFFE principal (403).
    let (status, _) = raw_http(
        relay_addr,
        "POST",
        "/v1/guest/onboard",
        Some(r#"{"invite_secret":"wrong","guest_spiffe_id":"spiffe://vakhta.internal/guest/g1"}"#),
    )
    .await;
    assert_eq!(status, 401);

    let (status, _) = raw_http(
        relay_addr,
        "POST",
        "/v1/guest/onboard",
        Some(&format!(
            r#"{{"invite_secret":"{invite_secret}","guest_spiffe_id":"spiffe://vakhta.internal/human/john"}}"#
        )),
    )
    .await;
    assert_eq!(status, 403);

    // 5. Mint a short-lived guest relay ticket via POST /v1/guest/onboard.
    let (status, onboard_body) = raw_http(
        relay_addr,
        "POST",
        "/v1/guest/onboard",
        Some(&format!(
            r#"{{"invite_secret":"{invite_secret}","guest_spiffe_id":"spiffe://vakhta.internal/guest/reviewer-1","ttl_secs":120,"max_bytes":1024}}"#
        )),
    )
    .await;
    assert_eq!(status, 200);
    let onboard: OnboardResponse = serde_json::from_str(&onboard_body).expect("decode onboard");
    assert_eq!(onboard.firewall_group, "guest-ephemeral");
    assert!(onboard.step_up_required_for_mutations);
    assert_eq!(onboard.allowed_peers, vec![echo_addr]);

    // 6. Connect directly over RFC 6455 WebSocket and round-trip opaque Nebula ciphertext.
    let mut ws = connect_websocket(
        "127.0.0.1",
        relay_addr.port(),
        &format!("/ws/udp?ticket={}", onboard.ticket),
    )
    .await
    .expect("ws upgrade");

    let opaque_ciphertext: Vec<u8> = (0u8..96).map(|i| i.wrapping_mul(37) ^ 0xA5).collect();
    let frame = encode_udp_frame(echo_v4, &opaque_ciphertext);
    ws.write_message(&WsMessage::Binary(frame))
        .await
        .expect("send binary frame");

    let echoed = tokio::time::timeout(Duration::from_secs(2), ws.read_message())
        .await
        .expect("echo recv timeout")
        .expect("ws read ok")
        .expect("ws binary frame");
    let WsMessage::Binary(reply_frame) = echoed else {
        panic!("expected binary echo frame, got {echoed:?}");
    };
    let (reply_peer, reply_payload) = decode_udp_frame(&reply_frame).expect("decode reply");
    assert_eq!(reply_peer, echo_v4);
    assert_eq!(reply_payload, opaque_ciphertext.as_slice());

    // 7. Send frame targeting disallowed UDP trap peer and prove ZERO packets reach it.
    let disallowed_frame = encode_udp_frame(trap_v4, b"must-never-leave-relay");
    ws.write_message(&WsMessage::Binary(disallowed_frame))
        .await
        .expect("send disallowed frame");

    let mut trap_buf = [0u8; 256];
    let trap_res = tokio::time::timeout(
        Duration::from_millis(150),
        trap_udp.recv_from(&mut trap_buf),
    )
    .await;
    assert!(
        trap_res.is_err(),
        "disallowed UDP destination must never receive packets"
    );

    ws.write_message(&WsMessage::Close(Some((1000, "done".into()))))
        .await
        .expect("send close");

    // 8. Verify zero-root `guest-tunnel` local UDP bridge round-trips opaque packets cleanly.
    let tunnel = start_guest_tunnel(
        &format!("http://{relay_addr}"),
        &onboard.ticket,
        "127.0.0.1:0".parse().unwrap(),
        echo_v4,
    )
    .await
    .expect("start guest tunnel");

    let local_client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("local udp client");
    let tunnel_payload = b"\x00\x01nebula-noise-handshake-opaque-bytes\xff\xfe";
    local_client
        .send_to(tunnel_payload, tunnel.local_addr)
        .await
        .expect("send to local tunnel");

    let mut recv_buf = [0u8; 512];
    let (n, _from) = tokio::time::timeout(
        Duration::from_secs(2),
        local_client.recv_from(&mut recv_buf),
    )
    .await
    .expect("tunnel reply timeout")
    .expect("tunnel recv ok");
    assert_eq!(&recv_buf[..n], tunnel_payload);
    tunnel.task.abort();

    // 9. Reject invalid and expired tickets before WebSocket upgrade.
    let bad_res = connect_websocket(
        "127.0.0.1",
        relay_addr.port(),
        "/ws/udp?ticket=bogus.deadbeef",
    )
    .await;
    assert!(matches!(
        bad_res,
        Err(WsError::RejectedStatus { status: 401, .. })
    ));

    let expired_ticket = RelayTicket {
        ticket_id: "rly-expired".into(),
        guest_spiffe_id: SpiffeIdentity::parse("spiffe://vakhta.internal/guest/expired")
            .expect("guest"),
        issued_at_ms: now_ms().saturating_sub(10_000),
        expires_at_ms: now_ms().saturating_sub(1_000),
        max_bytes: 1024,
        allowed_peers: vec![echo_addr],
    };
    let expired_signed =
        sign_ticket(&expired_ticket, signing_secret.as_bytes()).expect("sign expired");
    let expired_res = connect_websocket(
        "127.0.0.1",
        relay_addr.port(),
        &format!("/ws/udp?ticket={expired_signed}"),
    )
    .await;
    assert!(matches!(
        expired_res,
        Err(WsError::RejectedStatus { status: 403, .. })
    ));

    // 10. Byte-quota exhaustion closes the WebSocket tunnel cleanly with code 4002.
    let (status, quota_body) = raw_http(
        relay_addr,
        "POST",
        "/v1/guest/onboard",
        Some(&format!(
            r#"{{"invite_secret":"{invite_secret}","guest_spiffe_id":"spiffe://vakhta.internal/guest/quota-1","ttl_secs":60,"max_bytes":32}}"#
        )),
    )
    .await;
    assert_eq!(status, 200);
    let quota_onboard: OnboardResponse = serde_json::from_str(&quota_body).expect("decode quota");

    let mut quota_ws = connect_websocket(
        "127.0.0.1",
        relay_addr.port(),
        &format!("/ws/udp?ticket={}", quota_onboard.ticket),
    )
    .await
    .expect("quota ws upgrade");

    let oversized = encode_udp_frame(echo_v4, &[0x42; 64]);
    quota_ws
        .write_message(&WsMessage::Binary(oversized))
        .await
        .expect("send over-quota frame");

    let close_msg = tokio::time::timeout(Duration::from_secs(2), quota_ws.read_message())
        .await
        .expect("close timeout")
        .expect("read close ok");
    assert_eq!(
        close_msg,
        Some(WsMessage::Close(Some((4002, "byte quota exceeded".into()))))
    );

    echo_task.abort();
    server_task.abort();
}
