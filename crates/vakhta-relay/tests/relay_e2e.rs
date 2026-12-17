use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use vakhta_core::identity::SpiffeIdentity;
use vakhta_core::now_ms;
use vakhta_relay::relay::{
    OnboardResponse, RELAY_HEARTBEAT_FRAME, RelayConfig, RelayServer, RelayTicket,
    decode_udp_frame, encode_udp_frame, sign_ticket, start_guest_tunnel,
};
use vakhta_relay::ws::{WsError, WsMessage, connect_websocket};

async fn raw_http_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect relay");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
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
    (status, head.to_string(), body_part.to_string())
}

async fn raw_http(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let (status, _head, body_part) = raw_http_with_headers(addr, method, path, &[], body).await;
    (status, body_part)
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
    assert!(portal_html.contains("vakhta tabnet"));
    assert!(portal_html.contains("/tabnet/vt100.js"));
    assert!(portal_html.contains("/tabnet/app.js"));

    let (status, app_js) = raw_http(relay_addr, "GET", "/tabnet/app.js", None).await;
    assert_eq!(status, 200);
    assert!(app_js.contains("/ws/udp"));

    // Verify server-side /ws/tabnet/shell is removed (404) and HTTP Range / HEAD work on /tabnet/*.
    let (shell_status, _) = raw_http(relay_addr, "GET", "/ws/tabnet/shell", None).await;
    assert_eq!(shell_status, 404);

    let (head_status, head_headers, head_body) =
        raw_http_with_headers(relay_addr, "HEAD", "/tabnet/app.js", &[], None).await;
    assert_eq!(head_status, 200);
    assert!(head_body.is_empty());
    assert!(head_headers.contains("Accept-Ranges: bytes"));
    assert!(head_headers.contains("Cross-Origin-Opener-Policy: same-origin"));

    let (range_status, range_headers, range_body) = raw_http_with_headers(
        relay_addr,
        "GET",
        "/tabnet/app.js",
        &[("Range", "bytes=0-15")],
        None,
    )
    .await;
    assert_eq!(range_status, 206);
    assert_eq!(range_body.len(), 16);
    assert!(range_headers.contains("Content-Range: bytes 0-15/"));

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

    // 6b. Application-level VKHB heartbeat frame echoes back for browser handover liveness detection.
    ws.write_message(&WsMessage::Binary(RELAY_HEARTBEAT_FRAME.to_vec()))
        .await
        .expect("send VKHB heartbeat");
    let hb_reply = tokio::time::timeout(Duration::from_secs(2), ws.read_message())
        .await
        .expect("VKHB recv timeout")
        .expect("VKHB read ok")
        .expect("VKHB frame");
    assert_eq!(hb_reply, WsMessage::Binary(RELAY_HEARTBEAT_FRAME.to_vec()));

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
        scoped_session_id: None,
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

#[tokio::test]
async fn tabnet_readonly_bridge_enforces_tickets_scoping_and_serves_wasm_assets() {
    use tokio::net::TcpListener;

    // 1. Create a temporary tabnet asset directory containing dummy WASM + glue.
    let tmp_dir = std::env::temp_dir().join(format!("vakhta-tabnet-test-{}", now_ms()));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir tabnet dir");
    std::fs::write(tmp_dir.join("tabnet.wasm"), b"\0asm\x01\0\0\0").expect("write wasm");
    std::fs::write(tmp_dir.join("wasm_exec.js"), b"// go wasm_exec").expect("write wasm_exec");

    // 2. Spawn a mock upstream vakhtad control plane over HTTP.
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock cp");
    let upstream_addr = upstream_listener.local_addr().expect("mock cp addr");
    let upstream_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let path = target.split('?').next().unwrap_or(target);

                let (status, ct, body) = match (method, path) {
                    ("GET", "/v1/sessions") => (
                        "200 OK",
                        "application/json",
                        r#"[{"session":{"session_id":"sess-1","host_id":"uz801-0","pinned_host_id":"uz801-0","status":"active","epoch":1}},{"session":{"session_id":"sess-2","host_id":"framie","status":"active","epoch":1}}]"#,
                    ),
                    ("GET", "/v1/sessions/sess-1") => (
                        "200 OK",
                        "application/json",
                        r#"{"session":{"session_id":"sess-1","host_id":"uz801-0","pinned_host_id":"uz801-0","status":"active","epoch":1},"deltas":[]}"#,
                    ),
                    ("GET", "/v1/sessions/sess-1/events") => (
                        "200 OK",
                        "text/event-stream; charset=utf-8",
                        "id: 1\nevent: delta\ndata: {\"session_id\":\"sess-1\",\"epoch\":1,\"seq\":1,\"timestamp_ms\":1000,\"kind\":\"turn_digest\",\"summary\":\"short\",\"cas_digest\":\"deadbeef\",\"payload\":{}}\n\n",
                    ),
                    ("GET", "/v1/cas/deadbeef") => (
                        "200 OK",
                        "text/plain; charset=utf-8",
                        "Full untruncated turn transcript from CAS\nLine 2",
                    ),
                    ("GET", "/v1/runners") => (
                        "200 OK",
                        "application/json",
                        r#"[{"host_id":"uz801-0","alive":true,"capabilities":["shell","psi"]}]"#,
                    ),
                    ("POST", "/v1/stepup/challenge") => (
                        "201 Created",
                        "application/json",
                        r#"{"challenge_id":"stp-1","status":"pending"}"#,
                    ),
                    _ => (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not found"}"#,
                    ),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 3. Start vakhta-relay wired to the mock control plane and tabnet_dir.
    let signing_secret = "tabnet-signing-secret";
    let invite_secret = "tabnet-invite-secret";
    let mut config = RelayConfig::new(
        vec!["127.0.0.1:4242".parse().unwrap()],
        signing_secret,
        invite_secret,
    );
    config.tabnet_dir = Some(tmp_dir.clone());
    config.control_plane = Some(vakhta_client::ClientConnectionConfig {
        server: format!("http://{upstream_addr}"),
        tls_ca: None,
        tls_cert: None,
        tls_key: None,
    });
    let server = RelayServer::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .expect("bind relay");
    let relay_addr = server.local_addr();
    let server_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    // 4. Verify /healthz reports WASM bundle + control-plane bridge active.
    let (status, health) = raw_http(relay_addr, "GET", "/healthz", None).await;
    assert_eq!(status, 200);
    let health_json: serde_json::Value = serde_json::from_str(&health).expect("health json");
    assert_eq!(health_json["tabnet_wasm"], true);
    assert_eq!(health_json["control_plane_bridge"], true);

    // 5. Verify static assets and path traversal rejection.
    let (status, head, wasm_body) =
        raw_http_with_headers(relay_addr, "GET", "/tabnet/tabnet.wasm", &[], None).await;
    assert_eq!(status, 200);
    assert!(head.contains("application/wasm"));
    assert!(wasm_body.starts_with("\0asm"));

    let (status, _, glue) =
        raw_http_with_headers(relay_addr, "GET", "/tabnet/wasm_exec.js", &[], None).await;
    assert_eq!(status, 200);
    assert!(glue.contains("wasm_exec"));

    let (status, _) = raw_http(relay_addr, "GET", "/tabnet/..%2Fsecret", None).await;
    assert!(status == 400 || status == 404);
    let (status, _) = raw_http(relay_addr, "GET", "/tabnet/../secret", None).await;
    assert_eq!(status, 400);

    // 6. Onboard with scoped_session_id = "sess-1".
    let (status, onboard_body) = raw_http(
        relay_addr,
        "POST",
        "/v1/guest/onboard",
        Some(&format!(
            r#"{{"invite_secret":"{invite_secret}","guest_spiffe_id":"spiffe://vakhta.internal/guest/watch-1","scoped_session_id":"sess-1","ttl_secs":120}}"#
        )),
    )
    .await;
    assert_eq!(status, 200);
    let onboard: OnboardResponse = serde_json::from_str(&onboard_body).expect("decode onboard");
    assert_eq!(onboard.scoped_session_id.as_deref(), Some("sess-1"));
    assert!(
        onboard
            .portal_url
            .contains("/portal?session=sess-1#ticket="),
        "unexpected portal_url: {}",
        onboard.portal_url
    );

    let auth = [("X-Vakhta-Relay-Ticket", onboard.ticket.as_str())];

    // 7. Scoped /v1/tabnet/sessions returns ONLY sess-1.
    let (status, _, sessions_body) =
        raw_http_with_headers(relay_addr, "GET", "/v1/tabnet/sessions", &auth, None).await;
    assert_eq!(status, 200);
    let sessions: Vec<serde_json::Value> = serde_json::from_str(&sessions_body).expect("sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["session"]["session_id"], "sess-1");

    // 8. Allowed session succeeds; out-of-scope session is rejected with 403.
    let (status, _, sess_body) =
        raw_http_with_headers(relay_addr, "GET", "/v1/tabnet/sessions/sess-1", &auth, None).await;
    assert_eq!(status, 200);
    assert!(sess_body.contains("uz801-0"));

    let (status, _, _) =
        raw_http_with_headers(relay_addr, "GET", "/v1/tabnet/sessions/sess-2", &auth, None).await;
    assert_eq!(status, 403);

    // 9. SSE stream, CAS full transcript, runners, and step-up challenge all succeed.
    let (status, sse_head, sse_body) = raw_http_with_headers(
        relay_addr,
        "GET",
        &format!(
            "/v1/tabnet/sessions/sess-1/events?ticket={}",
            onboard.ticket
        ),
        &[],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(sse_head.contains("text/event-stream"));
    assert!(sse_body.contains("deadbeef"));

    let (status, _, cas_body) =
        raw_http_with_headers(relay_addr, "GET", "/v1/tabnet/cas/deadbeef", &auth, None).await;
    assert_eq!(status, 200);
    assert!(cas_body.contains("Full untruncated turn transcript from CAS"));

    let (status, _, runners_body) =
        raw_http_with_headers(relay_addr, "GET", "/v1/tabnet/runners", &auth, None).await;
    assert_eq!(status, 200);
    assert!(runners_body.contains("uz801-0"));

    let (status, _, stepup_body) = raw_http_with_headers(
        relay_addr,
        "POST",
        "/v1/tabnet/stepup/challenge",
        &auth,
        Some(r#"{"action":"steer_session","resource":"sess-1"}"#),
    )
    .await;
    assert_eq!(status, 201);
    assert!(stepup_body.contains("stp-1"));

    // 10. Delete is never exposed; steer without a session:steer grant or step-up token returns 403.
    let (status, _, _) = raw_http_with_headers(
        relay_addr,
        "DELETE",
        "/v1/tabnet/sessions/sess-1",
        &auth,
        None,
    )
    .await;
    assert_eq!(status, 404);
    let (status, _, _) = raw_http_with_headers(
        relay_addr,
        "POST",
        "/v1/tabnet/sessions/sess-1/steer",
        &auth,
        Some(r#"{"prompt":"nope"}"#),
    )
    .await;
    assert_eq!(status, 403);

    // 11. Missing ticket returns 401; expired ticket returns 403.
    let (status, _) = raw_http(relay_addr, "GET", "/v1/tabnet/sessions", None).await;
    assert_eq!(status, 401);

    let expired = RelayTicket {
        ticket_id: "rly-exp".into(),
        guest_spiffe_id: SpiffeIdentity::parse("spiffe://vakhta.internal/guest/expired")
            .expect("guest"),
        issued_at_ms: now_ms().saturating_sub(10_000),
        expires_at_ms: now_ms().saturating_sub(1_000),
        max_bytes: 1024,
        allowed_peers: vec!["127.0.0.1:4242".parse().unwrap()],
        scoped_session_id: None,
    };
    let expired_signed = sign_ticket(&expired, signing_secret.as_bytes()).expect("sign");
    let (status, _, _) = raw_http_with_headers(
        relay_addr,
        "GET",
        "/v1/tabnet/sessions",
        &[("X-Vakhta-Relay-Ticket", expired_signed.as_str())],
        None,
    )
    .await;
    assert_eq!(status, 403);

    server_task.abort();
    upstream_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn tabnet_assets_support_disk_index_precedence_etag_caching_range_416_and_isolation_headers()
{
    let tmp_dir = std::env::temp_dir().join(format!(
        "vakhta-tabnet-assets-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir tabnet dir");
    let custom_html = "<!doctype html><html><body>CUSTOM-DISK-PORTAL</body></html>";
    std::fs::write(tmp_dir.join("index.html"), custom_html).expect("write disk index");
    std::fs::write(tmp_dir.join("sample.wasm"), b"\0asm\x01\0\0\0payload-bytes")
        .expect("write disk wasm");

    let mut config = RelayConfig::new(
        vec!["127.0.0.1:4242".parse().unwrap()],
        "asset-signing-secret",
        "asset-invite-secret",
    );
    config.tabnet_dir = Some(tmp_dir.clone());
    let server = RelayServer::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .expect("bind relay");
    let relay_addr = server.local_addr();
    let server_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    // 1. --tabnet-dir/index.html takes precedence on /, /portal, and /request.
    for path in ["/", "/portal", "/request"] {
        let (status, headers, body) =
            raw_http_with_headers(relay_addr, "GET", path, &[], None).await;
        assert_eq!(status, 200, "path {path}");
        assert_eq!(body, custom_html, "path {path}");
        assert!(headers.contains("Cross-Origin-Opener-Policy: same-origin"));
        assert!(headers.contains("Cross-Origin-Embedder-Policy: require-corp"));
        assert!(headers.contains("Cross-Origin-Resource-Policy: same-origin"));
        assert!(headers.contains("Cache-Control: public, max-age=300"));
        assert!(headers.contains("ETag: "));
    }

    // 2. Removing disk index.html falls back cleanly to embedded TABNET_PORTAL_HTML.
    std::fs::remove_file(tmp_dir.join("index.html")).expect("remove disk index");
    for path in ["/", "/portal", "/request"] {
        let (status, _headers, body) =
            raw_http_with_headers(relay_addr, "GET", path, &[], None).await;
        assert_eq!(status, 200, "fallback path {path}");
        assert_eq!(
            body,
            vakhta_relay::relay::TABNET_PORTAL_HTML,
            "expected embedded TABNET_PORTAL_HTML fallback on {path}"
        );
    }

    // 3. /ws/tabnet/shell always returns 404.
    let (shell_status, _, _) =
        raw_http_with_headers(relay_addr, "GET", "/ws/tabnet/shell", &[], None).await;
    assert_eq!(shell_status, 404);

    // 4. HEAD, 416 Range Not Satisfiable, ETag/Cache-Control, 304 Not Modified, and COOP/COEP/CORP
    //    on both embedded and on-disk /tabnet/* assets.
    for asset_path in ["/tabnet/app.js", "/tabnet/sample.wasm"] {
        let (head_status, head_headers, head_body) =
            raw_http_with_headers(relay_addr, "HEAD", asset_path, &[], None).await;
        assert_eq!(head_status, 200, "HEAD {asset_path}");
        assert!(
            head_body.is_empty(),
            "HEAD body must be empty for {asset_path}"
        );
        assert!(head_headers.contains("Accept-Ranges: bytes"));
        assert!(head_headers.contains("Cache-Control: public, max-age=300"));
        assert!(head_headers.contains("Cross-Origin-Opener-Policy: same-origin"));
        assert!(head_headers.contains("Cross-Origin-Embedder-Policy: require-corp"));
        assert!(head_headers.contains("Cross-Origin-Resource-Policy: same-origin"));

        let etag = head_headers
            .lines()
            .find_map(|l| l.strip_prefix("ETag: ").map(str::trim))
            .expect("ETag header present")
            .to_string();

        let (not_mod_status, not_mod_headers, not_mod_body) = raw_http_with_headers(
            relay_addr,
            "GET",
            asset_path,
            &[("If-None-Match", etag.as_str())],
            None,
        )
        .await;
        assert_eq!(not_mod_status, 304, "304 Not Modified on {asset_path}");
        assert!(not_mod_body.is_empty());
        assert!(not_mod_headers.contains("Cache-Control: public, max-age=300"));
        assert!(not_mod_headers.contains("Cross-Origin-Opener-Policy: same-origin"));

        let (bad_range_status, bad_range_headers, bad_range_body) = raw_http_with_headers(
            relay_addr,
            "GET",
            asset_path,
            &[("Range", "bytes=999999999-")],
            None,
        )
        .await;
        assert_eq!(
            bad_range_status, 416,
            "416 Range Not Satisfiable on {asset_path}"
        );
        assert!(bad_range_body.is_empty());
        assert!(bad_range_headers.contains("Content-Range: bytes */"));
        assert!(bad_range_headers.contains("Cross-Origin-Opener-Policy: same-origin"));
    }

    server_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
