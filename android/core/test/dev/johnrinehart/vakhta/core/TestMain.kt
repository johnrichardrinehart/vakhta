package dev.johnrinehart.vakhta.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.time.ZoneId
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

fun main() {
    testMiniJson()
    testProtocolModelsAndUrls()
    testHardwareDeviceProtocol()
    testBuildMetadataFormatting()
    testProfilesRoundtrip()
    testSseParser()
    testUdpRelayFrame()
    testVt100Terminal()
    testScrollCaptureGeometry()
    testKeyEncoder()
    testWebSocketLoopback()
    testWebSocketHandshakeRejection()
    println("vakhta-android core tests: ALL PASSED")
}

private fun testMiniJson() {
    val obj =
        MiniJson.parseObject(
            """{"name":"John \"phone\"","n":900,"ok":true,"nil":null,"arr":[1,-2.5,"a\nb\u0041"]}"""
        )
    assertEquals("John \"phone\"", obj["name"])
    assertEquals(900L, obj["n"])
    assertEquals(true, obj["ok"])
    assertNull(obj["nil"])
    assertEquals(listOf(1L, -2.5, "a\nbA"), obj["arr"])

    val encoded =
        MiniJson.stringify(linkedMapOf("a" to "line1\nline2\t\"q\"", "b" to listOf(1, null)))
    val decoded = MiniJson.parseObject(encoded)
    assertEquals("line1\nline2\t\"q\"", decoded["a"])
    assertEquals(listOf(1L, null), decoded["b"])

    assertFailsWith<MiniJson.ParseException> { MiniJson.parse("{invalid") }
    assertFailsWith<MiniJson.ParseException> { MiniJson.parse("{} trailing") }
}

private fun testProtocolModelsAndUrls() {
    val cfg =
        KnockConfig.fromJson(
            """{"doorbell_required":true,"shell_enabled":true,"control_plane_bridge":true}"""
        )
    assertTrue(cfg.doorbellRequired)
    assertTrue(cfg.shellEnabled)

    val req =
        KnockRequest(
            requesterName = "John (phone)",
            reason = "Check uz801-0",
            requestedTtlSecs = 900,
            requestedSessionIds = KnockRequest.parseSessionScope("s-1, s-2 , "),
            requestedPermissions = TabnetPermissions.PRESET_READ_ONLY,
            doorbellCode = "secret",
        )
    val parsedReq = MiniJson.parseObject(req.toJson())
    assertEquals("John (phone)", parsedReq["requester_name"])
    assertEquals(900L, parsedReq["requested_ttl_secs"])
    assertEquals(listOf("s-1", "s-2"), parsedReq["requested_session_ids"])
    assertEquals("secret", parsedReq["doorbell_code"])

    val submitResp =
        KnockSubmitResponse.fromJson(
            """{
              "request": {
                "request_id": "tab-000042",
                "status": "pending",
                "sas_code": "K7M-9P2",
                "expires_at_ms": 1700000300000,
                "reconnect_grace_secs": 30
              },
              "claim_secret": "cs_abc123"
            }"""
        )
    assertEquals("tab-000042", submitResp.request.requestId)
    assertEquals("K7M-9P2", submitResp.request.sasCode)
    assertEquals("cs_abc123", submitResp.claimSecret)

    val statusEv =
        TabStatusEvent.fromJson(
            """{
              "request": {
                "request_id": "tab-000042",
                "status": "approved",
                "sas_code": "K7M-9P2",
                "grant_expires_at_ms": 1700000900000,
                "granted_permissions": ["session:list", "runner:view"],
                "granted_session_ids": ["sess-1"],
                "partial_grant_warning": "Withheld session:terminate",
                "reconnect_grace_secs": 45
              },
              "grant_token": "gt_xyz",
              "relay_ticket": "${makeFakeTicket()}"
            }"""
        )
    assertNotNull(statusEv)
    assertEquals("approved", statusEv.request.status)
    assertEquals("gt_xyz", statusEv.grantToken)
    assertEquals("Withheld session:terminate", statusEv.request.partialGrantWarning)
    assertEquals(listOf("sess-1"), statusEv.request.grantedSessionIds)
    val ticketPayload = RelayTicketPayload.parse(statusEv.relayTicket!!)
    assertNotNull(ticketPayload)
    assertEquals("rly-tab-000001", ticketPayload.ticketId)
    assertEquals(1700000900000L, ticketPayload.expiresAtMs)
    assertEquals(16777216L, ticketPayload.maxBytes)

    assertEquals(
        "https://vakhta.johnrinehart.dev/v1/tabnet/knock/config",
        TabnetUrls.knockConfigUrl("vakhta.johnrinehart.dev/"),
    )
    assertEquals(
        "https://vakhta.johnrinehart.dev/v1/tabnet/knock/tab-1/credentials",
        TabnetUrls.knockCredentialsUrl("https://vakhta.johnrinehart.dev/", "tab-1"),
    )
    val creds =
        TabClientCredentials.fromJson(
            """{"spiffe_id":"spiffe://vakhta.internal/guest/tab-1","ca_cert_pem":"CA","client_cert_pem":"CERT","client_key_pem":"KEY","control_plane_url":"https://10.78.0.1:8443","relay_ticket":"tkt-1","nebula":{"overlay_ip":"10.78.128.1","cidr":"10.78.128.1/16","network_cidr":"10.78.0.0/16","group":"android-client","lighthouse_overlay_ip":"10.78.0.1","lighthouse_endpoint":"159.89.35.215:4243","control_plane_url":"https://10.78.0.1:8443","ca_crt_pem":"NCA","host_crt_pem":"NCRT","host_key_pem":"NKEY","config_yaml":"pki: {}","expires_at_ms":9999}}"""
        )
    assertEquals("10.78.128.1", creds.nebula?.overlayIp)
    assertEquals("10.78.0.0/16", creds.nebula?.networkCidr)
    assertEquals("https://10.78.0.1:8443", creds.controlPlaneUrl)
    assertEquals(
        "ws://127.0.0.1:8080/ws/udp?ticket=t.1",
        TabnetUrls.udpRelayWsUrl("http://127.0.0.1:8080", "t.1"),
    )
    assertEquals("sess-99", TabnetUrls.extractQueryParam("foo=1&session=sess-99", "session"))
    assertEquals(
        "invalid doorbell",
        TabnetUrls.parseErrorBody("""{"error":"invalid doorbell"}""", 401),
    )

    assertEquals("0:00", TimeFormatting.formatCompactTtl(0))
    assertEquals("14:59", TimeFormatting.formatCompactTtl(899_999))
    assertEquals("1:05:09", TimeFormatting.formatCompactTtl(3_909_000))
    assertEquals("Expires in 4m 05s", TimeFormatting.formatWaitingCountdown(245_000))
    assertEquals("Expired", TimeFormatting.formatWaitingCountdown(0))
}

private fun makeFakeTicket(): String {
    val json =
        """{"ticket_id":"rly-tab-000001","expires_at_ms":1700000900000,"max_bytes":16777216}"""
    val b64 =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(json.toByteArray(StandardCharsets.UTF_8))
    return "$b64.deadbeef"
}

private fun testHardwareDeviceProtocol() {
    val sampleDer = byteArrayOf(0x30, 0x59, 0x30, 0x13, 0x06, 0x07)
    val pem = DeviceKeyFormat.spkiDerToPem(sampleDer)
    assertTrue(pem.startsWith("-----BEGIN PUBLIC KEY-----\n"))
    assertTrue(pem.endsWith("-----END PUBLIC KEY-----\n"))
    val fp = DeviceKeyFormat.spkiFingerprint(sampleDer)
    assertTrue(fp.startsWith("sha256:"))
    assertEquals(7 + 64, fp.length)

    assertEquals(
        "https://vakhta.johnrinehart.dev/v1/tabnet/device/challenge",
        TabnetUrls.deviceChallengeUrl("https://vakhta.johnrinehart.dev/"),
    )
    assertEquals(
        "https://vakhta.johnrinehart.dev/v1/tabnet/device/exchange",
        TabnetUrls.deviceExchangeUrl("vakhta.johnrinehart.dev"),
    )

    val knock =
        KnockRequest(
            requesterName = "Pixel 9",
            reason = "enroll",
            requestedTtlSecs = 900,
            requestedSessionIds = null,
            requestedPermissions = TabnetPermissions.PRESET_READ_ONLY,
            deviceEnrollment =
                DeviceEnrollmentPayload(
                    label = "Pixel 9 (StrongBox)",
                    keyKind = "android_strongbox",
                    publicKeyPem = pem,
                    attestation = linkedMapOf("hardware_backed" to true),
                ),
        )
    val knockObj = MiniJson.parseObject(knock.toJson())
    val enrollObj = knockObj.obj("device_enrollment")
    assertNotNull(enrollObj)
    assertEquals("android_strongbox", enrollObj.str("key_kind"))
    assertEquals("ecdsa_p256_sha256", enrollObj.str("algorithm"))

    val challenge =
        DeviceChallengeResponse.fromJson(
            """{"challenge_id":"chl-1","device_id":"dev-android_strongbox-abc","algorithm":"ecdsa_p256_sha256","nonce":"n123","signing_payload":"vakhta-device-auth-v1\nchl-1\ndev-android_strongbox-abc\nn123\n999","expires_at_ms":999}"""
        )
    assertEquals("chl-1", challenge.challengeId)
    assertEquals("dev-android_strongbox-abc", challenge.deviceId)

    val exReq =
        DeviceExchangeRequest(
            challengeId = challenge.challengeId,
            deviceId = challenge.deviceId,
            signatureB64 = "MEUCIQ==",
            requestedTtlSecs = 900,
            requestedSessionIds = listOf("amber-beacon"),
            requestedPermissions = TabnetPermissions.PRESET_CONTROL_ALL,
            reason = "StrongBox auth",
        )
    val exReqObj = MiniJson.parseObject(exReq.toJson())
    assertEquals("MEUCIQ==", exReqObj.str("signature_b64"))

    val exResp =
        DeviceExchangeResponse.fromJson(
            """{"device_id":"dev-android_strongbox-abc","key_kind":"android_strongbox","grant_token":"gtok-99","relay_ticket":"tkt-1","request":{"request_id":"tab-000009","status":"approved","sas_code":"ABCD-EF","expires_at_ms":1000,"grant_expires_at_ms":2000,"granted_permissions":["session:list"],"reconnect_grace_secs":30}}"""
        )
    assertEquals("gtok-99", exResp.grantToken)
    assertEquals("tkt-1", exResp.relayTicket)
    assertEquals("tab-000009", exResp.request.requestId)
    assertEquals("approved", exResp.request.status)
}

private fun testBuildMetadataFormatting() {
    val clean =
        BuildInfoSnapshot(
            versionName = "0.1.0",
            versionCode = 2,
            gitShortRev = "1604bbd",
            gitFullRev = "1604bbd9cf89bd69c84f57fda6e30d74b24c4971",
            gitDirty = false,
            commitTimestampUtc = "2026-12-09T15:52:00Z",
            minSdk = 28,
            targetSdk = 36,
            compileSdk = "36",
            hardwareSummary = "StrongBox · sha256:abcdef123456…",
        )
    assertEquals(
        "vakhta 0.1.0 (2) · 1604bbd · 2026-12-09T15:52:00Z",
        clean.compactTooltipText(),
    )
    val detail = clean.detailedTooltipText(ZoneId.of("America/New_York"))
    assertTrue(detail.contains("vakhta 0.1.0 (build 2)"))
    assertTrue(detail.contains("commit: 1604bbd"))
    assertTrue(detail.contains("built:  2026-12-09T15:52:00Z"))
    assertTrue(detail.contains("local:  2026-12-09 10:52:00 EST (-05:00)"))
    assertTrue(detail.contains("sdk:    min 28 · target 36 · compile 36"))
    assertTrue(detail.contains("hw key: StrongBox · sha256:abcdef123456…"))

    val dirty = clean.copy(gitDirty = true, hardwareSummary = null)
    assertTrue(dirty.compactTooltipText().contains("1604bbd-dirty"))
    assertFalse(dirty.detailedTooltipText(ZoneId.of("UTC")).contains("hw key:"))
}

private fun testProfilesRoundtrip() {
    val map =
        linkedMapOf(
            "phone-ro" to
                KnockProfile(
                    name = "John (phone)",
                    ttlSecs = 900,
                    reason = "Check runs",
                    sessions = "",
                    doorbell = "",
                    permissions = TabnetPermissions.PRESET_READ_ONLY,
                    serverUrl = "https://vakhta.johnrinehart.dev",
                ),
            "phone-ctrl" to
                KnockProfile(
                    name = "John (ctrl)",
                    ttlSecs = 1800,
                    reason = "Steer",
                    sessions = "sess-a,sess-b",
                    doorbell = "1234",
                    permissions = TabnetPermissions.PRESET_CONTROL_ALL,
                    serverUrl = "https://vakhta.johnrinehart.dev",
                ),
        )
    val raw = KnockProfile.serializeMap(map)
    val restored = KnockProfile.deserializeMap(raw)
    assertEquals(map, restored)
    assertTrue(KnockProfile.deserializeMap("not json").isEmpty())
}

private fun testSseParser() {
    val events = ArrayList<SseEvent>()
    val parser = SseParser { events.add(it) }
    parser.feed(": keepalive comment\r\n")
    parser.feed("event: tab_status\r\n")
    parser.feed("id: 7\r\n")
    parser.feed("data: {\"a\":")
    parser.feed("1}\r\n")
    parser.feed("\r\n")
    parser.feed("data: line1\ndata: line2\n\n")
    assertEquals(2, events.size)
    assertEquals(SseEvent("tab_status", """{"a":1}""", "7"), events[0])
    assertEquals(SseEvent("message", "line1\nline2", "7"), events[1])
}

private fun testUdpRelayFrame() {
    val payload = byteArrayOf(0x01, 0x02, 0x03, 0x7F, -1)
    val frame = UdpRelayFrame.encode("10.77.0.10", 4242, payload)
    assertEquals(11, frame.size)
    val decoded = UdpRelayFrame.decode(frame)
    assertEquals("10.77.0.10", decoded.ipv4)
    assertEquals(4242, decoded.port)
    assertContentEquals(payload, decoded.payload)

    assertFailsWith<IllegalArgumentException> { UdpRelayFrame.encode("10.77.0.10", 0, payload) }
    assertFailsWith<IllegalArgumentException> { UdpRelayFrame.encode("999.0.0.1", 4242, payload) }
    assertFailsWith<IllegalArgumentException> { UdpRelayFrame.decode(byteArrayOf(1, 2, 3)) }
}

private fun testVt100Terminal() {
    val replies = ArrayList<String>()
    val vt =
        Vt100Terminal(
            initialCols = 20,
            initialRows = 6,
            maxScrollback = 10,
            onReply = { replies.add(it) },
        )

    vt.write("hello\r\nworld")
    var snap = vt.snapshot()
    assertEquals(5, snap.cursorX)
    assertEquals(1, snap.cursorY)
    assertTrue(vt.dumpPlainText().startsWith("hello\nworld"))

    // SGR colors & attributes (16, 256, truecolor, colon form)
    vt.write("\r\n\u001B[1;31;48;2;10;20;30mR\u001B[38:5:196mX\u001B[0m")
    snap = vt.snapshot()
    val cellR = snap.grid[2][0]
    assertEquals("R", cellR.text)
    assertTrue(cellR.style.bold)
    assertEquals(Vt100Terminal.ANSI16[1], cellR.style.fg)
    assertEquals(Vt100Terminal.rgb(10, 20, 30), cellR.style.bg)
    val cellX = snap.grid[2][1]
    assertEquals("X", cellX.text)
    assertEquals(Vt100Terminal.color256(196), cellX.style.fg)

    // Scrollback
    vt.write("\r\n3\r\n4\r\n5\r\n6\r\n7")
    snap = vt.snapshot()
    assertTrue(snap.scrollback.isNotEmpty())

    // Alternate screen (?1049h / ?1049l) preserves main grid
    vt.write("\u001B[?1049h\u001B[2J\u001B[1;1HALT_SCREEN")
    assertTrue(vt.inAltScreen)
    assertTrue(vt.dumpPlainText(includeScrollback = true).startsWith("ALT_SCREEN"))
    vt.write("\u001B[?1049l")
    assertFalse(vt.inAltScreen)
    assertFalse(vt.dumpPlainText(includeScrollback = false).contains("ALT_SCREEN"))

    // DECCKM + bracketed paste + DSR reply
    vt.write("\u001B[?1h\u001B[?2004h\u001B[2;4H\u001B[6n")
    assertTrue(vt.applicationCursorKeys)
    assertTrue(vt.bracketedPasteMode)
    assertEquals(listOf("\u001B[2;4R"), replies)

    // Resize preserves bounds
    assertTrue(vt.resize(40, 12))
    assertEquals(40, vt.cols)
    assertEquals(12, vt.rows)
}

private fun testKeyEncoder() {
    assertEquals("\u0003", KeyEncoder.encodeCtrlChar('c'))
    assertEquals("\u001D", KeyEncoder.encodeCtrlChar(']'))
    assertEquals(
        "\u001B[A",
        KeyEncoder.encodeSpecial(TerminalKey.UP, applicationCursorKeys = false),
    )
    assertEquals("\u001BOA", KeyEncoder.encodeSpecial(TerminalKey.UP, applicationCursorKeys = true))
    assertEquals("\u001B[1;5D", KeyEncoder.encodeSpecial(TerminalKey.LEFT, ctrl = true))
    assertEquals("\u001Bb", KeyEncoder.encodeText("b", alt = true))
    assertEquals(
        "\u001B[200~a\rb\u001B[201~",
        KeyEncoder.encodePaste("a\nb", bracketedPasteMode = true),
    )
    assertEquals("a\rb", KeyEncoder.encodePaste("a\r\nb", bracketedPasteMode = false))
}

private fun testWebSocketLoopback() {
    // RFC 6455 section 1.3 vector
    assertEquals(
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        Rfc6455WebSocket.computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ=="),
    )

    val server = ServerSocket(0)
    val port = server.localPort
    val serverThread = Thread {
        server.use { ss ->
            ss.accept().use { sock ->
                val input = BufferedInputStream(sock.getInputStream())
                val out = sock.getOutputStream()
                val headerBuf = ByteArrayOutputStream()
                var matched = 0
                while (true) {
                    val b = input.read()
                    if (b < 0) return@use
                    headerBuf.write(b)
                    matched =
                        when {
                            matched == 0 && b == '\r'.code -> 1
                            matched == 1 && b == '\n'.code -> 2
                            matched == 2 && b == '\r'.code -> 3
                            matched == 3 && b == '\n'.code -> 4
                            b == '\r'.code -> 1
                            else -> 0
                        }
                    if (matched == 4) break
                }
                val reqStr = headerBuf.toString(StandardCharsets.US_ASCII)
                val key =
                    reqStr.lines().firstNotNullOf { line ->
                        val idx = line.indexOf(':')
                        if (idx > 0 && line.substring(0, idx).equals("Sec-WebSocket-Key", true)) {
                            line.substring(idx + 1).trim()
                        } else {
                            null
                        }
                    }
                val accept = Rfc6455WebSocket.computeAcceptKey(key)
                val resp =
                    "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Accept: $accept\r\n\r\n"
                out.write(resp.toByteArray(StandardCharsets.US_ASCII))
                out.flush()

                // Send a fragmented text message to client.
                writeUnmaskedServerFrame(out, fin = false, opcode = 0x1, "hel".toByteArray())
                writeUnmaskedServerFrame(out, fin = true, opcode = 0x0, "lo!".toByteArray())

                // Send a ping and expect client to auto-pong.
                writeUnmaskedServerFrame(out, fin = true, opcode = 0x9, "hb".toByteArray())

                // Echo client frames until close.
                while (true) {
                    val b0 = input.read()
                    if (b0 < 0) break
                    val b1 = input.read()
                    val opcode = b0 and 0x0F
                    val masked = (b1 and 0x80) != 0
                    assertTrue(masked, "client frames must be masked")
                    var len = b1 and 0x7F
                    if (len == 126) {
                        len = ((input.read() and 0xFF) shl 8) or (input.read() and 0xFF)
                    }
                    val mask = ByteArray(4)
                    readAll(input, mask)
                    val payload = ByteArray(len)
                    readAll(input, payload)
                    for (i in 0 until len) {
                        payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
                    }
                    when (opcode) {
                        0x1,
                        0x2 -> writeUnmaskedServerFrame(out, fin = true, opcode = opcode, payload)
                        0x8 -> {
                            writeUnmaskedServerFrame(out, fin = true, opcode = 0x8, payload)
                            break
                        }
                        0xA -> Unit // pong received
                    }
                }
            }
        }
    }
    serverThread.start()

    val opened = CountDownLatch(1)
    val texts = CopyOnWriteArrayList<String>()
    val binaries = CopyOnWriteArrayList<ByteArray>()
    val gotAll = CountDownLatch(3)
    val closed = CountDownLatch(1)

    val ws =
        Rfc6455WebSocket.connect(
            url = "ws://127.0.0.1:$port/ws/tabnet/shell?request_id=tab-1",
            listener =
                object : Rfc6455WebSocket.Listener {
                    override fun onOpen(ws: Rfc6455WebSocket) {
                        opened.countDown()
                    }

                    override fun onText(ws: Rfc6455WebSocket, text: String) {
                        texts.add(text)
                        gotAll.countDown()
                    }

                    override fun onBinary(ws: Rfc6455WebSocket, bytes: ByteArray) {
                        binaries.add(bytes)
                        gotAll.countDown()
                    }

                    override fun onClosed(ws: Rfc6455WebSocket, code: Int, reason: String) {
                        closed.countDown()
                    }
                },
        )

    assertTrue(opened.await(5, TimeUnit.SECONDS))
    assertTrue(ws.sendText(ShellClientMessage.input("ls\r")))
    val big = ByteArray(1500) { (it and 0xFF).toByte() }
    assertTrue(ws.sendBinary(big))

    assertTrue(gotAll.await(5, TimeUnit.SECONDS))
    assertEquals(listOf("hello!", """{"type":"input","data":"ls\r"}"""), texts.toList())
    assertEquals(1, binaries.size)
    assertContentEquals(big, binaries[0])

    ws.close(1000, "done")
    assertTrue(closed.await(5, TimeUnit.SECONDS))
    serverThread.join(5000)
}

private fun testWebSocketHandshakeRejection() {
    val server = ServerSocket(0)
    val port = server.localPort
    val errJson = """{"error":"tab access request 'tab-000001' not found"}"""
    val serverThread = Thread {
        server.use { ss ->
            ss.accept().use { sock ->
                val input = BufferedInputStream(sock.getInputStream())
                var matched = 0
                while (true) {
                    val b = input.read()
                    if (b < 0) return@use
                    matched =
                        when {
                            matched == 0 && b == '\r'.code -> 1
                            matched == 1 && b == '\n'.code -> 2
                            matched == 2 && b == '\r'.code -> 3
                            matched == 3 && b == '\n'.code -> 4
                            b == '\r'.code -> 1
                            else -> 0
                        }
                    if (matched == 4) break
                }
                val bodyBytes = errJson.toByteArray(StandardCharsets.UTF_8)
                val resp =
                    "HTTP/1.1 403 Forbidden\r\n" +
                        "Content-Type: application/json\r\n" +
                        "Content-Length: ${bodyBytes.size}\r\n" +
                        "Connection: close\r\n\r\n"
                val out = sock.getOutputStream()
                out.write(resp.toByteArray(StandardCharsets.US_ASCII))
                out.write(bodyBytes)
                out.flush()
            }
        }
    }
    serverThread.start()

    val ex =
        assertFailsWith<Rfc6455WebSocket.HandshakeRejectedException> {
            Rfc6455WebSocket.connect(
                url = "ws://127.0.0.1:$port/ws/tabnet/shell?request_id=tab-000001",
                listener = object : Rfc6455WebSocket.Listener {},
            )
        }
    assertEquals(403, ex.statusCode)
    assertEquals(
        "tab access request 'tab-000001' not found",
        TabnetUrls.parseErrorBody(ex.responseBody, ex.statusCode),
    )
    serverThread.join(5000)
}

private fun testScrollCaptureGeometry() {
    // 100 scrollback lines + 24 visible rows, cellHeight=40px, padV=18px, viewport=1080x1000.
    // Pinned at bottom (scrollOffsetPx = 0): maxScrollPx = 4000, viewport spans docY [4000, 5000).
    val pinned =
        ScrollCaptureGeometry(
            viewportWidth = 1080,
            viewportHeight = 1000,
            scrollbackRows = 100,
            gridRows = 24,
            padV = 18,
            cellHeight = 40f,
            initialScrollOffsetPx = 0f,
        )
    assertTrue(pinned.isScrollable)
    assertEquals(4000f, pinned.initialViewportTopDocY)
    assertEquals(-4000, pinned.minRelY)
    assertEquals(1000, pinned.maxRelY)

    // Initial tile at y = 0..800.
    val tile0 = pinned.clampCaptureArea(0, 0, 1080, 800)
    assertNotNull(tile0)
    assertEquals(0, tile0.top)
    assertEquals(800, tile0.bottom)
    assertEquals(4000f, tile0.docTopPx)
    assertEquals(99, tile0.firstRow) // row 99 overlaps top 18px (docY 3978..4018)
    assertEquals(119, tile0.lastRow)

    // Request strictly below live bottom returns null.
    assertNull(pinned.clampCaptureArea(0, 1000, 1080, 1800))

    // Upward tile into scrollback (-800..0) stitches seamlessly with tile0.
    val tileUp = pinned.clampCaptureArea(0, -800, 1080, 0)
    assertNotNull(tileUp)
    assertEquals(-800, tileUp.top)
    assertEquals(0, tileUp.bottom)
    assertEquals(3200f, tileUp.docTopPx)
    assertEquals(800, tileUp.height)

    // Partial top-boundary tile clamps to [-4000, -3700) with docTopPx = 0.
    val partialTop = pinned.clampCaptureArea(0, -4500, 1080, -3700)
    assertNotNull(partialTop)
    assertEquals(-4000, partialTop.top)
    assertEquals(-3700, partialTop.bottom)
    assertEquals(300, partialTop.height)
    assertEquals(0f, partialTop.docTopPx)
    assertEquals(0, partialTop.firstRow)
    assertEquals(7, partialTop.lastRow)

    // Request strictly above oldest scrollback returns null.
    assertNull(pinned.clampCaptureArea(0, -4800, 1080, -4000))

    // Tiny slice strictly inside top padding [0, 18) yields an empty row range (firstRow >
    // lastRow).
    val padOnly = pinned.clampCaptureArea(0, -4000, 1080, -3990)
    assertNotNull(padOnly)
    assertEquals(10, padOnly.height)
    assertTrue(padOnly.firstRow > padOnly.lastRow)

    // Mid-scrollback capture supports both upward and downward tiles.
    val mid =
        ScrollCaptureGeometry(
            viewportWidth = 1080,
            viewportHeight = 1000,
            scrollbackRows = 100,
            gridRows = 24,
            padV = 18,
            cellHeight = 40f,
            initialScrollOffsetPx = 1200f,
        )
    assertEquals(2800f, mid.initialViewportTopDocY)
    assertEquals(-2800, mid.minRelY)
    assertEquals(2200, mid.maxRelY)
    val midDown = mid.clampCaptureArea(0, 1600, 1080, 2400)
    assertNotNull(midDown)
    assertEquals(1600, midDown.top)
    assertEquals(2200, midDown.bottom)
    assertEquals(600, midDown.height)
    assertEquals(4400f, midDown.docTopPx)

    // Zero scrollback reports non-scrollable.
    val noScroll =
        ScrollCaptureGeometry(
            viewportWidth = 1080,
            viewportHeight = 1000,
            scrollbackRows = 0,
            gridRows = 24,
            padV = 18,
            cellHeight = 40f,
            initialScrollOffsetPx = 0f,
        )
    assertFalse(noScroll.isScrollable)
    assertEquals(0, noScroll.minRelY)
    assertEquals(1000, noScroll.maxRelY)

    // Vt100Terminal.scrollbackLineCount respects alt screen.
    val term = Vt100Terminal(initialCols = 40, initialRows = 6)
    assertEquals(0, term.scrollbackLineCount())
    for (i in 1..15) {
        term.write("line $i\r\n")
    }
    assertTrue(term.scrollbackLineCount() > 0)
    term.write("\u001B[?1049h")
    assertEquals(0, term.scrollbackLineCount())
    term.write("\u001B[?1049l")
    assertTrue(term.scrollbackLineCount() > 0)
}

private fun writeUnmaskedServerFrame(
    out: java.io.OutputStream,
    fin: Boolean,
    opcode: Int,
    payload: ByteArray,
) {
    out.write((if (fin) 0x80 else 0) or (opcode and 0x0F))
    if (payload.size <= 125) {
        out.write(payload.size)
    } else {
        out.write(126)
        out.write((payload.size ushr 8) and 0xFF)
        out.write(payload.size and 0xFF)
    }
    out.write(payload)
    out.flush()
}

private fun readAll(input: java.io.InputStream, dst: ByteArray) {
    var off = 0
    while (off < dst.size) {
        val n = input.read(dst, off, dst.size - off)
        if (n < 0) throw RuntimeException("unexpected EOF")
        off += n
    }
}
