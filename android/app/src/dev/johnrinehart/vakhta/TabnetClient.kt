package dev.johnrinehart.vakhta

import dev.johnrinehart.vakhta.core.DeviceChallengeResponse
import dev.johnrinehart.vakhta.core.DeviceExchangeRequest
import dev.johnrinehart.vakhta.core.DeviceExchangeResponse
import dev.johnrinehart.vakhta.core.KnockConfig
import dev.johnrinehart.vakhta.core.KnockRequest
import dev.johnrinehart.vakhta.core.KnockSubmitResponse
import dev.johnrinehart.vakhta.core.MiniJson
import dev.johnrinehart.vakhta.core.Rfc6455WebSocket
import dev.johnrinehart.vakhta.core.SseParser
import dev.johnrinehart.vakhta.core.TabClientCredentials
import dev.johnrinehart.vakhta.core.TabStatusEvent
import dev.johnrinehart.vakhta.core.TabnetUrls
import java.io.BufferedReader
import java.io.Closeable
import java.io.IOException
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.Socket
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class ApiException(val statusCode: Int, message: String) : IOException(message)

/** Native HTTP, SSE, and WebSocket client for `vakhta-relay` (`vakhta.johnrinehart.dev`). */
object TabnetClient {
    private const val CONNECT_TIMEOUT_MS = 12_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val USER_AGENT = "vakhta-android/0.1"

    fun fetchKnockConfig(serverUrl: String): KnockConfig {
        val conn = openConnection(TabnetUrls.knockConfigUrl(serverUrl), "GET")
        try {
            val status = conn.responseCode
            val body = readBody(conn, status)
            if (status !in 200..299) {
                throw ApiException(status, TabnetUrls.parseErrorBody(body, status))
            }
            return KnockConfig.fromJson(body)
        } finally {
            conn.disconnect()
        }
    }

    fun submitKnock(serverUrl: String, request: KnockRequest): KnockSubmitResponse {
        val conn = openConnection(TabnetUrls.knockSubmitUrl(serverUrl), "POST")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        try {
            val payload = request.toJson().toByteArray(StandardCharsets.UTF_8)
            conn.outputStream.use { it.write(payload) }
            val status = conn.responseCode
            val body = readBody(conn, status)
            if (status !in 200..299) {
                throw ApiException(status, TabnetUrls.parseErrorBody(body, status))
            }
            return KnockSubmitResponse.fromJson(body)
        } finally {
            conn.disconnect()
        }
    }

    fun requestDeviceChallenge(serverUrl: String, fingerprint: String): DeviceChallengeResponse {
        val conn = openConnection(TabnetUrls.deviceChallengeUrl(serverUrl), "POST")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        try {
            val payload =
                MiniJson.stringify(linkedMapOf("public_key_fingerprint" to fingerprint))
                    .toByteArray(StandardCharsets.UTF_8)
            conn.outputStream.use { it.write(payload) }
            val status = conn.responseCode
            val body = readBody(conn, status)
            if (status !in 200..299) {
                throw ApiException(status, TabnetUrls.parseErrorBody(body, status))
            }
            return DeviceChallengeResponse.fromJson(body)
        } finally {
            conn.disconnect()
        }
    }

    fun exchangeDeviceChallenge(
        serverUrl: String,
        request: DeviceExchangeRequest,
    ): DeviceExchangeResponse {
        val conn = openConnection(TabnetUrls.deviceExchangeUrl(serverUrl), "POST")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        try {
            val payload = request.toJson().toByteArray(StandardCharsets.UTF_8)
            conn.outputStream.use { it.write(payload) }
            val status = conn.responseCode
            val body = readBody(conn, status)
            if (status !in 200..299) {
                throw ApiException(status, TabnetUrls.parseErrorBody(body, status))
            }
            return DeviceExchangeResponse.fromJson(body)
        } finally {
            conn.disconnect()
        }
    }

    fun sendDisconnectBeacon(serverUrl: String, requestId: String, secret: String) {
        val url = TabnetUrls.knockDisconnectUrl(serverUrl, requestId, secret)
        val body = MiniJson.stringify(linkedMapOf("grant_token" to secret))
        try {
            val conn = openConnection(url, "POST")
            conn.connectTimeout = 5_000
            conn.readTimeout = 5_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-Tab-Grant-Token", secret)
            conn.setRequestProperty("X-Tab-Claim-Secret", secret)
            try {
                conn.outputStream.use { it.write(body.toByteArray(StandardCharsets.UTF_8)) }
                conn.responseCode
            } finally {
                conn.disconnect()
            }
        } catch (_: Throwable) {
            // Best-effort revoke beacon on disconnect.
        }
    }

    fun openKnockEvents(
        serverUrl: String,
        requestId: String,
        claimSecret: String,
        onStatusEvent: (TabStatusEvent) -> Unit,
        onStreamClosed: (Throwable?) -> Unit,
    ): Closeable {
        val cancelled = AtomicBoolean(false)
        val activeConn = AtomicReference<HttpURLConnection?>(null)

        val thread =
            Thread(
                {
                    var err: Throwable? = null
                    try {
                        val conn =
                            openConnection(
                                TabnetUrls.knockEventsUrl(serverUrl, requestId, claimSecret),
                                "GET",
                            )
                        activeConn.set(conn)
                        conn.readTimeout = 0 // SSE stream stays open until approved/expired.
                        conn.setRequestProperty("Accept", "text/event-stream")
                        conn.setRequestProperty("Cache-Control", "no-cache")
                        val status = conn.responseCode
                        if (status !in 200..299) {
                            val body = readBody(conn, status)
                            throw ApiException(status, TabnetUrls.parseErrorBody(body, status))
                        }
                        val parser = SseParser { ev ->
                            if (ev.event == "tab_status") {
                                val parsed =
                                    try {
                                        TabStatusEvent.fromJson(ev.data)
                                    } catch (_: Throwable) {
                                        null
                                    }
                                if (parsed != null) {
                                    onStatusEvent(parsed)
                                }
                            }
                        }
                        BufferedReader(InputStreamReader(conn.inputStream, StandardCharsets.UTF_8))
                            .use { reader ->
                                while (!cancelled.get()) {
                                    val line = reader.readLine() ?: break
                                    parser.feedLine(line)
                                }
                                parser.finish()
                            }
                    } catch (t: Throwable) {
                        if (!cancelled.get()) {
                            err = t
                        }
                    } finally {
                        try {
                            activeConn.get()?.disconnect()
                        } catch (_: Throwable) {}
                        if (!cancelled.get()) {
                            onStreamClosed(err)
                        }
                    }
                },
                "vakhta-knock-sse",
            )
        thread.isDaemon = true
        thread.start()

        return Closeable {
            if (cancelled.compareAndSet(false, true)) {
                try {
                    activeConn.get()?.disconnect()
                } catch (_: Throwable) {}
                thread.interrupt()
            }
        }
    }

    fun fetchCredentials(
        serverUrl: String,
        requestId: String,
        grantToken: String,
    ): TabClientCredentials {
        val conn = openConnection(TabnetUrls.knockCredentialsUrl(serverUrl, requestId), "POST")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("X-Tab-Grant-Token", grantToken)
        try {
            val payload =
                MiniJson.stringify(linkedMapOf("grant_token" to grantToken))
                    .toByteArray(StandardCharsets.UTF_8)
            conn.outputStream.use { it.write(payload) }
            val status = conn.responseCode
            val body = readBody(conn, status)
            if (status !in 200..299) {
                throw ApiException(status, TabnetUrls.parseErrorBody(body, status))
            }
            return TabClientCredentials.fromJson(body)
        } finally {
            conn.disconnect()
        }
    }

    fun connectBlindRelay(
        serverUrl: String,
        ticket: String,
        listener: Rfc6455WebSocket.Listener = object : Rfc6455WebSocket.Listener {},
        protectSocket: ((Socket) -> Unit)? = null,
    ): Rfc6455WebSocket =
        Rfc6455WebSocket.connect(
            url = TabnetUrls.udpRelayWsUrl(serverUrl, ticket),
            listener = listener,
            threadName = "vakhta-udp-relay-ws",
            protectSocket = protectSocket,
        )

    private fun openConnection(url: String, method: String): HttpURLConnection {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = CONNECT_TIMEOUT_MS
        conn.readTimeout = READ_TIMEOUT_MS
        conn.useCaches = false
        conn.setRequestProperty("User-Agent", USER_AGENT)
        return conn
    }

    private fun readBody(conn: HttpURLConnection, status: Int): String {
        val stream = (if (status in 200..299) conn.inputStream else conn.errorStream) ?: return ""
        return stream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
    }
}
