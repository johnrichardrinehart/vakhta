package dev.johnrinehart.vakhta.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Pure JVM/Android RFC 6455 WebSocket client supporting `ws://` and `wss://` with TLS hostname
 * verification, masked client frames, fragmented messages, and automatic Ping/Pong handling.
 */
class Rfc6455WebSocket
private constructor(
    private val socket: Socket,
    private val input: BufferedInputStream,
    private val output: OutputStream,
    private val listener: Listener,
    private val maxFrameSize: Int,
) {
    class HandshakeRejectedException(
        val statusCode: Int,
        val responseBody: String,
        message: String,
    ) : IOException(message)

    interface Listener {
        fun onOpen(ws: Rfc6455WebSocket) {}

        fun onText(ws: Rfc6455WebSocket, text: String) {}

        fun onBinary(ws: Rfc6455WebSocket, bytes: ByteArray) {}

        fun onClosed(ws: Rfc6455WebSocket, code: Int, reason: String) {}

        fun onError(ws: Rfc6455WebSocket, error: Throwable) {}
    }

    private val writeLock = Any()
    private val rng = SecureRandom()
    private val closed = AtomicBoolean(false)
    private val closedNotified = AtomicBoolean(false)

    val isOpen: Boolean
        get() = !closed.get() && !socket.isClosed

    fun sendText(text: String): Boolean =
        sendFrame(OPCODE_TEXT, text.toByteArray(StandardCharsets.UTF_8))

    fun sendBinary(bytes: ByteArray): Boolean = sendFrame(OPCODE_BINARY, bytes)

    fun sendPing(payload: ByteArray = ByteArray(0)): Boolean = sendFrame(OPCODE_PING, payload)

    fun close(code: Int = 1000, reason: String = "") {
        if (!closed.compareAndSet(false, true)) return
        try {
            val reasonBytes = reason.toByteArray(StandardCharsets.UTF_8)
            val maxReason = (125 - 2).coerceAtMost(reasonBytes.size)
            val payload = ByteArray(2 + maxReason)
            payload[0] = ((code ushr 8) and 0xFF).toByte()
            payload[1] = (code and 0xFF).toByte()
            if (maxReason > 0) {
                System.arraycopy(reasonBytes, 0, payload, 2, maxReason)
            }
            writeMaskedFrame(OPCODE_CLOSE, payload)
        } catch (_: IOException) {
            // Best-effort close frame.
        } finally {
            closeSocketQuietly()
        }
    }

    private fun sendFrame(opcode: Int, payload: ByteArray): Boolean {
        if (closed.get()) return false
        return try {
            writeMaskedFrame(opcode, payload)
            true
        } catch (e: IOException) {
            if (!closed.get()) {
                listener.onError(this, e)
            }
            closeQuietlyAndNotify(1006, e.message ?: "write failed")
            false
        }
    }

    private fun writeMaskedFrame(opcode: Int, payload: ByteArray) {
        synchronized(writeLock) {
            val len = payload.size
            val headerLen =
                when {
                    len <= 125 -> 2
                    len <= 65535 -> 4
                    else -> 10
                }
            val frame = ByteArray(headerLen + 4 + len)
            frame[0] = (0x80 or (opcode and 0x0F)).toByte()
            var pos = 1
            when {
                len <= 125 -> {
                    frame[pos++] = (0x80 or len).toByte()
                }
                len <= 65535 -> {
                    frame[pos++] = (0x80 or 126).toByte()
                    frame[pos++] = ((len ushr 8) and 0xFF).toByte()
                    frame[pos++] = (len and 0xFF).toByte()
                }
                else -> {
                    frame[pos++] = (0x80 or 127).toByte()
                    val longLen = len.toLong()
                    for (shift in 56 downTo 0 step 8) {
                        frame[pos++] = ((longLen ushr shift) and 0xFFL).toByte()
                    }
                }
            }
            val mask = ByteArray(4)
            rng.nextBytes(mask)
            System.arraycopy(mask, 0, frame, pos, 4)
            pos += 4
            for (i in 0 until len) {
                frame[pos + i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
            }
            output.write(frame)
            output.flush()
        }
    }

    private fun startReaderLoop(threadName: String) {
        val thread =
            Thread(
                {
                    var closeCode = 1006
                    var closeReason = "connection closed"
                    try {
                        listener.onOpen(this)
                        var fragOpcode = -1
                        val fragBuf = ByteArrayOutputStream()
                        val header = ByteArray(2)
                        while (!closed.get()) {
                            if (!readExactOrEof(input, header)) {
                                closeCode = 1006
                                closeReason = "EOF"
                                break
                            }
                            val b0 = header[0].toInt() and 0xFF
                            val b1 = header[1].toInt() and 0xFF
                            val fin = (b0 and 0x80) != 0
                            val rsv = b0 and 0x70
                            if (rsv != 0) {
                                throw IOException("non-zero RSV bits: 0x${rsv.toString(16)}")
                            }
                            val opcode = b0 and 0x0F
                            val masked = (b1 and 0x80) != 0
                            if (masked) {
                                throw IOException("masked frame received from server")
                            }
                            val lenCode = b1 and 0x7F
                            val payloadLen: Int =
                                when (lenCode) {
                                    in 0..125 -> lenCode
                                    126 -> {
                                        val ext = ByteArray(2)
                                        readExact(input, ext)
                                        ((ext[0].toInt() and 0xFF) shl 8) or
                                            (ext[1].toInt() and 0xFF)
                                    }
                                    127 -> {
                                        val ext = ByteArray(8)
                                        readExact(input, ext)
                                        var v = 0L
                                        for (i in 0 until 8) {
                                            v = (v shl 8) or (ext[i].toLong() and 0xFFL)
                                        }
                                        if (v < 0L || v > maxFrameSize.toLong()) {
                                            throw IOException("frame too large: $v")
                                        }
                                        v.toInt()
                                    }
                                    else -> throw IOException("invalid length code")
                                }
                            if (payloadLen > maxFrameSize) {
                                throw IOException(
                                    "WebSocket frame $payloadLen exceeds limit $maxFrameSize"
                                )
                            }
                            val payload = ByteArray(payloadLen)
                            if (payloadLen > 0) {
                                readExact(input, payload)
                            }
                            if (opcode >= 0x8) {
                                if (!fin || payloadLen > 125) {
                                    throw IOException("invalid control frame")
                                }
                                when (opcode) {
                                    OPCODE_CLOSE -> {
                                        if (payload.size >= 2) {
                                            closeCode =
                                                ((payload[0].toInt() and 0xFF) shl 8) or
                                                    (payload[1].toInt() and 0xFF)
                                            closeReason =
                                                String(
                                                    payload,
                                                    2,
                                                    payload.size - 2,
                                                    StandardCharsets.UTF_8,
                                                )
                                        } else {
                                            closeCode = 1005
                                            closeReason = ""
                                        }
                                        if (closed.compareAndSet(false, true)) {
                                            try {
                                                writeMaskedFrame(OPCODE_CLOSE, payload)
                                            } catch (_: IOException) {}
                                        }
                                        break
                                    }
                                    OPCODE_PING -> {
                                        if (!closed.get()) {
                                            try {
                                                writeMaskedFrame(OPCODE_PONG, payload)
                                            } catch (_: IOException) {}
                                        }
                                    }
                                    OPCODE_PONG -> Unit
                                    else -> throw IOException("unsupported control opcode $opcode")
                                }
                                continue
                            }

                            when (opcode) {
                                OPCODE_TEXT,
                                OPCODE_BINARY -> {
                                    if (fragOpcode != -1) {
                                        throw IOException("interleaved fragmented frames")
                                    }
                                    if (fin) {
                                        deliverMessage(opcode, payload)
                                    } else {
                                        fragOpcode = opcode
                                        fragBuf.reset()
                                        fragBuf.write(payload)
                                    }
                                }
                                OPCODE_CONT -> {
                                    if (fragOpcode == -1) {
                                        throw IOException("unexpected continuation frame")
                                    }
                                    if (fragBuf.size() + payload.size > maxFrameSize) {
                                        throw IOException("fragmented message exceeds limit")
                                    }
                                    fragBuf.write(payload)
                                    if (fin) {
                                        val completedOpcode = fragOpcode
                                        val combined = fragBuf.toByteArray()
                                        fragOpcode = -1
                                        fragBuf.reset()
                                        deliverMessage(completedOpcode, combined)
                                    }
                                }
                                else -> throw IOException("unsupported data opcode $opcode")
                            }
                        }
                    } catch (e: Throwable) {
                        if (!closed.get()) {
                            closeCode = 1006
                            closeReason = e.message ?: e.javaClass.simpleName
                            listener.onError(this, e)
                        }
                    } finally {
                        closed.set(true)
                        closeSocketQuietly()
                        notifyClosedOnce(closeCode, closeReason)
                    }
                },
                threadName,
            )
        thread.isDaemon = true
        thread.start()
    }

    private fun deliverMessage(opcode: Int, payload: ByteArray) {
        when (opcode) {
            OPCODE_TEXT -> listener.onText(this, String(payload, StandardCharsets.UTF_8))
            OPCODE_BINARY -> listener.onBinary(this, payload)
        }
    }

    private fun closeQuietlyAndNotify(code: Int, reason: String) {
        if (closed.compareAndSet(false, true)) {
            closeSocketQuietly()
            notifyClosedOnce(code, reason)
        }
    }

    private fun notifyClosedOnce(code: Int, reason: String) {
        if (closedNotified.compareAndSet(false, true)) {
            listener.onClosed(this, code, reason)
        }
    }

    private fun closeSocketQuietly() {
        try {
            socket.close()
        } catch (_: IOException) {}
    }

    companion object {
        private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        private const val OPCODE_CONT = 0x0
        private const val OPCODE_TEXT = 0x1
        private const val OPCODE_BINARY = 0x2
        private const val OPCODE_CLOSE = 0x8
        private const val OPCODE_PING = 0x9
        private const val OPCODE_PONG = 0xA
        const val DEFAULT_MAX_FRAME_SIZE = 1024 * 1024

        fun computeAcceptKey(secWebSocketKey: String): String {
            val md = MessageDigest.getInstance("SHA-1")
            val digest =
                md.digest((secWebSocketKey.trim() + WS_GUID).toByteArray(StandardCharsets.US_ASCII))
            return Base64.getEncoder().encodeToString(digest)
        }

        fun connect(
            url: String,
            listener: Listener,
            connectTimeoutMs: Int = 15_000,
            maxFrameSize: Int = DEFAULT_MAX_FRAME_SIZE,
            headers: Map<String, String> = emptyMap(),
            threadName: String = "vakhta-ws",
            protectSocket: ((Socket) -> Unit)? = null,
            resolveHost: (String) -> Array<InetAddress> = InetAddress::getAllByName,
        ): Rfc6455WebSocket {
            val uri = URI(url)
            val scheme = uri.scheme?.lowercase() ?: throw IOException("Missing scheme in $url")
            val secure =
                when (scheme) {
                    "wss",
                    "https" -> true
                    "ws",
                    "http" -> false
                    else -> throw IOException("Unsupported WebSocket scheme: $scheme")
                }
            val host = uri.host ?: throw IOException("Missing host in $url")
            val port = if (uri.port > 0) uri.port else if (secure) 443 else 80
            val defaultPort = if (secure) 443 else 80
            val hostHeader = if (port == defaultPort) host else "$host:$port"
            val rawPath = uri.rawPath.orEmpty().ifEmpty { "/" }
            val pathAndQuery = if (uri.rawQuery != null) "$rawPath?${uri.rawQuery}" else rawPath

            val rawSock =
                connectTcpWithFallback(host, port, connectTimeoutMs, protectSocket, resolveHost)
            val socket: Socket =
                if (secure) {
                    try {
                        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                        val ssl = factory.createSocket(rawSock, host, port, true) as SSLSocket
                        ssl.tcpNoDelay = true
                        val params = ssl.sslParameters
                        params.endpointIdentificationAlgorithm = "HTTPS"
                        ssl.sslParameters = params
                        ssl.startHandshake()
                        if (
                            !HttpsURLConnection.getDefaultHostnameVerifier()
                                .verify(host, ssl.session)
                        ) {
                            ssl.close()
                            throw IOException("TLS hostname verification failed for $host")
                        }
                        ssl
                    } catch (e: Throwable) {
                        try {
                            rawSock.close()
                        } catch (_: IOException) {}
                        throw e
                    }
                } else {
                    rawSock.apply { tcpNoDelay = true }
                }

            try {
                socket.soTimeout = connectTimeoutMs
                val keyBytes = ByteArray(16)
                SecureRandom().nextBytes(keyBytes)
                val wsKey = Base64.getEncoder().encodeToString(keyBytes)
                val expectedAccept = computeAcceptKey(wsKey)

                val req = StringBuilder()
                req.append("GET ").append(pathAndQuery).append(" HTTP/1.1\r\n")
                req.append("Host: ").append(hostHeader).append("\r\n")
                req.append("Upgrade: websocket\r\n")
                req.append("Connection: Upgrade\r\n")
                req.append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n")
                req.append("Sec-WebSocket-Version: 13\r\n")
                req.append("User-Agent: vakhta-android/0.2\r\n")
                for ((k, v) in headers) {
                    req.append(k).append(": ").append(v).append("\r\n")
                }
                req.append("\r\n")

                val out = socket.getOutputStream()
                out.write(req.toString().toByteArray(StandardCharsets.US_ASCII))
                out.flush()

                val buffered = BufferedInputStream(socket.getInputStream(), 16 * 1024)
                val headerText = readHttpResponseHeaders(buffered)
                val lines = headerText.split("\r\n")
                val statusLine = lines.firstOrNull().orEmpty()
                val statusCode = parseStatusCode(statusLine)

                var acceptHeader: String? = null
                var contentLength = -1
                for (i in 1 until lines.size) {
                    val line = lines[i]
                    val colon = line.indexOf(':')
                    if (colon > 0) {
                        val name = line.substring(0, colon).trim().lowercase()
                        val value = line.substring(colon + 1).trim()
                        if (name == "sec-websocket-accept") {
                            acceptHeader = value
                        } else if (name == "content-length") {
                            contentLength = value.toIntOrNull()?.coerceIn(0, 16 * 1024) ?: -1
                        }
                    }
                }

                if (statusCode != 101) {
                    val errBody =
                        when {
                            contentLength > 0 -> {
                                val buf = ByteArray(contentLength)
                                var got = 0
                                while (got < contentLength) {
                                    val n = buffered.read(buf, got, contentLength - got)
                                    if (n <= 0) break
                                    got += n
                                }
                                String(buf, 0, got, StandardCharsets.UTF_8)
                            }
                            contentLength == 0 -> ""
                            else -> {
                                try {
                                    socket.soTimeout = minOf(connectTimeoutMs, 1_500)
                                } catch (_: IOException) {}
                                val buf = ByteArray(4 * 1024)
                                var got = 0
                                try {
                                    while (got < buf.size) {
                                        val n = buffered.read(buf, got, buf.size - got)
                                        if (n <= 0) break
                                        got += n
                                    }
                                } catch (_: IOException) {
                                    // Return whatever error bytes arrived before timeout/reset.
                                }
                                String(buf, 0, got, StandardCharsets.UTF_8)
                            }
                        }
                    throw HandshakeRejectedException(
                        statusCode = statusCode,
                        responseBody = errBody,
                        message = "WebSocket upgrade rejected: HTTP $statusCode ($statusLine)",
                    )
                }
                if (acceptHeader != expectedAccept) {
                    throw IOException(
                        "Sec-WebSocket-Accept mismatch: expected $expectedAccept, got $acceptHeader"
                    )
                }

                // Clear handshake read timeout so idle interactive shell stays open indefinitely.
                socket.soTimeout = 0

                val ws = Rfc6455WebSocket(socket, buffered, out, listener, maxFrameSize)
                ws.startReaderLoop(threadName)
                return ws
            } catch (e: Throwable) {
                try {
                    socket.close()
                } catch (_: IOException) {}
                throw e
            }
        }

        private fun connectTcpWithFallback(
            host: String,
            port: Int,
            connectTimeoutMs: Int,
            protectSocket: ((Socket) -> Unit)?,
            resolveHost: (String) -> Array<InetAddress>,
        ): Socket {
            val addrs = resolveHost(host)
            if (addrs.isEmpty()) {
                throw IOException("No addresses resolved for $host")
            }
            val perAddrTimeout =
                if (addrs.size > 1) minOf(connectTimeoutMs, 4_000) else connectTimeoutMs
            var lastErr: IOException? = null
            for (addr in addrs) {
                val sock = Socket()
                try {
                    protectSocket?.invoke(sock)
                    sock.connect(InetSocketAddress(addr, port), perAddrTimeout)
                    return sock
                } catch (e: IOException) {
                    lastErr = e
                    try {
                        sock.close()
                    } catch (_: IOException) {}
                }
            }
            throw lastErr ?: IOException("Failed to connect to $host:$port")
        }

        private fun readHttpResponseHeaders(input: InputStream): String {
            val buf = ByteArrayOutputStream(512)
            var matched = 0
            while (buf.size() < 16 * 1024) {
                val b = input.read()
                if (b < 0) throw EOFException("EOF during WebSocket handshake")
                buf.write(b)
                matched =
                    when {
                        matched == 0 && b == '\r'.code -> 1
                        matched == 1 && b == '\n'.code -> 2
                        matched == 2 && b == '\r'.code -> 3
                        matched == 3 && b == '\n'.code -> 4
                        b == '\r'.code -> 1
                        else -> 0
                    }
                if (matched == 4) {
                    val bytes = buf.toByteArray()
                    return String(bytes, 0, bytes.size - 4, StandardCharsets.US_ASCII)
                }
            }
            throw IOException("WebSocket handshake headers too large")
        }

        private fun parseStatusCode(statusLine: String): Int {
            val parts = statusLine.trim().split(Regex("\\s+"))
            if (parts.size < 2) throw IOException("Malformed HTTP status line: $statusLine")
            return parts[1].toIntOrNull()
                ?: throw IOException("Invalid HTTP status code: ${parts[1]}")
        }

        private fun readExactOrEof(input: InputStream, dst: ByteArray): Boolean {
            var offset = 0
            while (offset < dst.size) {
                val n = input.read(dst, offset, dst.size - offset)
                if (n < 0) {
                    if (offset == 0) return false
                    throw EOFException("Unexpected EOF inside WebSocket frame")
                }
                offset += n
            }
            return true
        }

        private fun readExact(input: InputStream, dst: ByteArray) {
            if (!readExactOrEof(input, dst)) {
                throw EOFException("Unexpected EOF inside WebSocket frame")
            }
        }
    }
}
