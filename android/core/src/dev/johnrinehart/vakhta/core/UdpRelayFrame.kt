package dev.johnrinehart.vakhta.core

/**
 * 6-byte vakhta-relay outer wire framing for blind WebSocket-to-UDP forwarding: `[4-byte
 * IPv4][2-byte big-endian UDP port][opaque UDP payload]`. Matches `tabnet/wasm/frame.go` and
 * `crates/vakhta-relay/src/relay.rs`.
 */
object UdpRelayFrame {
    const val HEADER_LEN = 6
    const val MAX_UDP_PAYLOAD = 65_507

    data class Decoded(
        val ipv4: String,
        val port: Int,
        val payload: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Decoded) return false
            return ipv4 == other.ipv4 && port == other.port && payload.contentEquals(other.payload)
        }

        override fun hashCode(): Int {
            var res = ipv4.hashCode()
            res = 31 * res + port
            res = 31 * res + payload.contentHashCode()
            return res
        }
    }

    fun encodeHeader(ipv4: String, port: Int): ByteArray {
        require(port in 1..65535) { "destination UDP port must be in 1..65535" }
        val octets = parseIpv4(ipv4)
        val header = ByteArray(HEADER_LEN)
        System.arraycopy(octets, 0, header, 0, 4)
        header[4] = ((port ushr 8) and 0xFF).toByte()
        header[5] = (port and 0xFF).toByte()
        return header
    }

    fun encodeWithHeader(
        header: ByteArray,
        payload: ByteArray,
        payloadLen: Int = payload.size,
    ): ByteArray {
        require(header.size == HEADER_LEN) { "header must be $HEADER_LEN bytes" }
        require(payloadLen in 0..payload.size) { "invalid payload length $payloadLen" }
        require(payloadLen <= MAX_UDP_PAYLOAD) { "UDP payload exceeds $MAX_UDP_PAYLOAD bytes" }
        val out = ByteArray(HEADER_LEN + payloadLen)
        System.arraycopy(header, 0, out, 0, HEADER_LEN)
        System.arraycopy(payload, 0, out, HEADER_LEN, payloadLen)
        return out
    }

    fun encode(ipv4: String, port: Int, payload: ByteArray): ByteArray =
        encodeWithHeader(encodeHeader(ipv4, port), payload, payload.size)

    fun decode(frame: ByteArray): Decoded {
        require(frame.size >= HEADER_LEN) {
            "frame shorter than $HEADER_LEN-byte header (${frame.size} bytes)"
        }
        val port = ((frame[4].toInt() and 0xFF) shl 8) or (frame[5].toInt() and 0xFF)
        require(port != 0) { "destination UDP port cannot be 0" }
        val payloadLen = frame.size - HEADER_LEN
        require(payloadLen <= MAX_UDP_PAYLOAD) { "UDP payload exceeds $MAX_UDP_PAYLOAD bytes" }
        val ip =
            "${frame[0].toInt() and 0xFF}.${frame[1].toInt() and 0xFF}." +
                "${frame[2].toInt() and 0xFF}.${frame[3].toInt() and 0xFF}"
        val payload = frame.copyOfRange(HEADER_LEN, frame.size)
        return Decoded(ip, port, payload)
    }

    private fun parseIpv4(raw: String): ByteArray {
        val parts = raw.split('.')
        require(parts.size == 4) { "invalid IPv4 destination address: $raw" }
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            require(part.isNotEmpty() && part.all { it in '0'..'9' }) {
                "invalid IPv4 destination address: $raw"
            }
            if (part.length > 1 && part[0] == '0') {
                throw IllegalArgumentException("invalid IPv4 destination address: $raw")
            }
            val n = part.toIntOrNull() ?: throw IllegalArgumentException("invalid IPv4: $raw")
            require(n in 0..255) { "invalid IPv4 destination address: $raw" }
            out[i] = n.toByte()
        }
        return out
    }
}
