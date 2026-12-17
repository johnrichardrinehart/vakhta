package dev.johnrinehart.vakhta.core

/**
 * Binary wire protocol shared between Android's [VakhtaAudioBridge] and the glibc
 * `libpulse-simple.so.0` shim (`libvakhta_glibc_pulse.so`).
 *
 * Open request (16 bytes, little-endian):
 * - `[0..4]` magic `"VKPA"`
 * - `[4]` protocol version (`1`)
 * - `[5]` direction (`1 = PLAYBACK`, `2 = RECORD`)
 * - `[6]` PulseAudio sample format (`0 = U8`, `3 = S16LE`, `5 = FLOAT32LE`)
 * - `[7]` channels (`1` or `2`)
 * - `[8..12]` sample rate in Hz (`8000..192000`, LE uint32)
 * - `[12..16]` buffer hint in bytes (`0` = default, LE uint32)
 *
 * Open response (4 bytes):
 * - `[0]` status (`0 = PA_OK`, non-zero = `pa_error_code_t`)
 * - `[1..4]` reserved (`0`)
 */
object AudioBridgeProtocol {
    const val HEADER_BYTES = 16
    const val RESPONSE_BYTES = 4
    const val VERSION = 1

    const val DIR_PLAYBACK = 1
    const val DIR_RECORD = 2

    const val FMT_U8 = 0
    const val FMT_S16LE = 3
    const val FMT_FLOAT32LE = 5

    const val PA_OK = 0
    const val PA_ERR_ACCESS = 1
    const val PA_ERR_INVALID = 3
    const val PA_ERR_PROTOCOL = 7
    const val PA_ERR_INTERNAL = 10
    const val PA_ERR_NOTSUPPORTED = 19

    const val MIN_SAMPLE_RATE = 8_000
    const val MAX_SAMPLE_RATE = 192_000

    data class OpenRequest(
        val direction: Int,
        val format: Int,
        val channels: Int,
        val sampleRate: Int,
        val bufferHintBytes: Int,
    ) {
        val bytesPerSample: Int
            get() =
                when (format) {
                    FMT_U8 -> 1
                    FMT_S16LE -> 2
                    FMT_FLOAT32LE -> 4
                    else -> 0
                }

        val frameSizeBytes: Int
            get() = bytesPerSample * channels
    }

    sealed class ParseResult {
        data class Ok(val request: OpenRequest) : ParseResult()

        data class Error(val paErrorCode: Int, val reason: String) : ParseResult()
    }

    fun encodeOpenRequest(req: OpenRequest): ByteArray {
        val out = ByteArray(HEADER_BYTES)
        out[0] = 'V'.code.toByte()
        out[1] = 'K'.code.toByte()
        out[2] = 'P'.code.toByte()
        out[3] = 'A'.code.toByte()
        out[4] = VERSION.toByte()
        out[5] = req.direction.toByte()
        out[6] = req.format.toByte()
        out[7] = req.channels.toByte()
        putLe32(out, 8, req.sampleRate)
        putLe32(out, 12, req.bufferHintBytes)
        return out
    }

    fun parseOpenRequest(bytes: ByteArray): ParseResult {
        if (bytes.size < HEADER_BYTES) {
            return ParseResult.Error(PA_ERR_PROTOCOL, "short audio header (${bytes.size} bytes)")
        }
        if (
            bytes[0] != 'V'.code.toByte() ||
                bytes[1] != 'K'.code.toByte() ||
                bytes[2] != 'P'.code.toByte() ||
                bytes[3] != 'A'.code.toByte()
        ) {
            return ParseResult.Error(PA_ERR_PROTOCOL, "invalid audio header magic")
        }
        val version = bytes[4].toInt() and 0xff
        if (version != VERSION) {
            return ParseResult.Error(PA_ERR_PROTOCOL, "unsupported protocol version $version")
        }
        val direction = bytes[5].toInt() and 0xff
        if (direction != DIR_PLAYBACK && direction != DIR_RECORD) {
            return ParseResult.Error(PA_ERR_INVALID, "invalid direction $direction")
        }
        val format = bytes[6].toInt() and 0xff
        if (format != FMT_U8 && format != FMT_S16LE && format != FMT_FLOAT32LE) {
            return ParseResult.Error(PA_ERR_NOTSUPPORTED, "unsupported sample format $format")
        }
        val channels = bytes[7].toInt() and 0xff
        if (channels !in 1..2) {
            return ParseResult.Error(PA_ERR_INVALID, "unsupported channel count $channels")
        }
        val rate = getLe32(bytes, 8)
        if (rate < MIN_SAMPLE_RATE || rate > MAX_SAMPLE_RATE) {
            return ParseResult.Error(PA_ERR_INVALID, "unsupported sample rate $rate")
        }
        val hintRaw = getLe32(bytes, 12)
        val bufferHint = if (hintRaw < 0) 0 else hintRaw
        return ParseResult.Ok(
            OpenRequest(
                direction = direction,
                format = format,
                channels = channels,
                sampleRate = rate,
                bufferHintBytes = bufferHint,
            )
        )
    }

    fun encodeOpenResponse(statusCode: Int): ByteArray =
        byteArrayOf((statusCode and 0xff).toByte(), 0, 0, 0)

    /**
     * Converts little-endian 32-bit IEEE float PCM bytes into little-endian signed 16-bit PCM bytes
     * (clamped to `[-1.0, 1.0]`). Used when an Android audio device requires a 16-bit fallback.
     */
    fun float32LeToPcm16Le(src: ByteArray, length: Int, dst: ByteArray): Int {
        val sampleCount = length / 4
        var si = 0
        var di = 0
        for (i in 0 until sampleCount) {
            val bits = getLe32(src, si)
            var f = Float.fromBits(bits)
            if (!f.isFinite()) f = 0f
            val clamped = f.coerceIn(-1.0f, 1.0f)
            val s16 = (clamped * 32767.0f).toInt().coerceIn(-32768, 32767)
            dst[di] = (s16 and 0xff).toByte()
            dst[di + 1] = ((s16 ushr 8) and 0xff).toByte()
            si += 4
            di += 2
        }
        return di
    }

    /**
     * Converts little-endian signed 16-bit PCM bytes into little-endian 32-bit IEEE float PCM bytes
     * in `[-1.0, 1.0]`. Used when an Android microphone requires a 16-bit fallback.
     */
    fun pcm16LeToFloat32Le(src: ByteArray, length: Int, dst: ByteArray): Int {
        val sampleCount = length / 2
        var si = 0
        var di = 0
        for (i in 0 until sampleCount) {
            val lo = src[si].toInt() and 0xff
            val hi = src[si + 1].toInt()
            val s16 = (hi shl 8) or lo
            val f = (s16 / 32768.0f).coerceIn(-1.0f, 1.0f)
            putLe32(dst, di, f.toRawBits())
            si += 2
            di += 4
        }
        return di
    }

    private fun getLe32(buf: ByteArray, off: Int): Int =
        (buf[off].toInt() and 0xff) or
            ((buf[off + 1].toInt() and 0xff) shl 8) or
            ((buf[off + 2].toInt() and 0xff) shl 16) or
            ((buf[off + 3].toInt() and 0xff) shl 24)

    private fun putLe32(buf: ByteArray, off: Int, v: Int) {
        buf[off] = (v and 0xff).toByte()
        buf[off + 1] = ((v ushr 8) and 0xff).toByte()
        buf[off + 2] = ((v ushr 16) and 0xff).toByte()
        buf[off + 3] = ((v ushr 24) and 0xff).toByte()
    }
}
