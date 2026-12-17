package dev.johnrinehart.vakhta

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.media.audiofx.NoiseSuppressor
import android.util.Log
import dev.johnrinehart.vakhta.core.AudioBridgeProtocol
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Local Unix-domain-socket audio bridge exposing Android speaker ([AudioTrack]) and microphone
 * ([AudioRecord]) streams to glibc child processes (such as `omp`) via `libvakhta_glibc_pulse.so`.
 */
class VakhtaAudioBridge(
    private val appContext: Context,
    private val requestMicPermission: () -> Boolean,
) {
    private val running = AtomicBoolean(false)
    @Volatile private var serverFd: Int = -1
    @Volatile private var socketPath: String? = null
    private var acceptThread: Thread? = null
    private val activeClientFds = CopyOnWriteArraySet<Int>()
    private val pendingMicLatch = AtomicReference<CountDownLatch?>(null)

    fun start(sockPath: String): Boolean {
        stop()
        val sockFile = File(sockPath)
        sockFile.parentFile?.mkdirs()
        val fd = NativePty.bindUnixServer(sockPath)
        if (fd < 0) {
            Log.w(TAG, "Failed to bind audio bridge socket at $sockPath")
            return false
        }
        serverFd = fd
        socketPath = sockPath
        running.set(true)

        val thread =
            Thread(
                {
                    Log.i(TAG, "Audio bridge listening on $sockPath")
                    try {
                        while (running.get() && serverFd == fd) {
                            val clientFd = NativePty.acceptUnixClient(fd)
                            if (clientFd < 0) {
                                if (!running.get()) break
                                continue
                            }
                            activeClientFds.add(clientFd)
                            val worker =
                                Thread(
                                    { handleClient(clientFd) },
                                    "vakhta-audio-stream-$clientFd",
                                )
                            worker.isDaemon = true
                            worker.start()
                        }
                    } catch (e: Throwable) {
                        if (running.get()) {
                            Log.w(TAG, "Audio bridge accept loop failed: ${e.message}")
                        }
                    }
                },
                "vakhta-audio-accept",
            )
        thread.isDaemon = true
        acceptThread = thread
        thread.start()
        return true
    }

    fun onMicPermissionResult() {
        pendingMicLatch.getAndSet(null)?.countDown()
    }

    fun stop() {
        running.set(false)
        pendingMicLatch.getAndSet(null)?.countDown()
        val fd = serverFd
        serverFd = -1
        if (fd >= 0) {
            NativePty.shutdownFd(fd)
            NativePty.closeFd(fd)
        }
        for (cfd in activeClientFds) {
            NativePty.shutdownFd(cfd)
            NativePty.closeFd(cfd)
        }
        activeClientFds.clear()
        acceptThread?.interrupt()
        acceptThread = null
        val path = socketPath
        socketPath = null
        if (path != null) {
            try {
                File(path).delete()
            } catch (_: Throwable) {}
        }
    }

    private fun handleClient(clientFd: Int) {
        try {
            val header = ByteArray(AudioBridgeProtocol.HEADER_BYTES)
            if (!readExact(clientFd, header, header.size)) {
                return
            }
            val parsed = AudioBridgeProtocol.parseOpenRequest(header)
            if (parsed is AudioBridgeProtocol.ParseResult.Error) {
                Log.w(TAG, "Rejected audio stream: ${parsed.reason}")
                writeResponse(clientFd, parsed.paErrorCode)
                return
            }
            val req = (parsed as AudioBridgeProtocol.ParseResult.Ok).request
            when (req.direction) {
                AudioBridgeProtocol.DIR_PLAYBACK -> servePlayback(clientFd, req)
                AudioBridgeProtocol.DIR_RECORD -> serveCapture(clientFd, req)
                else -> writeResponse(clientFd, AudioBridgeProtocol.PA_ERR_INVALID)
            }
        } catch (e: Throwable) {
            if (running.get()) {
                Log.w(TAG, "Audio stream $clientFd failed: ${e.message}")
            }
        } finally {
            activeClientFds.remove(clientFd)
            NativePty.closeFd(clientFd)
        }
    }

    private fun servePlayback(clientFd: Int, req: AudioBridgeProtocol.OpenRequest) {
        val channelMask =
            if (req.channels == 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        val (track, useFloatFallback) =
            createAudioTrack(req, channelMask)
                ?: run {
                    Log.w(TAG, "Unable to initialize AudioTrack for $req")
                    writeResponse(clientFd, AudioBridgeProtocol.PA_ERR_INTERNAL)
                    return
                }

        val frameSize = req.frameSizeBytes
        val trackFrameBytes = if (useFloatFallback) 2 * req.channels else frameSize
        var totalFramesWritten = 0L
        try {
            if (!writeResponse(clientFd, AudioBridgeProtocol.PA_OK)) return
            track.play()

            val chunkBytes = alignDown(4096, frameSize).coerceAtLeast(frameSize)
            val wireBuf = ByteArray(chunkBytes)
            val fallbackPcm16 = if (useFloatFallback) ByteArray(chunkBytes / 2) else null
            val directBuf =
                ByteBuffer.allocateDirect(if (useFloatFallback) chunkBytes / 2 else chunkBytes)
                    .order(ByteOrder.LITTLE_ENDIAN)

            var carry = 0
            while (running.get()) {
                val n = NativePty.readFd(clientFd, wireBuf, carry, wireBuf.size - carry)
                if (n <= 0) break
                val total = carry + n
                val aligned = alignDown(total, frameSize)
                if (aligned > 0) {
                    val outBytes: ByteArray
                    val outLen: Int
                    if (useFloatFallback && fallbackPcm16 != null) {
                        outBytes = fallbackPcm16
                        outLen =
                            AudioBridgeProtocol.float32LeToPcm16Le(wireBuf, aligned, fallbackPcm16)
                    } else {
                        outBytes = wireBuf
                        outLen = aligned
                    }
                    var written = 0
                    while (written < outLen && running.get()) {
                        val step = outLen - written
                        directBuf.clear()
                        directBuf.put(outBytes, written, step)
                        directBuf.flip()
                        val res = track.write(directBuf, step, AudioTrack.WRITE_BLOCKING)
                        if (res <= 0) {
                            Log.w(TAG, "AudioTrack.write returned $res")
                            return
                        }
                        written += res
                        totalFramesWritten += res / trackFrameBytes
                    }
                }
                carry = total - aligned
                if (carry > 0) {
                    System.arraycopy(wireBuf, aligned, wireBuf, 0, carry)
                }
            }
        } finally {
            try {
                if (track.playState == AudioTrack.PLAYSTATE_PLAYING) {
                    track.stop()
                    // Drain queued samples in the hardware buffer on normal EOF before release().
                    if (running.get() && totalFramesWritten > 0L) {
                        val deadlineMs = System.currentTimeMillis() + 1_500L
                        while (running.get() && System.currentTimeMillis() < deadlineMs) {
                            val head = track.playbackHeadPosition.toLong() and 0xffffffffL
                            if (head >= totalFramesWritten) break
                            try {
                                Thread.sleep(15L)
                            } catch (_: InterruptedException) {
                                break
                            }
                        }
                    }
                }
            } catch (_: Throwable) {}
            try {
                track.release()
            } catch (_: Throwable) {}
        }
    }

    private fun serveCapture(clientFd: Int, req: AudioBridgeProtocol.OpenRequest) {
        if (!ensureMicPermission()) {
            Log.w(TAG, "RECORD_AUDIO permission denied for microphone capture")
            writeResponse(clientFd, AudioBridgeProtocol.PA_ERR_ACCESS)
            return
        }

        val channelMask =
            if (req.channels == 1) AudioFormat.CHANNEL_IN_MONO else AudioFormat.CHANNEL_IN_STEREO
        val (record, useFloatFallback) =
            createAudioRecord(req, channelMask)
                ?: run {
                    Log.w(TAG, "Unable to initialize AudioRecord for $req")
                    writeResponse(clientFd, AudioBridgeProtocol.PA_ERR_INTERNAL)
                    return
                }

        var aec: AcousticEchoCanceler? = null
        var ns: NoiseSuppressor? = null
        try {
            if (AcousticEchoCanceler.isAvailable()) {
                aec =
                    try {
                        AcousticEchoCanceler.create(record.audioSessionId)?.apply { enabled = true }
                    } catch (_: Throwable) {
                        null
                    }
            }
            if (NoiseSuppressor.isAvailable()) {
                ns =
                    try {
                        NoiseSuppressor.create(record.audioSessionId)?.apply { enabled = true }
                    } catch (_: Throwable) {
                        null
                    }
            }

            if (!writeResponse(clientFd, AudioBridgeProtocol.PA_OK)) return
            record.startRecording()

            // ~20 ms chunks keep voice latency responsive while avoiding excessive syscalls.
            val recordFrameBytes = if (useFloatFallback) 2 * req.channels else req.frameSizeBytes
            val targetRecordBytes =
                alignDown(
                        ((req.sampleRate / 50) * recordFrameBytes).coerceIn(512, 4096),
                        recordFrameBytes,
                    )
                    .coerceAtLeast(recordFrameBytes)
            val directBuf =
                ByteBuffer.allocateDirect(targetRecordBytes).order(ByteOrder.LITTLE_ENDIAN)
            val rawRead = ByteArray(targetRecordBytes)
            val floatOut = if (useFloatFallback) ByteArray(targetRecordBytes * 2) else null

            while (running.get()) {
                directBuf.clear()
                val n = record.read(directBuf, targetRecordBytes, AudioRecord.READ_BLOCKING)
                if (n <= 0) {
                    if (n < 0) Log.w(TAG, "AudioRecord.read returned $n")
                    break
                }
                val aligned = alignDown(n, recordFrameBytes)
                if (aligned <= 0) continue
                directBuf.rewind()
                directBuf.get(rawRead, 0, aligned)

                val sendBuf: ByteArray
                val sendLen: Int
                if (useFloatFallback && floatOut != null) {
                    sendBuf = floatOut
                    sendLen = AudioBridgeProtocol.pcm16LeToFloat32Le(rawRead, aligned, floatOut)
                } else {
                    sendBuf = rawRead
                    sendLen = aligned
                }
                if (NativePty.writeSocketFd(clientFd, sendBuf, 0, sendLen) != sendLen) {
                    break
                }
            }
        } finally {
            try {
                ns?.release()
            } catch (_: Throwable) {}
            try {
                aec?.release()
            } catch (_: Throwable) {}
            try {
                if (record.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                    record.stop()
                }
            } catch (_: Throwable) {}
            try {
                record.release()
            } catch (_: Throwable) {}
        }
    }

    private fun createAudioTrack(
        req: AudioBridgeProtocol.OpenRequest,
        channelMask: Int,
    ): Pair<AudioTrack, Boolean>? {
        val preferredEncoding = toAndroidEncoding(req.format)
        buildTrack(req.sampleRate, channelMask, preferredEncoding, req.bufferHintBytes)?.let {
            return it to false
        }
        if (req.format == AudioBridgeProtocol.FMT_FLOAT32LE) {
            buildTrack(
                    req.sampleRate,
                    channelMask,
                    AudioFormat.ENCODING_PCM_16BIT,
                    req.bufferHintBytes / 2,
                )
                ?.let {
                    return it to true
                }
        }
        return null
    }

    private fun buildTrack(
        sampleRate: Int,
        channelMask: Int,
        encoding: Int,
        hintBytes: Int,
    ): AudioTrack? {
        val minBuf = AudioTrack.getMinBufferSize(sampleRate, channelMask, encoding)
        if (minBuf <= 0) return null
        val bufBytes = maxOf(minBuf * 2, hintBytes.coerceIn(minBuf, 262_144))
        val attrs =
            AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build()
        val fmt =
            AudioFormat.Builder()
                .setSampleRate(sampleRate)
                .setChannelMask(channelMask)
                .setEncoding(encoding)
                .build()
        return try {
            val track =
                AudioTrack.Builder()
                    .setAudioAttributes(attrs)
                    .setAudioFormat(fmt)
                    .setBufferSizeInBytes(bufBytes)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
                    .build()
            if (track.state == AudioTrack.STATE_INITIALIZED) {
                track
            } else {
                track.release()
                null
            }
        } catch (e: Throwable) {
            Log.w(TAG, "AudioTrack init failed (enc=$encoding rate=$sampleRate): ${e.message}")
            null
        }
    }

    private fun createAudioRecord(
        req: AudioBridgeProtocol.OpenRequest,
        channelMask: Int,
    ): Pair<AudioRecord, Boolean>? {
        val preferredEncoding = toAndroidEncoding(req.format)
        buildRecord(req.sampleRate, channelMask, preferredEncoding, req.bufferHintBytes)?.let {
            return it to false
        }
        if (req.format == AudioBridgeProtocol.FMT_FLOAT32LE) {
            buildRecord(
                    req.sampleRate,
                    channelMask,
                    AudioFormat.ENCODING_PCM_16BIT,
                    req.bufferHintBytes / 2,
                )
                ?.let {
                    return it to true
                }
        }
        return null
    }

    private fun buildRecord(
        sampleRate: Int,
        channelMask: Int,
        encoding: Int,
        hintBytes: Int,
    ): AudioRecord? {
        val minBuf = AudioRecord.getMinBufferSize(sampleRate, channelMask, encoding)
        if (minBuf <= 0) return null
        val bufBytes = maxOf(minBuf * 2, hintBytes.coerceIn(minBuf, 131_072))
        val fmt =
            AudioFormat.Builder()
                .setSampleRate(sampleRate)
                .setChannelMask(channelMask)
                .setEncoding(encoding)
                .build()
        val sources =
            intArrayOf(
                MediaRecorder.AudioSource.VOICE_RECOGNITION,
                MediaRecorder.AudioSource.MIC,
            )
        for (source in sources) {
            try {
                val rec =
                    AudioRecord.Builder()
                        .setAudioSource(source)
                        .setAudioFormat(fmt)
                        .setBufferSizeInBytes(bufBytes)
                        .build()
                if (rec.state == AudioRecord.STATE_INITIALIZED) {
                    return rec
                }
                rec.release()
            } catch (e: Throwable) {
                Log.w(
                    TAG,
                    "AudioRecord init failed (src=$source enc=$encoding rate=$sampleRate): ${e.message}",
                )
            }
        }
        return null
    }

    private fun ensureMicPermission(): Boolean {
        if (hasMicPermission()) return true
        val latch = CountDownLatch(1)
        pendingMicLatch.set(latch)
        val prompted =
            try {
                requestMicPermission()
            } catch (_: Throwable) {
                false
            }
        if (!prompted) {
            pendingMicLatch.compareAndSet(latch, null)
            return hasMicPermission()
        }
        try {
            latch.await(MIC_PERMISSION_WAIT_SECS, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {} finally {
            pendingMicLatch.compareAndSet(latch, null)
        }
        return hasMicPermission()
    }

    private fun hasMicPermission(): Boolean =
        appContext.checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED

    private fun toAndroidEncoding(paFormat: Int): Int =
        when (paFormat) {
            AudioBridgeProtocol.FMT_U8 -> AudioFormat.ENCODING_PCM_8BIT
            AudioBridgeProtocol.FMT_S16LE -> AudioFormat.ENCODING_PCM_16BIT
            AudioBridgeProtocol.FMT_FLOAT32LE -> AudioFormat.ENCODING_PCM_FLOAT
            else -> AudioFormat.ENCODING_PCM_16BIT
        }

    private fun readExact(fd: Int, buf: ByteArray, len: Int): Boolean {
        var got = 0
        while (got < len && running.get()) {
            val n = NativePty.readFd(fd, buf, got, len - got)
            if (n <= 0) return false
            got += n
        }
        return got == len
    }

    private fun writeResponse(fd: Int, statusCode: Int): Boolean {
        val resp = AudioBridgeProtocol.encodeOpenResponse(statusCode)
        return NativePty.writeSocketFd(fd, resp, 0, resp.size) == resp.size
    }

    private fun alignDown(value: Int, alignment: Int): Int =
        if (alignment <= 1) value else (value / alignment) * alignment

    companion object {
        private const val TAG = "VakhtaAudioBridge"
        private const val MIC_PERMISSION_WAIT_SECS = 30L
    }
}
