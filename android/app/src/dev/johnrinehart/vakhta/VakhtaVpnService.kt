package dev.johnrinehart.vakhta

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import dev.johnrinehart.vakhta.core.Rfc6455WebSocket
import dev.johnrinehart.vakhta.core.TabnetUrls
import dev.johnrinehart.vakhta.core.UdpRelayFrame
import java.io.File
import java.io.RandomAccessFile
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android VpnService bringing up the dedicated `vakhta` Nebula VPN (`10.78.0.0/16`) using an
 * ephemeral certificate minted by `vakhtad`. Spawns the static ARM64 `libvakhta_nebula.so` binary
 * bound directly to Android's TUN fd, and runs an optional loopback `/ws/udp` bridge so Nebula
 * succeeds even when direct UDP 4243 is firewalled. If Nebula exits or Android revokes the VPN, the
 * service removes the TUN so traffic does not stall in it, and tells [SessionController].
 */
class VakhtaVpnService : VpnService() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val stateLock = Any()
    private var tunPfd: ParcelFileDescriptor? = null
    private var nebulaPid: Int = -1
    // Incremented by teardown() so the reaper of a stopped Nebula process stays silent.
    @Volatile private var tunnelGen: Long = 0L
    private val relayRunning = AtomicBoolean(false)
    @Volatile private var relayWs: Rfc6455WebSocket? = null
    private var relayConnectorThread: Thread? = null
    private var localUdp: DatagramSocket? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                teardown()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val overlayCidr = intent.getStringExtra(EXTRA_OVERLAY_CIDR).orEmpty()
                val networkCidr = intent.getStringExtra(EXTRA_NETWORK_CIDR) ?: "10.78.0.0/16"
                val configYaml = intent.getStringExtra(EXTRA_CONFIG_YAML).orEmpty()
                val lighthouseIp = intent.getStringExtra(EXTRA_LIGHTHOUSE_IP) ?: "10.78.0.1"
                val lighthouseEndpoint = intent.getStringExtra(EXTRA_LIGHTHOUSE_ENDPOINT).orEmpty()
                val serverUrl = intent.getStringExtra(EXTRA_SERVER_URL)
                val relayTicket = intent.getStringExtra(EXTRA_RELAY_TICKET)
                startNebulaTunnel(
                    overlayCidr = overlayCidr,
                    networkCidr = networkCidr,
                    configYaml = configYaml,
                    lighthouseIp = lighthouseIp,
                    lighthouseEndpoint = lighthouseEndpoint,
                    serverUrl = serverUrl,
                    relayTicket = relayTicket,
                )
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        val wasActive = teardown()
        if (wasActive) {
            reportStopped(
                "Android revoked the VPN. Another VPN app started, or the VPN was disconnected in Settings."
            )
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        teardown()
        super.onDestroy()
    }

    private fun startNebulaTunnel(
        overlayCidr: String,
        networkCidr: String,
        configYaml: String,
        lighthouseIp: String,
        lighthouseEndpoint: String,
        serverUrl: String?,
        relayTicket: String?,
    ) {
        teardown()
        val (addrIp, addrPrefix) =
            parseCidr(overlayCidr) ?: return failStart("invalid overlay CIDR '$overlayCidr'")
        val (routeIp, routePrefix) = parseCidr(networkCidr) ?: ("10.78.0.0" to 16)

        val nebulaExe = File(applicationInfo.nativeLibraryDir, "libvakhta_nebula.so")
        if (!nebulaExe.exists()) return failStart("${nebulaExe.name} is missing from the APK")

        val pfd =
            try {
                Builder()
                    .setSession("vakhta-vpn")
                    .setMtu(1300)
                    .addAddress(addrIp, addrPrefix)
                    .addRoute(routeIp, routePrefix)
                    // Keep split-tunnel IPv6 usable on carrier networks (DNS64/464XLAT) instead of
                    // installing ::/0 unreachable.
                    .allowFamily(OsConstants.AF_INET6)
                    .allowBypass()
                    .establish()
            } catch (e: Throwable) {
                return failStart(
                    "VpnService.establish() failed: ${e.message ?: e.javaClass.simpleName}"
                )
            } ?: return failStart("VpnService.establish() failed: the app has no VPN consent")
        val gen =
            synchronized(stateLock) {
                tunPfd = pfd
                tunnelGen
            }

        var effectiveYaml = configYaml
        if (
            !serverUrl.isNullOrBlank() &&
                !relayTicket.isNullOrBlank() &&
                lighthouseEndpoint.isNotBlank()
        ) {
            val localPort = startLocalWsUdpBridge(gen, serverUrl, relayTicket, lighthouseEndpoint)
            if (localPort > 0) {
                effectiveYaml =
                    effectiveYaml.replace(
                        "\"$lighthouseIp\": [\"$lighthouseEndpoint\"]",
                        "\"$lighthouseIp\": [\"$lighthouseEndpoint\", \"127.0.0.1:$localPort\"]",
                    )
            }
        }

        val runDir = File(filesDir, "vakhta-linux/run")
        runDir.mkdirs()
        val cfgFile = File(runDir, "nebula.yml")
        cfgFile.writeText(effectiveYaml, StandardCharsets.UTF_8)
        cfgFile.setReadable(false, false)
        cfgFile.setReadable(true, true)
        val logFile = File(runDir, "nebula.log")

        val fd = pfd.fd
        val pid =
            NativePty.spawnWithInheritedFd(
                exePath = nebulaExe.absolutePath,
                argv = arrayOf("nebula", "-config", cfgFile.absolutePath, "-tun-fd", fd.toString()),
                envp = arrayOf("HOME=${filesDir.absolutePath}"),
                inheritFd = fd,
                logPath = logFile.absolutePath,
            )
        if (pid <= 0) return failStart("fork() for ${nebulaExe.name} failed")
        val stillCurrent =
            synchronized(stateLock) {
                if (gen != tunnelGen) {
                    false
                } else {
                    nebulaPid = pid
                    true
                }
            }
        if (!stillCurrent) {
            NativePty.killChild(pid, 15)
            Thread({ NativePty.waitChild(pid) }, "vakhta-nebula-reaper").apply {
                isDaemon = true
                start()
            }
            return
        }
        superviseNebula(pid, gen, logFile)
    }

    /** Reaps the Nebula process. An unexpected exit removes the TUN and reports the exit. */
    private fun superviseNebula(pid: Int, gen: Long, logFile: File) {
        Thread(
                {
                    val status = NativePty.waitChild(pid)
                    if (gen != tunnelGen) return@Thread
                    val detail = lastLogLine(logFile)
                    mainHandler.post {
                        val shouldReport =
                            synchronized(stateLock) {
                                if (gen != tunnelGen) {
                                    false
                                } else {
                                    nebulaPid = -1
                                    teardownLocked()
                                    true
                                }
                            }
                        if (!shouldReport) return@post
                        stopSelf()
                        reportStopped("Nebula exited with status $status: $detail")
                    }
                },
                "vakhta-nebula-reaper",
            )
            .apply {
                isDaemon = true
                start()
            }
    }

    private fun failStart(reason: String) {
        teardown()
        stopSelf()
        reportStopped(reason)
    }

    private fun reportStopped(reason: String) {
        (application as? VakhtaApp)?.controller?.onVpnTunnelStopped(reason)
    }

    private fun lastLogLine(logFile: File): String =
        try {
            RandomAccessFile(logFile, "r").use { raf ->
                val len = raf.length()
                if (len <= 0L) {
                    null
                } else {
                    val toRead = minOf(len, 8192L).toInt()
                    raf.seek(len - toRead)
                    val buf = ByteArray(toRead)
                    raf.readFully(buf)
                    String(buf, StandardCharsets.UTF_8)
                        .lineSequence()
                        .map { it.trim() }
                        .lastOrNull { it.isNotEmpty() }
                }
            }
        } catch (_: Throwable) {
            null
        } ?: "no output in ${logFile.name}"

    private fun startLocalWsUdpBridge(
        gen: Long,
        serverUrl: String,
        relayTicket: String,
        lighthouseEndpoint: String,
    ): Int {
        val parts = lighthouseEndpoint.split(':')
        if (parts.size != 2) return -1
        val peerIp = parts[0]
        val peerPort = parts[1].toIntOrNull() ?: return -1
        val peerHeader =
            try {
                UdpRelayFrame.encodeHeader(peerIp, peerPort)
            } catch (_: Throwable) {
                return -1
            }
        // Android's InetAddress.getLoopbackAddress() returns IPv6 ::1, whereas Nebula connects to
        // IPv4 127.0.0.1:$localPort. Build IPv4 loopback directly without DNS lookup.
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val sock =
            try {
                DatagramSocket(0, loopback)
            } catch (_: Throwable) {
                return -1
            }
        synchronized(stateLock) {
            if (gen != tunnelGen) {
                try {
                    sock.close()
                } catch (_: Throwable) {}
                return -1
            }
            localUdp = sock
            relayRunning.set(true)
        }
        val nebulaPeerPort = AtomicInteger(0)
        val preConnectLock = Any()
        val preConnectQueue = ArrayDeque<ByteArray>(MAX_PRECONNECT_PACKETS)

        val connector =
            Thread(
                {
                    var backoffMs = 500L
                    while (relayRunning.get() && gen == tunnelGen && !sock.isClosed) {
                        val closedLatch = CountDownLatch(1)
                        val wsListener =
                            object : Rfc6455WebSocket.Listener {
                                override fun onBinary(ws: Rfc6455WebSocket, bytes: ByteArray) {
                                    val decoded =
                                        try {
                                            UdpRelayFrame.decode(bytes)
                                        } catch (_: Throwable) {
                                            return
                                        }
                                    val dstPort = nebulaPeerPort.get()
                                    if (dstPort <= 0) return
                                    try {
                                        val pkt =
                                            DatagramPacket(
                                                decoded.payload,
                                                decoded.payload.size,
                                                loopback,
                                                dstPort,
                                            )
                                        sock.send(pkt)
                                    } catch (_: Throwable) {}
                                }

                                override fun onClosed(
                                    ws: Rfc6455WebSocket,
                                    code: Int,
                                    reason: String,
                                ) {
                                    Log.w(
                                        TAG,
                                        "UDP relay WebSocket closed: code=$code reason=$reason",
                                    )
                                    closedLatch.countDown()
                                }

                                override fun onError(ws: Rfc6455WebSocket, error: Throwable) {
                                    Log.w(TAG, "UDP relay WebSocket error: ${error.message}", error)
                                    closedLatch.countDown()
                                }
                            }

                        val connectedAt = System.nanoTime()
                        var ws: Rfc6455WebSocket? = null
                        try {
                            ws =
                                TabnetClient.connectBlindRelay(
                                    serverUrl = serverUrl,
                                    ticket = relayTicket,
                                    listener = wsListener,
                                    protectSocket = { rawSock -> protect(rawSock) },
                                )
                            val active =
                                synchronized(stateLock) {
                                    if (!relayRunning.get() || gen != tunnelGen) {
                                        false
                                    } else {
                                        relayWs = ws
                                        true
                                    }
                                }
                            if (!active) {
                                try {
                                    ws.close(1000, "vpn stopped")
                                } catch (_: Throwable) {}
                                return@Thread
                            }
                            val pendingFrames =
                                synchronized(preConnectLock) {
                                    if (preConnectQueue.isEmpty()) {
                                        emptyList()
                                    } else {
                                        ArrayList(preConnectQueue).also { preConnectQueue.clear() }
                                    }
                                }
                            for (frame in pendingFrames) {
                                if (!ws.isOpen) break
                                ws.sendBinary(frame)
                            }
                            Log.i(TAG, "UDP relay WebSocket connected for $peerIp:$peerPort")
                            closedLatch.await()
                        } catch (e: InterruptedException) {
                            break
                        } catch (e: Rfc6455WebSocket.HandshakeRejectedException) {
                            Log.w(
                                TAG,
                                "UDP relay WebSocket rejected: HTTP ${e.statusCode} ${e.message}",
                                e,
                            )
                            if (e.statusCode == 401 || e.statusCode == 403) {
                                if (relayRunning.get() && gen == tunnelGen) {
                                    val detail =
                                        TabnetUrls.parseErrorBody(e.responseBody, e.statusCode)
                                    reportStopped(
                                        "UDP relay rejected (HTTP ${e.statusCode}): $detail"
                                    )
                                }
                                break
                            }
                        } catch (e: Throwable) {
                            Log.w(
                                TAG,
                                "UDP relay WebSocket connect failed: ${e.message ?: e.javaClass.simpleName}",
                                e,
                            )
                        } finally {
                            synchronized(stateLock) {
                                if (relayWs === ws) {
                                    relayWs = null
                                }
                            }
                            try {
                                ws?.close(1000, "reconnecting")
                            } catch (_: Throwable) {}
                        }

                        if (!relayRunning.get() || gen != tunnelGen || sock.isClosed) break
                        val aliveNs = System.nanoTime() - connectedAt
                        backoffMs =
                            if (ws != null && aliveNs >= 5_000_000_000L) {
                                500L
                            } else {
                                (backoffMs * 2L).coerceAtMost(5_000L)
                            }
                        try {
                            Thread.sleep(backoffMs)
                        } catch (_: InterruptedException) {
                            break
                        }
                    }
                },
                "vakhta-android-udp-ws",
            )
        synchronized(stateLock) {
            if (gen != tunnelGen) {
                try {
                    sock.close()
                } catch (_: Throwable) {}
                return -1
            }
            relayConnectorThread = connector
        }
        connector.isDaemon = true
        connector.start()

        Thread(
                {
                    val buf = ByteArray(4096)
                    try {
                        while (relayRunning.get() && gen == tunnelGen && !sock.isClosed) {
                            val pkt = DatagramPacket(buf, buf.size)
                            sock.receive(pkt)
                            nebulaPeerPort.set(pkt.port)
                            val frame = UdpRelayFrame.encodeWithHeader(peerHeader, buf, pkt.length)
                            val ws = relayWs
                            if (ws != null && ws.isOpen) {
                                ws.sendBinary(frame)
                            } else {
                                synchronized(preConnectLock) {
                                    val curWs = relayWs
                                    if (curWs != null && curWs.isOpen) {
                                        curWs.sendBinary(frame)
                                    } else {
                                        if (preConnectQueue.size >= MAX_PRECONNECT_PACKETS) {
                                            preConnectQueue.removeFirst()
                                        }
                                        preConnectQueue.addLast(frame)
                                    }
                                }
                            }
                        }
                    } catch (_: Throwable) {}
                },
                "vakhta-android-udp-bridge",
            )
            .apply {
                isDaemon = true
                start()
            }

        return sock.localPort
    }

    private fun teardown(): Boolean = synchronized(stateLock) { teardownLocked() }

    private fun teardownLocked(): Boolean {
        val wasActive = tunPfd != null || nebulaPid > 1
        tunnelGen++
        relayRunning.set(false)
        val wsToClose = relayWs
        relayWs = null
        if (wsToClose != null) {
            Thread(
                    {
                        try {
                            wsToClose.close(1000, "vpn stopped")
                        } catch (_: Throwable) {}
                    },
                    "vakhta-ws-close",
                )
                .apply {
                    isDaemon = true
                    start()
                }
        }
        relayConnectorThread?.interrupt()
        relayConnectorThread = null
        try {
            localUdp?.close()
        } catch (_: Throwable) {}
        localUdp = null
        if (nebulaPid > 1) {
            NativePty.killChild(nebulaPid, 15)
            nebulaPid = -1
        }
        try {
            tunPfd?.close()
        } catch (_: Throwable) {}
        tunPfd = null
        return wasActive
    }

    private fun parseCidr(raw: String): Pair<String, Int>? {
        val slash = raw.indexOf('/')
        if (slash <= 0) return null
        val ip = raw.substring(0, slash).trim()
        val prefix = raw.substring(slash + 1).trim().toIntOrNull() ?: return null
        return ip to prefix
    }

    companion object {
        private const val TAG = "VakhtaVpnService"
        private const val MAX_PRECONNECT_PACKETS = 16
        const val ACTION_START = "dev.johnrinehart.vakhta.VPN_START"
        const val ACTION_STOP = "dev.johnrinehart.vakhta.VPN_STOP"
        const val EXTRA_OVERLAY_CIDR = "overlay_cidr"
        const val EXTRA_NETWORK_CIDR = "network_cidr"
        const val EXTRA_CONFIG_YAML = "config_yaml"
        const val EXTRA_LIGHTHOUSE_IP = "lighthouse_ip"
        const val EXTRA_LIGHTHOUSE_ENDPOINT = "lighthouse_endpoint"
        const val EXTRA_SERVER_URL = "server_url"
        const val EXTRA_RELAY_TICKET = "relay_ticket"

        fun start(
            context: Context,
            overlayCidr: String,
            networkCidr: String,
            configYaml: String,
            lighthouseIp: String,
            lighthouseEndpoint: String,
            serverUrl: String?,
            relayTicket: String?,
        ) {
            val intent =
                Intent(context, VakhtaVpnService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_OVERLAY_CIDR, overlayCidr)
                    putExtra(EXTRA_NETWORK_CIDR, networkCidr)
                    putExtra(EXTRA_CONFIG_YAML, configYaml)
                    putExtra(EXTRA_LIGHTHOUSE_IP, lighthouseIp)
                    putExtra(EXTRA_LIGHTHOUSE_ENDPOINT, lighthouseEndpoint)
                    putExtra(EXTRA_SERVER_URL, serverUrl)
                    putExtra(EXTRA_RELAY_TICKET, relayTicket)
                }
            context.startService(intent)
        }

        fun stop(context: Context) {
            try {
                context.stopService(Intent(context, VakhtaVpnService::class.java))
            } catch (_: Throwable) {}
        }
    }
}
