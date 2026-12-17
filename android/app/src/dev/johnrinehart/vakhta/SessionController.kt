package dev.johnrinehart.vakhta

import android.content.Context
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import dev.johnrinehart.vakhta.core.DeviceExchangeRequest
import dev.johnrinehart.vakhta.core.KnockConfig
import dev.johnrinehart.vakhta.core.KnockRequest
import dev.johnrinehart.vakhta.core.RelayTicketPayload
import dev.johnrinehart.vakhta.core.TabClientCredentials
import dev.johnrinehart.vakhta.core.TabRequestView
import dev.johnrinehart.vakhta.core.TabStatusEvent
import dev.johnrinehart.vakhta.core.TabnetUrls
import dev.johnrinehart.vakhta.core.TimeFormatting
import dev.johnrinehart.vakhta.core.Vt100Terminal
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors

enum class SessionPhase {
    ONBOARDING,
    WAITING_APPROVAL,
    ACTIVE_SHELL,
}

enum class ShellConnState {
    CONNECTING,
    LIVE,
    RECONNECTING,
    CLOSED,
}

data class SessionUiState(
    val phase: SessionPhase = SessionPhase.ONBOARDING,
    val serverUrl: String = TabnetUrls.DEFAULT_SERVER_URL,
    val doorbellRequired: Boolean = false,
    val hardwareEnrolled: Boolean = false,
    val hardwareDeviceLabel: String = "",
    val hardwareDefaultPermissions: Set<String> = emptySet(),
    val submitting: Boolean = false,
    val errorMessage: String? = null,
    // Waiting state
    val requestId: String = "",
    val sasCode: String = "",
    val waitingCountdownText: String = "",
    val enrollDeviceRequested: Boolean = false,
    val escalationRequested: Boolean = false,
    // Active shell state
    val ttlText: String = "",
    val grantedPermissions: List<String> = emptyList(),
    val grantedSessionIds: List<String>? = null,
    val partialGrantWarning: String? = null,
    val connState: ShellConnState = ShellConnState.CONNECTING,
    val connStatusText: String = "",
    val vpnConsentNeeded: Boolean = false,
    val appExitRequested: Boolean = false,
)

/**
 * Application-scoped controller owning the live knock SSE stream, hardware-key sign-in flow, local
 * ARM64 PTY shell lifecycle, Nebula VPN launch coordination, TTL countdown, and VT100 screen
 * buffer.
 */
class SessionController(
    private val appContext: Context,
    private val profileStore: ProfileStore = ProfileStore(appContext),
) {
    interface Listener {
        fun onStateChanged(state: SessionUiState)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val io = Executors.newCachedThreadPool()
    private val ptyWriter = Executors.newSingleThreadExecutor { r ->
        Thread(r, "vakhta-pty-writer").apply { isDaemon = true }
    }
    private val listeners = CopyOnWriteArraySet<Listener>()

    val terminal =
        Vt100Terminal(
            initialCols = 80,
            initialRows = 24,
            onReply = { reply -> sendShellInput(reply) },
        )

    @Volatile
    var state: SessionUiState = SessionUiState()
        private set

    private var activeServerUrl: String = TabnetUrls.DEFAULT_SERVER_URL
    private var activeRequestId: String? = null
    private var activeClaimSecret: String? = null
    private var activeGrantToken: String? = null
    private var activeExpiresAtMs: Long = 0L

    private var knockSseHandle: Closeable? = null
    private var sseRetryRunnable: Runnable? = null

    @Volatile private var localPtyMasterFd: Int = -1
    @Volatile private var localPtyPid: Int = -1
    private var localPtyReaderThread: Thread? = null
    @Volatile private var micPermissionRequester: (() -> Boolean)? = null
    private val audioBridge =
        VakhtaAudioBridge(appContext) {
            val requester = micPermissionRequester
            if (requester != null) {
                requester()
            } else {
                false
            }
        }
    private var pendingVpnCreds: TabClientCredentials? = null
    private var pendingVpnRelayTicket: String? = null
    private var shellAttemptGen: Long = 0L
    private var tickerRunnable: Runnable? = null
    private var ptyResizeRunnable: Runnable? = null
    private var lastCols: Int = 80
    private var lastRows: Int = 24
    private var lastNotifSec: Long = -1L

    fun addListener(listener: Listener) {
        listeners.add(listener)
        mainHandler.post { listener.onStateChanged(state) }
    }

    fun removeListener(listener: Listener) {
        listeners.remove(listener)
    }

    fun setMicPermissionRequester(requester: (() -> Boolean)?) {
        micPermissionRequester = requester
    }

    fun onMicPermissionResult() {
        audioBridge.onMicPermissionResult()
    }

    fun refreshKnockConfig(serverUrl: String) {
        val norm =
            try {
                TabnetUrls.normalizeBaseUrl(serverUrl)
            } catch (_: Throwable) {
                return
            }
        io.execute {
            try {
                val cfg: KnockConfig = TabnetClient.fetchKnockConfig(norm)
                updateState { copy(serverUrl = norm, doorbellRequired = cfg.doorbellRequired) }
            } catch (_: Throwable) {
                // Keep previous doorbell state if server is temporarily unreachable.
            }
        }
    }

    /**
     * Determine whether this device's hardware key is already enrolled on `serverUrl`. Uses the
     * local cache first; if not yet cached as enrolled, runs a single lightweight probe against the
     * device challenge endpoint so already-enrolled devices switch to one-tap Sign In.
     */
    fun refreshHardwareEnrollment(serverUrl: String, fingerprint: String) {
        val norm =
            try {
                TabnetUrls.normalizeBaseUrl(serverUrl)
            } catch (_: Throwable) {
                return
            }
        val cachedEnrolled = profileStore.isHardwareEnrolled(norm, fingerprint)
        updateState { copy(hardwareEnrolled = cachedEnrolled) }
        io.execute {
            try {
                val ch = TabnetClient.requestDeviceChallenge(norm, fingerprint)
                profileStore.setHardwareEnrolled(norm, fingerprint, true)
                updateState {
                    copy(
                        hardwareEnrolled = true,
                        hardwareDeviceLabel = ch.deviceLabel,
                        hardwareDefaultPermissions = ch.defaultPermissions.toSet(),
                    )
                }
            } catch (e: ApiException) {
                if (e.statusCode == 404 || e.statusCode == 403) {
                    profileStore.setHardwareEnrolled(norm, fingerprint, false)
                    updateState {
                        copy(
                            hardwareEnrolled = false,
                            hardwareDeviceLabel = "",
                            hardwareDefaultPermissions = emptySet(),
                        )
                    }
                }
            } catch (_: Throwable) {
                // Keep cached state when server is temporarily unreachable.
            }
        }
    }

    fun submitKnock(serverUrl: String, request: KnockRequest, isEscalation: Boolean = false) {
        val norm =
            try {
                TabnetUrls.normalizeBaseUrl(serverUrl)
            } catch (e: Throwable) {
                updateState { copy(errorMessage = "Invalid server URL: ${e.message}") }
                return
            }
        updateState {
            copy(
                serverUrl = norm,
                submitting = true,
                errorMessage = null,
                enrollDeviceRequested = request.deviceEnrollment != null,
                escalationRequested = isEscalation,
            )
        }
        io.execute {
            try {
                val resp = TabnetClient.submitKnock(norm, request)
                mainHandler.post { enterWaitingState(norm, resp.request, resp.claimSecret) }
            } catch (e: Throwable) {
                updateState {
                    copy(
                        submitting = false,
                        errorMessage =
                            "Access request failed: ${e.message ?: e.javaClass.simpleName}",
                    )
                }
            }
        }
    }

    /**
     * Authenticate directly using this Android device's hardware-backed Keystore key (StrongBox or
     * TEE): request a single-use server challenge, sign it inside hardware, and exchange for an
     * immediate approved tabnet grant without waiting for manual SAS approval.
     */
    fun hardwareSignIn(
        serverUrl: String,
        ttlSecs: Long,
        requestedSessionIds: List<String>?,
        requestedPermissions: List<String>,
        reason: String,
    ) {
        val norm =
            try {
                TabnetUrls.normalizeBaseUrl(serverUrl)
            } catch (e: Throwable) {
                updateState { copy(errorMessage = "Invalid server URL: ${e.message}") }
                return
            }
        updateState { copy(serverUrl = norm, submitting = true, errorMessage = null) }
        io.execute {
            try {
                val identity = HardwareKeyAuth.ensureIdentity()
                val challenge = TabnetClient.requestDeviceChallenge(norm, identity.fingerprint)
                val sigB64 = HardwareKeyAuth.signChallenge(challenge.signingPayload)
                val resp =
                    TabnetClient.exchangeDeviceChallenge(
                        serverUrl = norm,
                        request =
                            DeviceExchangeRequest(
                                challengeId = challenge.challengeId,
                                deviceId = challenge.deviceId,
                                signatureB64 = sigB64,
                                requestedTtlSecs = ttlSecs,
                                requestedSessionIds = requestedSessionIds,
                                requestedPermissions = requestedPermissions,
                                reason =
                                    reason.ifBlank { "Android ${identity.securityLabel} auth" },
                            ),
                    )
                profileStore.setHardwareEnrolled(norm, identity.fingerprint, true)
                mainHandler.post {
                    activeServerUrl = norm
                    activeClaimSecret = null
                    updateState { copy(submitting = false, hardwareEnrolled = true) }
                    enterApprovedSession(
                        resp.request,
                        resp.grantToken,
                        resp.relayTicket,
                        resp.credentials,
                    )
                }
            } catch (e: ApiException) {
                val msg =
                    if (e.statusCode == 404) {
                        try {
                            val id = HardwareKeyAuth.ensureIdentity()
                            profileStore.setHardwareEnrolled(norm, id.fingerprint, false)
                        } catch (_: Throwable) {}
                        "Hardware key is not enrolled on this server. Request approval once to enroll this device."
                    } else {
                        "Hardware sign-in failed: ${e.message}"
                    }
                updateState {
                    copy(
                        submitting = false,
                        hardwareEnrolled = if (e.statusCode == 404) false else hardwareEnrolled,
                        errorMessage = msg,
                    )
                }
            } catch (e: Throwable) {
                val msg =
                    if (HardwareKeyAuth.isUserAuthRequiredError(e)) {
                        "Device PIN unlock required by StrongBox before signing. Try Sign In again."
                    } else {
                        "Hardware sign-in failed: ${e.message ?: e.javaClass.simpleName}"
                    }
                updateState {
                    copy(
                        submitting = false,
                        errorMessage = msg,
                    )
                }
            }
        }
    }

    private fun enterWaitingState(serverUrl: String, view: TabRequestView, claimSecret: String) {
        closeKnockSse()
        activeServerUrl = serverUrl
        activeRequestId = view.requestId
        activeClaimSecret = claimSecret
        activeGrantToken = null
        activeExpiresAtMs = view.expiresAtMs

        val rem = (view.expiresAtMs - System.currentTimeMillis()).coerceAtLeast(0L)
        updateState {
            copy(
                phase = SessionPhase.WAITING_APPROVAL,
                serverUrl = serverUrl,
                submitting = false,
                errorMessage = null,
                requestId = view.requestId,
                sasCode = view.sasCode,
                waitingCountdownText = TimeFormatting.formatWaitingCountdown(rem),
            )
        }
        SessionForegroundService.startOrUpdate(
            appContext,
            "vakhta awaiting approval",
            "SAS ${view.sasCode} • ${view.requestId}",
        )
        startTicker()
        openKnockSse(serverUrl, view.requestId, claimSecret)
    }

    private fun openKnockSse(serverUrl: String, requestId: String, claimSecret: String) {
        closeKnockSse()
        val handle =
            TabnetClient.openKnockEvents(
                serverUrl = serverUrl,
                requestId = requestId,
                claimSecret = claimSecret,
                onStatusEvent = { ev -> mainHandler.post { handleKnockStatusEvent(ev) } },
                onStreamClosed = { _ ->
                    mainHandler.post {
                        if (
                            state.phase != SessionPhase.WAITING_APPROVAL ||
                                activeRequestId != requestId
                        ) {
                            return@post
                        }
                        if (
                            activeExpiresAtMs > 0L &&
                                System.currentTimeMillis() >= activeExpiresAtMs
                        ) {
                            handleWaitingTerminalStatus(requestId, "expired", null)
                            return@post
                        }
                        val retry = Runnable {
                            if (
                                state.phase == SessionPhase.WAITING_APPROVAL &&
                                    activeRequestId == requestId
                            ) {
                                openKnockSse(serverUrl, requestId, claimSecret)
                            }
                        }
                        sseRetryRunnable = retry
                        mainHandler.postDelayed(retry, 2_000L)
                    }
                },
            )
        knockSseHandle = handle
    }

    private fun handleKnockStatusEvent(ev: TabStatusEvent) {
        if (state.phase != SessionPhase.WAITING_APPROVAL) return
        val view = ev.request
        when {
            view.status == "approved" && !ev.grantToken.isNullOrEmpty() -> {
                if (state.enrollDeviceRequested) {
                    io.execute {
                        try {
                            val id = HardwareKeyAuth.ensureIdentity()
                            profileStore.setHardwareEnrolled(activeServerUrl, id.fingerprint, true)
                            refreshHardwareEnrollment(activeServerUrl, id.fingerprint)
                        } catch (_: Throwable) {}
                    }
                }
                enterApprovedSession(view, ev.grantToken, ev.relayTicket)
            }
            view.status == "denied" || view.status == "expired" || view.status == "revoked" -> {
                handleWaitingTerminalStatus(view.requestId, view.status, view.deniedReason)
            }
        }
    }

    private fun handleWaitingTerminalStatus(requestId: String, status: String, reason: String?) {
        closeKnockSse()
        stopTicker()
        SessionForegroundService.stop(appContext)
        activeRequestId = null
        activeClaimSecret = null
        activeGrantToken = null
        val detail = if (!reason.isNullOrBlank()) ": $reason" else ""
        updateState {
            copy(
                phase = SessionPhase.ONBOARDING,
                submitting = false,
                errorMessage = "Request $requestId $status$detail.",
            )
        }
    }

    private fun enterApprovedSession(
        view: TabRequestView,
        grantToken: String,
        relayTicket: String?,
        inlineCreds: TabClientCredentials? = null,
    ) {
        closeKnockSse()
        activeRequestId = view.requestId
        activeGrantToken = grantToken

        var expiresAtMs = view.grantExpiresAtMs
        if (!relayTicket.isNullOrBlank()) {
            val payload = RelayTicketPayload.parse(relayTicket)
            if (expiresAtMs <= 0L && payload != null && payload.expiresAtMs > 0L) {
                expiresAtMs = payload.expiresAtMs
            }
        }
        activeExpiresAtMs = expiresAtMs

        terminal.reset()
        terminal.resize(lastCols, lastRows)

        val ttlText =
            if (expiresAtMs > 0L) {
                TimeFormatting.formatCompactTtl(expiresAtMs - System.currentTimeMillis())
            } else {
                ""
            }

        val effectiveWarning =
            view.partialGrantWarning?.takeIf { it.isNotBlank() }
                ?: if (view.withheldPermissions.isNotEmpty()) {
                    val items =
                        view.withheldPermissions.joinToString(", ") {
                            "${it.permission} (${it.reason})"
                        }
                    "Withheld permissions: $items"
                } else {
                    null
                }

        updateState {
            copy(
                phase = SessionPhase.ACTIVE_SHELL,
                errorMessage = null,
                requestId = view.requestId,
                ttlText = ttlText,
                grantedPermissions = view.grantedPermissions,
                grantedSessionIds = view.grantedSessionIds,
                partialGrantWarning = effectiveWarning,
                connState = ShellConnState.CONNECTING,
                connStatusText = "Starting local Linux…",
            )
        }
        lastNotifSec = -1L
        SessionForegroundService.startOrUpdate(
            appContext,
            "vakhta shell active",
            if (ttlText.isNotEmpty()) "Grant TTL $ttlText • ${view.requestId}" else view.requestId,
        )
        startTicker()
        startLocalShellAndVpn(activeServerUrl, view.requestId, grantToken, relayTicket, inlineCreds)
    }

    fun onVpnConsentGranted() {
        val creds = pendingVpnCreds ?: return
        val ticket = pendingVpnRelayTicket
        pendingVpnCreds = null
        pendingVpnRelayTicket = null
        updateState { copy(vpnConsentNeeded = false) }
        launchVpnService(creds, ticket)
    }

    fun onVpnConsentDenied(instantReject: Boolean) {
        pendingVpnCreds = null
        pendingVpnRelayTicket = null
        updateState {
            copy(
                vpnConsentNeeded = false,
                connState = ShellConnState.RECONNECTING,
                connStatusText = "local (no VPN)",
            )
        }
        if (instantReject) {
            terminal.write(
                "\r\n\u001b[33m[vakhta] Android VPN consent was rejected immediately — another app (such as Mobile Nebula) likely has Always-On VPN enabled.\u001b[0m\r\n" +
                    "\u001b[33m[vakhta] Turn off Always-On VPN in Android Settings -> Network & internet -> VPN, then reconnect to join nebula.vakhta.\u001b[0m\r\n"
            )
        } else {
            terminal.write(
                "\r\n\u001b[33m[vakhta] Android VPN consent declined; local shell remains active without nebula.vakhta.\u001b[0m\r\n"
            )
        }
    }

    /** Called by [VakhtaVpnService] when the nebula.vakhta tunnel fails to start or stops. */
    fun onVpnTunnelStopped(reason: String) {
        mainHandler.post {
            if (state.phase != SessionPhase.ACTIVE_SHELL) return@post
            terminal.write(
                "\r\n\u001b[31m[vakhta] nebula.vakhta VPN is down: $reason\u001b[0m\r\n" +
                    "\u001b[33m[vakhta] Commands that use https://10.78.0.1:8443 fail until you disconnect and reconnect.\u001b[0m\r\n"
            )
            updateState {
                copy(connState = ShellConnState.RECONNECTING, connStatusText = "local (no VPN)")
            }
        }
    }

    private fun launchVpnService(creds: TabClientCredentials, fallbackRelayTicket: String?) {
        val neb = creds.nebula ?: return
        if (neb.cidr.isBlank() || neb.configYaml.isBlank()) return
        val effectiveTicket = creds.relayTicket ?: fallbackRelayTicket
        if (VpnService.prepare(appContext) != null) {
            pendingVpnCreds = creds
            pendingVpnRelayTicket = effectiveTicket
            updateState {
                copy(
                    vpnConsentNeeded = true,
                    connState = ShellConnState.CONNECTING,
                    connStatusText = "VPN consent…",
                )
            }
            return
        }
        VakhtaVpnService.start(
            context = appContext,
            overlayCidr = neb.cidr,
            networkCidr = neb.networkCidr,
            configYaml = neb.configYaml,
            lighthouseIp = neb.lighthouseOverlayIp,
            lighthouseEndpoint = neb.lighthouseEndpoint,
            serverUrl = activeServerUrl,
            relayTicket = effectiveTicket,
        )
        updateState {
            copy(
                vpnConsentNeeded = false,
                connState = ShellConnState.LIVE,
                connStatusText = neb.cidr,
            )
        }
    }

    private fun startLocalShellAndVpn(
        serverUrl: String,
        requestId: String,
        grantToken: String,
        fallbackRelayTicket: String?,
        inlineCreds: TabClientCredentials?,
    ) {
        closeLocalPty()
        val attemptGen = ++shellAttemptGen

        terminal.write(
            "\u001b[2m[vakhta] Preparing local ARM64 Linux shell & Nebula VPN…\u001b[0m\r\n"
        )

        io.execute {
            val fetchedCreds: TabClientCredentials?
            var failureNote: String? = null
            try {
                fetchedCreds =
                    inlineCreds ?: TabnetClient.fetchCredentials(serverUrl, requestId, grantToken)
            } catch (e: Throwable) {
                failureNote =
                    "Credential fetch failed (${e.message ?: e.javaClass.simpleName}); running offline."
                mainHandler.post {
                    if (attemptGen != shellAttemptGen) return@post
                    spawnLocalShellAsync(
                        requestId = null,
                        creds = null,
                        connectivityNote = failureNote,
                        connectedStatusText = "local (offline)",
                        connectedConnState = ShellConnState.CLOSED,
                    )
                }
                return@execute
            }
            if (attemptGen != shellAttemptGen) {
                return@execute
            }

            val hasVpn =
                fetchedCreds.nebula != null &&
                    fetchedCreds.nebula.cidr.isNotBlank() &&
                    fetchedCreds.nebula.configYaml.isNotBlank()
            if (hasVpn) {
                mainHandler.post {
                    if (attemptGen == shellAttemptGen && state.phase == SessionPhase.ACTIVE_SHELL) {
                        launchVpnService(fetchedCreds, fallbackRelayTicket)
                    }
                }
            }
            spawnLocalShellOnCurrentThread(
                attemptGen = attemptGen,
                requestId = requestId,
                creds = fetchedCreds,
                connectivityNote = failureNote,
                connectedStatusText = if (hasVpn) null else "local",
                connectedConnState = if (hasVpn) null else ShellConnState.LIVE,
            )
        }
    }

    private fun spawnLocalShellAsync(
        requestId: String?,
        creds: TabClientCredentials?,
        connectivityNote: String?,
        connectedStatusText: String?,
        connectedConnState: ShellConnState?,
    ) {
        closeLocalPty()
        val attemptGen = ++shellAttemptGen
        io.execute {
            spawnLocalShellOnCurrentThread(
                attemptGen = attemptGen,
                requestId = requestId,
                creds = creds,
                connectivityNote = connectivityNote,
                connectedStatusText = connectedStatusText,
                connectedConnState = connectedConnState,
            )
        }
    }

    private fun spawnLocalShellOnCurrentThread(
        attemptGen: Long,
        requestId: String?,
        creds: TabClientCredentials?,
        connectivityNote: String?,
        connectedStatusText: String?,
        connectedConnState: ShellConnState?,
    ) {
        val cols = lastCols
        val rows = lastRows
        try {
            val prepared = LocalShellEnv.prepare(appContext, requestId, creds, connectivityNote)
            audioBridge.start(LocalShellEnv.audioSocketPath(appContext))
            val spawned =
                NativePty.spawn(
                    exePath = prepared.bashExe,
                    argv = prepared.argv,
                    envp = prepared.envp,
                    cwd = prepared.homeDir,
                    cols = cols,
                    rows = rows,
                ) ?: throw IllegalStateException("NativePty.spawn failed for ${prepared.bashExe}")
            val masterFd = spawned[0]
            val pid = spawned[1]

            if (attemptGen != shellAttemptGen) {
                NativePty.closeFd(masterFd)
                NativePty.killChild(pid, 9)
                NativePty.waitChild(pid)
                return
            }

            localPtyMasterFd = masterFd
            localPtyPid = pid
            if (connectedConnState != null && connectedStatusText != null) {
                updateState {
                    copy(
                        connState = connectedConnState,
                        connStatusText = connectedStatusText,
                    )
                }
            }

            val reader =
                Thread(
                    {
                        val decoder =
                            StandardCharsets.UTF_8.newDecoder()
                                .onMalformedInput(CodingErrorAction.REPLACE)
                                .onUnmappableCharacter(CodingErrorAction.REPLACE)
                        val readBuf = ByteArray(4096)
                        val byteBuf = ByteBuffer.allocate(readBuf.size + 8)
                        val charBuf = CharBuffer.allocate(readBuf.size + 8)
                        try {
                            while (attemptGen == shellAttemptGen && localPtyMasterFd == masterFd) {
                                val n = NativePty.readFd(masterFd, readBuf, 0, readBuf.size)
                                if (n <= 0) break
                                byteBuf.put(readBuf, 0, n)
                                byteBuf.flip()
                                while (true) {
                                    val result = decoder.decode(byteBuf, charBuf, false)
                                    charBuf.flip()
                                    if (charBuf.hasRemaining()) {
                                        terminal.write(charBuf.toString())
                                    }
                                    charBuf.clear()
                                    if (!result.isOverflow) break
                                }
                                byteBuf.compact()
                            }
                            if (byteBuf.position() > 0) {
                                byteBuf.flip()
                                decoder.decode(byteBuf, charBuf, true)
                                decoder.flush(charBuf)
                                charBuf.flip()
                                if (charBuf.hasRemaining()) {
                                    terminal.write(charBuf.toString())
                                }
                            }
                        } catch (_: Throwable) {} finally {
                            mainHandler.post {
                                if (attemptGen == shellAttemptGen && localPtyMasterFd == masterFd) {
                                    disconnectSession(exitApp = true)
                                }
                            }
                        }
                    },
                    "vakhta-local-pty-reader",
                )
            reader.isDaemon = true
            localPtyReaderThread = reader
            reader.start()
        } catch (e: Throwable) {
            mainHandler.post {
                if (attemptGen != shellAttemptGen) return@post
                terminal.write(
                    "\u001b[31m[vakhta] Local shell start failed: ${e.message ?: e.javaClass.simpleName}\u001b[0m\r\n"
                )
                updateState { copy(connState = ShellConnState.CLOSED, connStatusText = "failed") }
            }
        }
    }

    fun sendShellInput(data: String) {
        if (data.isEmpty()) return
        val fd = localPtyMasterFd
        if (fd < 0) return
        val bytes = data.toByteArray(StandardCharsets.UTF_8)
        ptyWriter.execute {
            if (localPtyMasterFd == fd) {
                NativePty.writeFd(fd, bytes, 0, bytes.size)
            }
        }
    }

    fun sendShellResize(cols: Int, rows: Int) {
        val c = cols.coerceIn(20, 240)
        val r = rows.coerceIn(6, 120)
        if (c == lastCols && r == lastRows && terminal.cols == c && terminal.rows == r) {
            return
        }
        lastCols = c
        lastRows = r
        terminal.resize(c, r)
        ptyResizeRunnable?.let { mainHandler.removeCallbacks(it) }
        val runnable = Runnable {
            ptyResizeRunnable = null
            val fd = localPtyMasterFd
            if (fd >= 0) {
                NativePty.resize(fd, lastCols, lastRows)
            }
        }
        ptyResizeRunnable = runnable
        mainHandler.postDelayed(runnable, PTY_RESIZE_DEBOUNCE_MS)
    }

    fun disconnectSession(reasonMessage: String? = null, exitApp: Boolean = false) {
        val reqId = activeRequestId
        val secret = activeGrantToken ?: activeClaimSecret
        val server = activeServerUrl

        closeKnockSse()
        closeLocalPty()
        VakhtaVpnService.stop(appContext)
        LocalShellEnv.wipeSecrets(appContext)
        stopTicker()
        SessionForegroundService.stop(appContext)

        pendingVpnCreds = null
        pendingVpnRelayTicket = null
        activeRequestId = null
        activeClaimSecret = null
        activeGrantToken = null
        activeExpiresAtMs = 0L
        shellAttemptGen++

        if (!reqId.isNullOrBlank() && !secret.isNullOrBlank()) {
            io.execute { TabnetClient.sendDisconnectBeacon(server, reqId, secret) }
        }

        updateState {
            copy(
                phase = SessionPhase.ONBOARDING,
                submitting = false,
                errorMessage = reasonMessage,
                requestId = "",
                sasCode = "",
                waitingCountdownText = "",
                ttlText = "",
                grantedPermissions = emptyList(),
                grantedSessionIds = null,
                partialGrantWarning = null,
                connState = ShellConnState.CLOSED,
                connStatusText = "",
                vpnConsentNeeded = false,
                appExitRequested = exitApp,
            )
        }
    }

    fun consumeAppExit() {
        if (state.appExitRequested) {
            updateState { copy(appExitRequested = false) }
        }
    }

    private fun startTicker() {
        stopTicker()
        val runnable =
            object : Runnable {
                override fun run() {
                    val now = System.currentTimeMillis()
                    when (state.phase) {
                        SessionPhase.WAITING_APPROVAL -> {
                            val rem = (activeExpiresAtMs - now).coerceAtLeast(0L)
                            updateState {
                                copy(
                                    waitingCountdownText =
                                        TimeFormatting.formatWaitingCountdown(rem)
                                )
                            }
                            if (activeExpiresAtMs > 0L && rem <= 0L) {
                                handleWaitingTerminalStatus(
                                    activeRequestId.orEmpty(),
                                    "expired",
                                    null,
                                )
                                return
                            }
                            mainHandler.postDelayed(this, 1_000L)
                        }
                        SessionPhase.ACTIVE_SHELL -> {
                            if (activeExpiresAtMs > 0L) {
                                val rem = activeExpiresAtMs - now
                                if (rem <= 0L) {
                                    updateState { copy(ttlText = "0:00") }
                                    disconnectSession("Ephemeral shell grant expired.")
                                    return
                                }
                                val formatted = TimeFormatting.formatCompactTtl(rem)
                                updateState { copy(ttlText = formatted) }
                                val remMin = rem / 60_000L
                                if (remMin != lastNotifSec) {
                                    lastNotifSec = remMin
                                    SessionForegroundService.startOrUpdate(
                                        appContext,
                                        "vakhta shell active",
                                        "Grant TTL $formatted • ${state.requestId}",
                                    )
                                }
                            }
                            mainHandler.postDelayed(this, 1_000L)
                        }
                        SessionPhase.ONBOARDING -> Unit
                    }
                }
            }
        tickerRunnable = runnable
        mainHandler.postDelayed(runnable, 1_000L)
    }

    private fun stopTicker() {
        tickerRunnable?.let { mainHandler.removeCallbacks(it) }
        tickerRunnable = null
    }

    private fun closeLocalPty() {
        audioBridge.stop()
        ptyResizeRunnable?.let { mainHandler.removeCallbacks(it) }
        ptyResizeRunnable = null
        val pid = localPtyPid
        localPtyPid = -1
        val fd = localPtyMasterFd
        localPtyMasterFd = -1
        if (fd >= 0) {
            NativePty.closeFd(fd)
        }
        if (pid > 1) {
            // Interactive bash ignores SIGTERM; send SIGHUP then SIGKILL so old shells exit.
            NativePty.killChild(pid, 1)
            NativePty.killChild(pid, 9)
            io.execute { NativePty.waitChild(pid) }
        }
        localPtyReaderThread?.interrupt()
        localPtyReaderThread = null
    }

    private fun closeKnockSse() {
        sseRetryRunnable?.let { mainHandler.removeCallbacks(it) }
        sseRetryRunnable = null
        try {
            knockSseHandle?.close()
        } catch (_: Throwable) {}
        knockSseHandle = null
    }

    private fun updateState(transform: SessionUiState.() -> SessionUiState) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            state = state.transform()
            for (listener in listeners) {
                listener.onStateChanged(state)
            }
        } else {
            mainHandler.post {
                state = state.transform()
                for (listener in listeners) {
                    listener.onStateChanged(state)
                }
            }
        }
    }

    companion object {
        private const val PTY_RESIZE_DEBOUNCE_MS = 60L
    }
}
