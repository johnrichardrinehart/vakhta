package dev.johnrinehart.vakhta

import android.content.Context
import android.os.Handler
import android.os.Looper
import dev.johnrinehart.vakhta.core.DeviceExchangeRequest
import dev.johnrinehart.vakhta.core.KnockConfig
import dev.johnrinehart.vakhta.core.KnockRequest
import dev.johnrinehart.vakhta.core.RelayTicketPayload
import dev.johnrinehart.vakhta.core.Rfc6455WebSocket
import dev.johnrinehart.vakhta.core.ShellClientMessage
import dev.johnrinehart.vakhta.core.TabRequestView
import dev.johnrinehart.vakhta.core.TabStatusEvent
import dev.johnrinehart.vakhta.core.TabnetUrls
import dev.johnrinehart.vakhta.core.TimeFormatting
import dev.johnrinehart.vakhta.core.Vt100Terminal
import java.io.Closeable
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
    val waitingExpiresAtMs: Long = 0L,
    val waitingCountdownText: String = "",
    val enrollDeviceRequested: Boolean = false,
    val escalationRequested: Boolean = false,
    // Active shell state
    val grantExpiresAtMs: Long = 0L,
    val ttlText: String = "",
    val grantedPermissions: List<String> = emptyList(),
    val grantedSessionIds: List<String>? = null,
    val partialGrantWarning: String? = null,
    val connState: ShellConnState = ShellConnState.CONNECTING,
    val connStatusText: String = "",
)

/**
 * Application-scoped controller owning the live knock SSE stream, blind UDP relay WebSocket,
 * interactive shell WebSocket, reconnect loop, TTL countdown, and VT100 screen buffer.
 */
class SessionController(private val appContext: Context) {
    interface Listener {
        fun onStateChanged(state: SessionUiState)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val io = Executors.newCachedThreadPool()
    private val listeners = CopyOnWriteArraySet<Listener>()
    private val profileStore = ProfileStore(appContext)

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
    private var activeGraceSecs: Long = 30L
    private var activeExpiresAtMs: Long = 0L

    private var knockSseHandle: Closeable? = null
    private var sseRetryRunnable: Runnable? = null

    private var shellWs: Rfc6455WebSocket? = null
    private var relayWs: Rfc6455WebSocket? = null
    private var shellExplicitClose: Boolean = false
    private var shellAttemptGen: Long = 0L
    private var disconnectedSinceMs: Long = 0L
    private var shellReconnectRunnable: Runnable? = null
    private var keepaliveRunnable: Runnable? = null
    private var tickerRunnable: Runnable? = null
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
     * Determine whether this device's hardware key is already enrolled on `serverUrl`.
     * Uses the local cache first; if not yet cached as enrolled, runs a single lightweight probe
     * against the device challenge endpoint so already-enrolled devices switch to one-tap Sign In.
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
                                reason = reason.ifBlank { "Android ${identity.securityLabel} auth" },
                            ),
                    )
                profileStore.setHardwareEnrolled(norm, identity.fingerprint, true)
                mainHandler.post {
                    activeServerUrl = norm
                    activeClaimSecret = null
                    updateState { copy(submitting = false, hardwareEnrolled = true) }
                    enterApprovedSession(resp.request, resp.grantToken, resp.relayTicket)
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
        activeGraceSecs = view.reconnectGraceSecs.coerceAtLeast(1L)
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
                waitingExpiresAtMs = view.expiresAtMs,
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
    ) {
        closeKnockSse()
        activeRequestId = view.requestId
        activeGrantToken = grantToken
        activeGraceSecs = view.reconnectGraceSecs.coerceAtLeast(1L)

        var expiresAtMs = view.grantExpiresAtMs
        if (!relayTicket.isNullOrBlank()) {
            val payload = RelayTicketPayload.parse(relayTicket)
            if (expiresAtMs <= 0L && payload != null && payload.expiresAtMs > 0L) {
                expiresAtMs = payload.expiresAtMs
            }
            connectBlindRelay(activeServerUrl, relayTicket)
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
                grantExpiresAtMs = expiresAtMs,
                ttlText = ttlText,
                grantedPermissions = view.grantedPermissions,
                grantedSessionIds = view.grantedSessionIds,
                partialGrantWarning = effectiveWarning,
                connState = ShellConnState.CONNECTING,
                connStatusText = "Connecting…",
            )
        }
        lastNotifSec = -1L
        disconnectedSinceMs = 0L
        SessionForegroundService.startOrUpdate(
            appContext,
            "vakhta shell active",
            if (ttlText.isNotEmpty()) "Grant TTL $ttlText • ${view.requestId}" else view.requestId,
        )
        startTicker()
        connectShellWs(activeServerUrl, view.requestId, grantToken, activeGraceSecs)
    }

    private fun connectBlindRelay(serverUrl: String, ticket: String) {
        closeRelayWs()
        io.execute {
            try {
                val ws = TabnetClient.connectBlindRelay(serverUrl, ticket)
                mainHandler.post {
                    if (state.phase == SessionPhase.ACTIVE_SHELL && !shellExplicitClose) {
                        relayWs = ws
                    } else {
                        ws.close(1000, "tab closed")
                    }
                }
            } catch (_: Throwable) {
                // Blind UDP relay is optional when using sandbox shell WS.
            }
        }
    }

    private fun connectShellWs(
        serverUrl: String,
        requestId: String,
        grantToken: String,
        graceSecs: Long,
    ) {
        closeShellWs(explicit = false)
        shellExplicitClose = false
        val attemptGen = ++shellAttemptGen
        val cols = lastCols
        val rows = lastRows
        updateState {
            copy(connState = ShellConnState.CONNECTING, connStatusText = "connecting…")
        }

        io.execute {
            val wsListener =
                object : Rfc6455WebSocket.Listener {
                    override fun onOpen(ws: Rfc6455WebSocket) {
                        mainHandler.post {
                            if (attemptGen != shellAttemptGen || shellExplicitClose) return@post
                            shellWs = ws
                            disconnectedSinceMs = 0L
                            updateState {
                                copy(connState = ShellConnState.LIVE, connStatusText = "live")
                            }
                            sendShellResize(lastCols, lastRows)
                            startKeepalive()
                        }
                    }

                    override fun onText(ws: Rfc6455WebSocket, text: String) {
                        if (attemptGen != shellAttemptGen) return
                        terminal.write(text)
                    }

                    override fun onClosed(ws: Rfc6455WebSocket, code: Int, reason: String) {
                        mainHandler.post {
                            if (attemptGen != shellAttemptGen) return@post
                            if (shellWs === ws) {
                                shellWs = null
                            }
                            stopKeepalive()
                            scheduleReconnectIfAllowed(serverUrl, requestId, grantToken, graceSecs)
                        }
                    }
                }

            try {
                val ws =
                    TabnetClient.connectShell(
                        serverUrl = serverUrl,
                        requestId = requestId,
                        grantToken = grantToken,
                        cols = cols,
                        rows = rows,
                        listener = wsListener,
                    )
                mainHandler.post {
                    if (
                        attemptGen != shellAttemptGen ||
                            state.phase != SessionPhase.ACTIVE_SHELL ||
                            shellExplicitClose ||
                            activeRequestId != requestId
                    ) {
                        ws.close(1000, "cancelled")
                        return@post
                    }
                    shellWs = ws
                    if (ws.isOpen && state.connState == ShellConnState.CONNECTING) {
                        disconnectedSinceMs = 0L
                        updateState {
                            copy(connState = ShellConnState.LIVE, connStatusText = "live")
                        }
                        sendShellResize(lastCols, lastRows)
                        startKeepalive()
                    }
                }
            } catch (e: Rfc6455WebSocket.HandshakeRejectedException) {
                mainHandler.post {
                    if (attemptGen != shellAttemptGen) return@post
                    if (e.statusCode in setOf(400, 401, 403, 404, 410)) {
                        val detail = TabnetUrls.parseErrorBody(e.responseBody, e.statusCode)
                        disconnectSession("Shell session ended: $detail")
                    } else {
                        scheduleReconnectIfAllowed(serverUrl, requestId, grantToken, graceSecs)
                    }
                }
            } catch (_: Throwable) {
                mainHandler.post {
                    if (attemptGen != shellAttemptGen) return@post
                    scheduleReconnectIfAllowed(serverUrl, requestId, grantToken, graceSecs)
                }
            }
        }
    }

    private fun scheduleReconnectIfAllowed(
        serverUrl: String,
        requestId: String,
        grantToken: String,
        graceSecs: Long,
    ) {
        if (
            shellExplicitClose ||
                state.phase != SessionPhase.ACTIVE_SHELL ||
                activeRequestId != requestId ||
                activeGrantToken != grantToken
        ) {
            updateState { copy(connState = ShellConnState.CLOSED, connStatusText = "closed") }
            return
        }
        val now = System.currentTimeMillis()
        if (activeExpiresAtMs > 0L && now >= activeExpiresAtMs) {
            disconnectSession("Ephemeral shell grant expired.")
            return
        }
        if (disconnectedSinceMs == 0L) {
            disconnectedSinceMs = now
        }
        val elapsedMs = now - disconnectedSinceMs
        val graceMs = graceSecs * 1_000L
        if (elapsedMs >= graceMs + 2_000L) {
            disconnectSession("Connection lost: reconnect grace (${graceSecs}s) expired.")
            return
        }
        val remGraceSecs = ((graceMs - elapsedMs) / 1_000L).coerceAtLeast(1L)
        updateState {
            copy(
                connState = ShellConnState.RECONNECTING,
                connStatusText = "retry ${remGraceSecs}s",
            )
        }
        cancelShellReconnect()
        val retry = Runnable {
            if (
                !shellExplicitClose &&
                    state.phase == SessionPhase.ACTIVE_SHELL &&
                    activeRequestId == requestId
            ) {
                connectShellWs(serverUrl, requestId, grantToken, graceSecs)
            }
        }
        shellReconnectRunnable = retry
        mainHandler.postDelayed(retry, 2_000L)
    }

    fun sendShellInput(data: String) {
        if (data.isEmpty()) return
        val ws = shellWs ?: return
        val msg = ShellClientMessage.input(data)
        io.execute { ws.sendText(msg) }
    }

    fun sendShellResize(cols: Int, rows: Int) {
        val c = cols.coerceIn(20, 240)
        val r = rows.coerceIn(6, 120)
        val changed = (c != lastCols || r != lastRows)
        lastCols = c
        lastRows = r
        terminal.resize(c, r)
        val ws = shellWs ?: return
        if (!ws.isOpen) return
        if (changed || state.connState == ShellConnState.LIVE) {
            val msg = ShellClientMessage.resize(c, r)
            io.execute { ws.sendText(msg) }
        }
    }

    fun disconnectSession(reasonMessage: String? = null) {
        val reqId = activeRequestId
        val secret = activeGrantToken ?: activeClaimSecret
        val server = activeServerUrl

        closeKnockSse()
        closeShellWs(explicit = true)
        closeRelayWs()
        stopTicker()
        stopKeepalive()
        SessionForegroundService.stop(appContext)

        activeRequestId = null
        activeClaimSecret = null
        activeGrantToken = null
        activeExpiresAtMs = 0L
        disconnectedSinceMs = 0L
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
                waitingExpiresAtMs = 0L,
                waitingCountdownText = "",
                grantExpiresAtMs = 0L,
                ttlText = "",
                grantedPermissions = emptyList(),
                grantedSessionIds = null,
                partialGrantWarning = null,
                connState = ShellConnState.CLOSED,
                connStatusText = "",
            )
        }
    }

    fun clearError() {
        if (state.errorMessage != null) {
            updateState { copy(errorMessage = null) }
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

    private fun startKeepalive() {
        stopKeepalive()
        val runnable =
            object : Runnable {
                override fun run() {
                    val ws = shellWs
                    if (ws != null && ws.isOpen && state.phase == SessionPhase.ACTIVE_SHELL) {
                        io.execute { ws.sendText(ShellClientMessage.ping()) }
                        mainHandler.postDelayed(this, 25_000L)
                    }
                }
            }
        keepaliveRunnable = runnable
        mainHandler.postDelayed(runnable, 25_000L)
    }

    private fun stopKeepalive() {
        keepaliveRunnable?.let { mainHandler.removeCallbacks(it) }
        keepaliveRunnable = null
    }

    private fun closeKnockSse() {
        sseRetryRunnable?.let { mainHandler.removeCallbacks(it) }
        sseRetryRunnable = null
        try {
            knockSseHandle?.close()
        } catch (_: Throwable) {}
        knockSseHandle = null
    }

    private fun cancelShellReconnect() {
        shellReconnectRunnable?.let { mainHandler.removeCallbacks(it) }
        shellReconnectRunnable = null
    }

    private fun closeShellWs(explicit: Boolean) {
        shellExplicitClose = explicit
        cancelShellReconnect()
        stopKeepalive()
        val ws = shellWs
        shellWs = null
        if (ws != null) {
            io.execute {
                ws.close(
                    if (explicit) 1000 else 1001,
                    if (explicit) "user disconnect" else "closing",
                )
            }
        }
    }

    private fun closeRelayWs() {
        val ws = relayWs
        relayWs = null
        if (ws != null) {
            io.execute { ws.close(1000, "tab closed") }
        }
    }

    private fun updateState(transform: SessionUiState.() -> SessionUiState) {
        mainHandler.post {
            state = state.transform()
            for (listener in listeners) {
                listener.onStateChanged(state)
            }
        }
    }
}
