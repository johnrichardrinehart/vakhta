package dev.johnrinehart.vakhta.core

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

data class PermissionSpec(
    val id: String,
    val note: String? = null,
    val defaultChecked: Boolean = false,
) {
    val displayLabel: String
        get() = if (note != null) "$id ($note)" else id
}

object TabnetPermissions {
    val ALL: List<PermissionSpec> =
        listOf(
            PermissionSpec("session:list", defaultChecked = true),
            PermissionSpec("session:read_metadata", defaultChecked = true),
            PermissionSpec("session:read_transcript", defaultChecked = true),
            PermissionSpec("runner:view", defaultChecked = true),
            PermissionSpec("search:read", defaultChecked = true),
            PermissionSpec("session:steer"),
            PermissionSpec("session:attach_pty"),
            PermissionSpec("session:create"),
            PermissionSpec("session:migrate", note = "pin/unpin"),
            PermissionSpec("session:override"),
            PermissionSpec("session:terminate", note = "rm"),
        )

    val PRESET_READ_ONLY: List<String> =
        listOf(
            "session:list",
            "session:read_metadata",
            "session:read_transcript",
            "runner:view",
            "search:read",
        )

    val PRESET_CONTROL_ALL: List<String> =
        listOf(
            "session:list",
            "session:read_metadata",
            "session:read_transcript",
            "runner:view",
            "search:read",
            "session:steer",
            "session:attach_pty",
            "session:create",
            "session:migrate",
            "session:override",
        )

    val TTL_OPTIONS: List<Pair<Long, String>> =
        listOf(
            300L to "5 minutes",
            900L to "15 minutes",
            1800L to "30 minutes",
            3600L to "60 minutes",
        )
}

data class KnockConfig(
    val doorbellRequired: Boolean,
    val shellEnabled: Boolean,
    val controlPlaneBridge: Boolean,
) {
    companion object {
        fun fromJson(raw: String): KnockConfig {
            val map = MiniJson.parseObject(raw)
            return KnockConfig(
                doorbellRequired = map.bool("doorbell_required"),
                shellEnabled = map.bool("shell_enabled", true),
                controlPlaneBridge = map.bool("control_plane_bridge", true),
            )
        }
    }
}

object DeviceKeyFormat {
    fun spkiDerToPem(der: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(der)
        val sb = StringBuilder()
        sb.append("-----BEGIN PUBLIC KEY-----\n")
        var idx = 0
        while (idx < b64.length) {
            val end = (idx + 64).coerceAtMost(b64.length)
            sb.append(b64, idx, end).append('\n')
            idx = end
        }
        sb.append("-----END PUBLIC KEY-----\n")
        return sb.toString()
    }

    fun certDerToPem(der: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(der)
        val sb = StringBuilder()
        sb.append("-----BEGIN CERTIFICATE-----\n")
        var idx = 0
        while (idx < b64.length) {
            val end = (idx + 64).coerceAtMost(b64.length)
            sb.append(b64, idx, end).append('\n')
            idx = end
        }
        sb.append("-----END CERTIFICATE-----\n")
        return sb.toString()
    }

    fun spkiFingerprint(der: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(der)
        val hex = StringBuilder(7 + digest.size * 2)
        hex.append("sha256:")
        for (b in digest) {
            hex.append("%02x".format(b.toInt() and 0xFF))
        }
        return hex.toString()
    }
}

data class DeviceEnrollmentPayload(
    val label: String,
    val keyKind: String,
    val algorithm: String = "ecdsa_p256_sha256",
    val publicKeyPem: String,
    val attestation: Map<String, Any?>? = null,
) {
    fun toMap(): Map<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        map["label"] = label
        map["key_kind"] = keyKind
        map["algorithm"] = algorithm
        map["public_key_pem"] = publicKeyPem
        if (attestation != null) {
            map["attestation"] = attestation
        }
        return map
    }
}

data class DeviceChallengeResponse(
    val challengeId: String,
    val deviceId: String,
    val algorithm: String,
    val nonce: String,
    val signingPayload: String,
    val expiresAtMs: Long,
    val deviceLabel: String = "",
    val defaultPermissions: List<String> = emptyList(),
) {
    companion object {
        fun fromJson(raw: String): DeviceChallengeResponse {
            val map = MiniJson.parseObject(raw)
            return DeviceChallengeResponse(
                challengeId =
                    map.str("challenge_id")
                        ?: throw MiniJson.ParseException("missing 'challenge_id'"),
                deviceId =
                    map.str("device_id") ?: throw MiniJson.ParseException("missing 'device_id'"),
                algorithm = map.str("algorithm") ?: "ecdsa_p256_sha256",
                nonce = map.str("nonce").orEmpty(),
                signingPayload =
                    map.str("signing_payload")
                        ?: throw MiniJson.ParseException("missing 'signing_payload'"),
                expiresAtMs = map.long("expires_at_ms") ?: 0L,
                deviceLabel = map.str("device_label").orEmpty(),
                defaultPermissions = map.stringList("default_permissions").orEmpty(),
            )
        }
    }
}

data class DeviceExchangeRequest(
    val challengeId: String,
    val deviceId: String,
    val signatureB64: String,
    val requestedTtlSecs: Long,
    val requestedSessionIds: List<String>?,
    val requestedPermissions: List<String>,
    val reason: String,
) {
    fun toJson(): String {
        val map = LinkedHashMap<String, Any?>()
        map["challenge_id"] = challengeId
        map["device_id"] = deviceId
        map["signature_b64"] = signatureB64
        map["requested_ttl_secs"] = requestedTtlSecs
        map["requested_session_ids"] = requestedSessionIds
        map["requested_permissions"] = requestedPermissions
        if (reason.isNotBlank()) {
            map["reason"] = reason
        }
        return MiniJson.stringify(map)
    }
}

data class TabNebulaBundle(
    val overlayIp: String,
    val cidr: String,
    val networkCidr: String,
    val group: String,
    val lighthouseOverlayIp: String,
    val lighthouseEndpoint: String,
    val controlPlaneUrl: String,
    val caCrtPem: String,
    val hostCrtPem: String,
    val hostKeyPem: String,
    val configYaml: String,
    val expiresAtMs: Long,
) {
    companion object {
        fun fromMap(map: Map<String, Any?>): TabNebulaBundle =
            TabNebulaBundle(
                overlayIp = map.str("overlay_ip").orEmpty(),
                cidr = map.str("cidr").orEmpty(),
                networkCidr = map.str("network_cidr") ?: "10.78.0.0/16",
                group = map.str("group") ?: "android-client",
                lighthouseOverlayIp = map.str("lighthouse_overlay_ip") ?: "10.78.0.1",
                lighthouseEndpoint = map.str("lighthouse_endpoint").orEmpty(),
                controlPlaneUrl = map.str("control_plane_url") ?: "https://10.78.0.1:8443",
                caCrtPem = map.str("ca_crt_pem").orEmpty(),
                hostCrtPem = map.str("host_crt_pem").orEmpty(),
                hostKeyPem = map.str("host_key_pem").orEmpty(),
                configYaml = map.str("config_yaml").orEmpty(),
                expiresAtMs = map.long("expires_at_ms") ?: 0L,
            )
    }
}

data class TabClientCredentials(
    val spiffeId: String,
    val caCertPem: String?,
    val clientCertPem: String?,
    val clientKeyPem: String?,
    val controlPlaneUrl: String?,
    val nebula: TabNebulaBundle?,
    val relayTicket: String?,
) {
    companion object {
        fun fromMap(map: Map<String, Any?>): TabClientCredentials =
            TabClientCredentials(
                spiffeId = map.str("spiffe_id").orEmpty(),
                caCertPem = map.str("ca_cert_pem"),
                clientCertPem = map.str("client_cert_pem"),
                clientKeyPem = map.str("client_key_pem"),
                controlPlaneUrl = map.str("control_plane_url"),
                nebula = map.obj("nebula")?.let { TabNebulaBundle.fromMap(it) },
                relayTicket = map.str("relay_ticket"),
            )

        fun fromJson(raw: String): TabClientCredentials = fromMap(MiniJson.parseObject(raw))
    }
}

data class DeviceExchangeResponse(
    val deviceId: String,
    val keyKind: String,
    val request: TabRequestView,
    val grantToken: String,
    val relayTicket: String?,
    val credentials: TabClientCredentials? = null,
) {
    companion object {
        fun fromJson(raw: String): DeviceExchangeResponse {
            val map = MiniJson.parseObject(raw)
            val reqMap =
                map.obj("request")
                    ?: throw MiniJson.ParseException("missing 'request' in device exchange")
            val grantToken =
                map.str("grant_token")
                    ?: throw MiniJson.ParseException("missing 'grant_token' in device exchange")
            val creds = map.obj("credentials")?.let { TabClientCredentials.fromMap(it) }
            return DeviceExchangeResponse(
                deviceId = map.str("device_id").orEmpty(),
                keyKind = map.str("key_kind").orEmpty(),
                request = TabRequestView.fromMap(reqMap),
                grantToken = grantToken,
                relayTicket = map.str("relay_ticket"),
                credentials = creds,
            )
        }
    }
}

data class KnockRequest(
    val requesterName: String,
    val reason: String,
    val requestedTtlSecs: Long,
    val requestedSessionIds: List<String>?,
    val requestedPermissions: List<String>,
    val doorbellCode: String? = null,
    val deviceEnrollment: DeviceEnrollmentPayload? = null,
) {
    fun toJson(): String {
        val map = LinkedHashMap<String, Any?>()
        map["requester_name"] = requesterName
        map["reason"] = reason
        map["requested_ttl_secs"] = requestedTtlSecs
        map["requested_session_ids"] = requestedSessionIds
        map["requested_permissions"] = requestedPermissions
        if (!doorbellCode.isNullOrBlank()) {
            map["doorbell_code"] = doorbellCode.trim()
        }
        if (deviceEnrollment != null) {
            map["device_enrollment"] = deviceEnrollment.toMap()
        }
        return MiniJson.stringify(map)
    }

    companion object {
        fun parseSessionScope(raw: String): List<String>? {
            val ids = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            return ids.ifEmpty { null }
        }
    }
}

data class WithheldPermission(
    val permission: String,
    val reason: String,
)

data class TabRequestView(
    val requestId: String,
    val status: String,
    val sasCode: String,
    val expiresAtMs: Long,
    val grantExpiresAtMs: Long,
    val grantedPermissions: List<String>,
    val grantedSessionIds: List<String>?,
    val partialGrantWarning: String?,
    val withheldPermissions: List<WithheldPermission> = emptyList(),
    val reconnectGraceSecs: Long,
    val deniedReason: String?,
) {
    companion object {
        fun fromMap(map: Map<String, Any?>): TabRequestView {
            val rawWithheld = map["withheld_permissions"] as? List<*>
            val withheld =
                rawWithheld
                    ?.mapNotNull { entry ->
                        val obj = entry as? Map<*, *> ?: return@mapNotNull null
                        val perm = obj["permission"] as? String ?: return@mapNotNull null
                        val reason = (obj["reason"] as? String).orEmpty()
                        WithheldPermission(perm, reason)
                    }
                    .orEmpty()
            return TabRequestView(
                requestId = map.str("request_id").orEmpty(),
                status = map.str("status").orEmpty(),
                sasCode = map.str("sas_code").orEmpty(),
                expiresAtMs = map.long("expires_at_ms") ?: 0L,
                grantExpiresAtMs = map.long("grant_expires_at_ms") ?: 0L,
                grantedPermissions = map.stringList("granted_permissions").orEmpty(),
                grantedSessionIds = map.stringList("granted_session_ids"),
                partialGrantWarning = map.str("partial_grant_warning"),
                withheldPermissions = withheld,
                reconnectGraceSecs = map.long("reconnect_grace_secs") ?: 30L,
                deniedReason = map.str("denied_reason"),
            )
        }
    }
}

data class KnockSubmitResponse(
    val request: TabRequestView,
    val claimSecret: String,
) {
    companion object {
        fun fromJson(raw: String): KnockSubmitResponse {
            val map = MiniJson.parseObject(raw)
            val reqMap =
                map.obj("request")
                    ?: throw MiniJson.ParseException("missing 'request' field in knock response")
            val secret =
                map.str("claim_secret")
                    ?: throw MiniJson.ParseException(
                        "missing 'claim_secret' field in knock response"
                    )
            return KnockSubmitResponse(
                request = TabRequestView.fromMap(reqMap),
                claimSecret = secret,
            )
        }
    }
}

data class TabStatusEvent(
    val request: TabRequestView,
    val grantToken: String?,
    val relayTicket: String?,
) {
    companion object {
        fun fromJson(raw: String): TabStatusEvent? {
            val map = MiniJson.parseObject(raw)
            val reqMap = map.obj("request") ?: return null
            return TabStatusEvent(
                request = TabRequestView.fromMap(reqMap),
                grantToken = map.str("grant_token"),
                relayTicket = map.str("relay_ticket"),
            )
        }
    }
}

data class RelayTicketPayload(
    val ticketId: String,
    val expiresAtMs: Long,
    val maxBytes: Long,
    val scopedSessionId: String?,
) {
    companion object {
        fun parse(rawTicket: String): RelayTicketPayload? {
            return try {
                val dot = rawTicket.indexOf('.')
                val b64 = if (dot >= 0) rawTicket.substring(0, dot) else rawTicket
                if (b64.isEmpty()) return null
                val bytes = Base64.getUrlDecoder().decode(b64)
                val map = MiniJson.parseObject(String(bytes, StandardCharsets.UTF_8))
                RelayTicketPayload(
                    ticketId = map.str("ticket_id").orEmpty(),
                    expiresAtMs = map.long("expires_at_ms") ?: 0L,
                    maxBytes = map.long("max_bytes") ?: (16L * 1024L * 1024L),
                    scopedSessionId = map.str("scoped_session_id"),
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}

object ShellClientMessage {
    fun input(data: String): String =
        MiniJson.stringify(linkedMapOf("type" to "input", "data" to data))

    fun resize(cols: Int, rows: Int): String =
        MiniJson.stringify(linkedMapOf("type" to "resize", "cols" to cols, "rows" to rows))

    fun ping(): String = MiniJson.stringify(linkedMapOf("type" to "ping"))
}

data class KnockProfile(
    val name: String,
    val ttlSecs: Long,
    val reason: String,
    val sessions: String,
    val doorbell: String,
    val permissions: List<String>,
    val serverUrl: String = TabnetUrls.DEFAULT_SERVER_URL,
) {
    fun toMap(): Map<String, Any?> =
        linkedMapOf(
            "name" to name,
            "ttl" to ttlSecs.toString(),
            "reason" to reason,
            "sessions" to sessions,
            "doorbell" to doorbell,
            "permissions" to permissions,
            "serverUrl" to serverUrl,
        )

    companion object {
        fun fromMap(map: Map<String, Any?>): KnockProfile {
            val ttlRaw = map["ttl"]
            val ttl =
                when (ttlRaw) {
                    is Number -> ttlRaw.toLong()
                    is String -> ttlRaw.toLongOrNull() ?: 900L
                    else -> 900L
                }
            return KnockProfile(
                name = map.str("name").orEmpty(),
                ttlSecs = ttl,
                reason = map.str("reason").orEmpty(),
                sessions = map.str("sessions").orEmpty(),
                doorbell = map.str("doorbell").orEmpty(),
                permissions = map.stringList("permissions") ?: TabnetPermissions.PRESET_READ_ONLY,
                serverUrl =
                    map.str("serverUrl")?.takeIf { it.isNotBlank() }
                        ?: TabnetUrls.DEFAULT_SERVER_URL,
            )
        }

        fun serializeMap(profiles: Map<String, KnockProfile>): String {
            val out = LinkedHashMap<String, Any?>()
            for ((k, v) in profiles) {
                out[k] = v.toMap()
            }
            return MiniJson.stringify(out)
        }

        fun deserializeMap(raw: String?): MutableMap<String, KnockProfile> {
            if (raw.isNullOrBlank()) return LinkedHashMap()
            return try {
                val parsed = MiniJson.parseObject(raw)
                val out = LinkedHashMap<String, KnockProfile>()
                for ((k, v) in parsed) {
                    @Suppress("UNCHECKED_CAST") val obj = v as? Map<String, Any?> ?: continue
                    out[k] = fromMap(obj)
                }
                out
            } catch (_: Exception) {
                LinkedHashMap()
            }
        }
    }
}

object TabnetUrls {
    const val DEFAULT_SERVER_URL = "https://vakhta.johnrinehart.dev"

    fun normalizeBaseUrl(raw: String): String {
        val trimmed = raw.trim().trimEnd('/')
        if (trimmed.isEmpty()) return DEFAULT_SERVER_URL
        val withScheme =
            if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
                trimmed
            } else {
                "https://$trimmed"
            }
        val uri = URI(withScheme)
        val scheme = uri.scheme?.lowercase() ?: "https"
        val authority = uri.rawAuthority ?: throw IllegalArgumentException("Missing host in URL")
        val path = uri.rawPath?.trimEnd('/').orEmpty()
        return "$scheme://$authority$path"
    }

    fun toWebSocketBase(httpBase: String): String {
        val norm = normalizeBaseUrl(httpBase)
        return when {
            norm.startsWith("https://") -> "wss://" + norm.removePrefix("https://")
            norm.startsWith("http://") -> "ws://" + norm.removePrefix("http://")
            else -> norm
        }
    }

    fun knockConfigUrl(base: String): String = "${normalizeBaseUrl(base)}/v1/tabnet/knock/config"

    fun knockSubmitUrl(base: String): String = "${normalizeBaseUrl(base)}/v1/tabnet/knock"

    fun deviceChallengeUrl(base: String): String =
        "${normalizeBaseUrl(base)}/v1/tabnet/device/challenge"

    fun deviceExchangeUrl(base: String): String =
        "${normalizeBaseUrl(base)}/v1/tabnet/device/exchange"

    fun knockEventsUrl(base: String, requestId: String, claimSecret: String): String =
        "${normalizeBaseUrl(base)}/v1/tabnet/knock/${enc(requestId)}/events?claim_secret=${enc(claimSecret)}"

    fun knockCredentialsUrl(base: String, requestId: String): String =
        "${normalizeBaseUrl(base)}/v1/tabnet/knock/${enc(requestId)}/credentials"

    fun knockDisconnectUrl(base: String, requestId: String, secret: String): String =
        "${normalizeBaseUrl(base)}/v1/tabnet/knock/${enc(requestId)}/disconnect?grant_token=${enc(secret)}"

    fun udpRelayWsUrl(base: String, ticket: String): String =
        "${toWebSocketBase(base)}/ws/udp?ticket=${enc(ticket)}"

    fun extractQueryParam(query: String?, key: String): String? {
        if (query.isNullOrBlank()) return null
        for (pair in query.split('&')) {
            val eq = pair.indexOf('=')
            val k = if (eq >= 0) pair.substring(0, eq) else pair
            if (dec(k) == key) {
                return if (eq >= 0) dec(pair.substring(eq + 1)) else ""
            }
        }
        return null
    }

    fun parseErrorBody(raw: String, fallbackStatus: Int): String {
        return try {
            val obj = MiniJson.parseObject(raw)
            obj.str("error")?.takeIf { it.isNotBlank() } ?: "HTTP $fallbackStatus"
        } catch (_: Exception) {
            raw.trim().takeIf { it.isNotEmpty() && it.length < 240 } ?: "HTTP $fallbackStatus"
        }
    }

    private fun enc(v: String): String =
        URLEncoder.encode(v, StandardCharsets.UTF_8.name()).replace("+", "%20")

    private fun dec(v: String): String = URLDecoder.decode(v, StandardCharsets.UTF_8.name())
}

object TimeFormatting {
    fun formatCompactTtl(remainingMs: Long): String {
        val secs = (remainingMs / 1000L).coerceAtLeast(0L)
        val h = secs / 3600L
        val m = (secs % 3600L) / 60L
        val s = secs % 60L
        return if (h > 0L) {
            "%d:%02d:%02d".format(h, m, s)
        } else {
            "%d:%02d".format(m, s)
        }
    }

    fun formatWaitingCountdown(remainingMs: Long): String {
        val secs = (remainingMs / 1000L).coerceAtLeast(0L)
        if (secs <= 0L) return "Expired"
        val m = secs / 60L
        val s = secs % 60L
        return "Expires in %dm %02ds".format(m, s)
    }
}
