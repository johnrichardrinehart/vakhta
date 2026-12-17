package dev.johnrinehart.vakhta

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import dev.johnrinehart.vakhta.core.DeviceEnrollmentPayload
import dev.johnrinehart.vakhta.core.DeviceKeyFormat
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

data class HardwareKeyIdentity(
    val label: String,
    val keyKind: String,
    val algorithm: String,
    val publicKeyPem: String,
    val fingerprint: String,
    val hardwareBacked: Boolean,
    val pinEnforced: Boolean,
    val securityLabel: String,
    val attestation: Map<String, Any?>,
) {
    fun toEnrollmentPayload(customLabel: String? = null): DeviceEnrollmentPayload =
        DeviceEnrollmentPayload(
            label = customLabel?.trim()?.takeIf { it.isNotEmpty() } ?: label,
            keyKind = keyKind,
            algorithm = algorithm,
            publicKeyPem = publicKeyPem,
            attestation = attestation,
        )
}

/**
 * Hardware-backed ECDSA P-256 identity stored in Android Keystore, preferring StrongBox Secure
 * Element when available and enforcing hardware device-PIN authentication
 * (`AUTH_DEVICE_CREDENTIAL`) prior to signing.
 */
object HardwareKeyAuth {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "vakhta_device_auth_pin_v2"
    const val USER_AUTH_TIMEOUT_SECS = 15

    @Volatile private var cachedIdentity: HardwareKeyIdentity? = null

    fun isUserAuthRequiredError(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is UserNotAuthenticatedException) return true
            cur = cur.cause
        }
        return false
    }

    @Synchronized
    fun ensureIdentity(): HardwareKeyIdentity {
        cachedIdentity?.let {
            return it
        }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        var usedStrongBox = false
        if (!ks.containsAlias(KEY_ALIAS)) {
            usedStrongBox = generateKeyPair()
            ks.load(null)
        }

        val entry =
            ks.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
                ?: throw IllegalStateException("AndroidKeyStore entry '$KEY_ALIAS' is missing")
        val pubDer = entry.certificate.publicKey.encoded
        val publicKeyPem = DeviceKeyFormat.spkiDerToPem(pubDer)
        val fingerprint = DeviceKeyFormat.spkiFingerprint(pubDer)

        val (keyKind, hardwareBacked, pinEnforced, securityLabel) =
            inspectSecurityLevel(entry.privateKey, usedStrongBox)

        val chain =
            ks.getCertificateChain(KEY_ALIAS)?.map { DeviceKeyFormat.certDerToPem(it.encoded) }
                ?: emptyList()
        val deviceModel =
            listOf(Build.MANUFACTURER, Build.MODEL)
                .map { it.orEmpty().trim() }
                .filter { it.isNotEmpty() }
                .joinToString(" ")
                .ifEmpty { "Android" }

        val attestation = LinkedHashMap<String, Any?>()
        attestation["hardware_backed"] = hardwareBacked
        attestation["security_level"] = securityLabel
        attestation["user_auth_required"] = pinEnforced
        if (pinEnforced) {
            attestation["user_auth_type"] = "device_credential"
            attestation["auth_timeout_secs"] = USER_AUTH_TIMEOUT_SECS
        }
        attestation["device_model"] = deviceModel
        attestation["sdk_int"] = Build.VERSION.SDK_INT
        if (chain.isNotEmpty()) {
            attestation["attestation_chain_pem"] = chain
        }

        val identity =
            HardwareKeyIdentity(
                label =
                    if (pinEnforced) "$deviceModel ($securityLabel · PIN)"
                    else "$deviceModel ($securityLabel)",
                keyKind = keyKind,
                algorithm = "ecdsa_p256_sha256",
                publicKeyPem = publicKeyPem,
                fingerprint = fingerprint,
                hardwareBacked = hardwareBacked,
                pinEnforced = pinEnforced,
                securityLabel = securityLabel,
                attestation = attestation,
            )
        cachedIdentity = identity
        return identity
    }

    /**
     * Sign `signingPayload` directly inside StrongBox or TEE hardware and return standard Base64 of
     * the ASN.1 DER ECDSA-SHA256 signature. Requires a fresh hardware Gatekeeper PIN AuthToken when
     * `pinEnforced` is true.
     */
    fun signChallenge(signingPayload: String): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry =
            ks.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
                ?: throw IllegalStateException("Hardware key is not initialized")
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(signingPayload.toByteArray(StandardCharsets.UTF_8))
        val derBytes = sig.sign()
        return Base64.getEncoder().encodeToString(derBytes)
    }

    private fun generateKeyPair(): Boolean {
        val challenge = "vakhta-device-enroll-v2".toByteArray(StandardCharsets.UTF_8)
        // 1. Prefer StrongBox + hardware PIN gate + Key Attestation.
        if (tryGenerate(strongBox = true, requirePin = true, attestationChallenge = challenge))
            return true
        // 2. StrongBox + hardware PIN gate without attestation challenge.
        if (tryGenerate(strongBox = true, requirePin = true, attestationChallenge = null))
            return true
        // 3. Hardware TEE + hardware PIN gate + Key Attestation.
        if (tryGenerate(strongBox = false, requirePin = true, attestationChallenge = challenge))
            return false
        // 4. Hardware TEE + hardware PIN gate without attestation challenge.
        if (tryGenerate(strongBox = false, requirePin = true, attestationChallenge = null))
            return false
        // 5. Fallback when device has no lockscreen PIN configured: StrongBox/TEE without PIN gate.
        if (tryGenerate(strongBox = true, requirePin = false, attestationChallenge = challenge))
            return true
        if (tryGenerate(strongBox = false, requirePin = false, attestationChallenge = challenge))
            return false
        val spec =
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(spec)
        kpg.generateKeyPair()
        return false
    }

    private fun tryGenerate(
        strongBox: Boolean,
        requirePin: Boolean,
        attestationChallenge: ByteArray?,
    ): Boolean {
        return try {
            val builder =
                KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
            if (strongBox && Build.VERSION.SDK_INT >= 28) {
                builder.setIsStrongBoxBacked(true)
            }
            if (requirePin) {
                builder.setUserAuthenticationRequired(true)
                if (Build.VERSION.SDK_INT >= 30) {
                    builder.setUserAuthenticationParameters(
                        USER_AUTH_TIMEOUT_SECS,
                        KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(USER_AUTH_TIMEOUT_SECS)
                }
            }
            if (attestationChallenge != null) {
                builder.setAttestationChallenge(attestationChallenge)
            }
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            kpg.initialize(builder.build())
            kpg.generateKeyPair()
            true
        } catch (_: StrongBoxUnavailableException) {
            false
        } catch (_: ProviderException) {
            false
        } catch (_: Throwable) {
            false
        }
    }

    private data class KeyLevelInfo(
        val keyKind: String,
        val hardwareBacked: Boolean,
        val pinEnforced: Boolean,
        val securityLabel: String,
    )

    private fun inspectSecurityLevel(
        privateKey: PrivateKey,
        justCreatedStrongBox: Boolean,
    ): KeyLevelInfo {
        return try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
            val pinEnforced = info.isUserAuthenticationRequired
            if (Build.VERSION.SDK_INT >= 31) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX ->
                        KeyLevelInfo("android_strongbox", true, pinEnforced, "StrongBox")
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
                        KeyLevelInfo("android_tee", true, pinEnforced, "TEE")
                    else -> KeyLevelInfo("android_tee", false, pinEnforced, "Keystore")
                }
            } else {
                @Suppress("DEPRECATION") val inHw = info.isInsideSecureHardware
                if (justCreatedStrongBox) {
                    KeyLevelInfo("android_strongbox", true, pinEnforced, "StrongBox")
                } else if (inHw) {
                    KeyLevelInfo("android_tee", true, pinEnforced, "TEE")
                } else {
                    KeyLevelInfo("android_tee", false, pinEnforced, "Keystore")
                }
            }
        } catch (_: Throwable) {
            if (justCreatedStrongBox) {
                KeyLevelInfo("android_strongbox", true, false, "StrongBox")
            } else {
                KeyLevelInfo("android_tee", true, false, "TEE")
            }
        }
    }
}
