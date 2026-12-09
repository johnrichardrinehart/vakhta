package dev.johnrinehart.vakhta

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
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
 * Element when available and falling back to hardware TEE Keystore.
 */
object HardwareKeyAuth {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "vakhta_device_auth_v1"

    @Synchronized
    fun ensureIdentity(): HardwareKeyIdentity {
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

        val (keyKind, hardwareBacked, securityLabel) =
            inspectSecurityLevel(entry.privateKey, usedStrongBox)

        val chain = ks.getCertificateChain(KEY_ALIAS)?.map { DeviceKeyFormat.certDerToPem(it.encoded) }
            ?: emptyList()
        val deviceModel = listOf(Build.MANUFACTURER, Build.MODEL)
            .map { it.orEmpty().trim() }
            .filter { it.isNotEmpty() }
            .joinToString(" ")
            .ifEmpty { "Android" }

        val attestation = LinkedHashMap<String, Any?>()
        attestation["hardware_backed"] = hardwareBacked
        attestation["security_level"] = securityLabel
        attestation["device_model"] = deviceModel
        attestation["sdk_int"] = Build.VERSION.SDK_INT
        if (chain.isNotEmpty()) {
            attestation["attestation_chain_pem"] = chain
        }

        return HardwareKeyIdentity(
            label = "$deviceModel ($securityLabel)",
            keyKind = keyKind,
            algorithm = "ecdsa_p256_sha256",
            publicKeyPem = publicKeyPem,
            fingerprint = fingerprint,
            hardwareBacked = hardwareBacked,
            securityLabel = securityLabel,
            attestation = attestation,
        )
    }

    /**
     * Sign `signingPayload` directly inside StrongBox or TEE hardware and return standard Base64
     * of the ASN.1 DER ECDSA-SHA256 signature.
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
        val challenge = "vakhta-device-enroll-v1".toByteArray(StandardCharsets.UTF_8)
        // 1. Prefer StrongBox hardware security module with key attestation.
        if (tryGenerate(strongBox = true, attestationChallenge = challenge)) return true
        // 2. StrongBox without attestation (some vendor StrongBox HALs omit attestation certs).
        if (tryGenerate(strongBox = true, attestationChallenge = null)) return true
        // 3. Hardware TEE Keystore with key attestation.
        if (tryGenerate(strongBox = false, attestationChallenge = challenge)) return false
        // 4. Hardware TEE Keystore without attestation.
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

    private fun tryGenerate(strongBox: Boolean, attestationChallenge: ByteArray?): Boolean {
        return try {
            val builder =
                KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
            if (strongBox && Build.VERSION.SDK_INT >= 28) {
                builder.setIsStrongBoxBacked(true)
            }
            if (attestationChallenge != null) {
                builder.setAttestationChallenge(attestationChallenge)
            }
            val kpg =
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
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

    private fun inspectSecurityLevel(
        privateKey: PrivateKey,
        justCreatedStrongBox: Boolean,
    ): Triple<String, Boolean, String> {
        return try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= 31) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX ->
                        Triple("android_strongbox", true, "StrongBox")
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
                        Triple("android_tee", true, "TEE")
                    else -> Triple("android_tee", false, "Keystore")
                }
            } else {
                @Suppress("DEPRECATION")
                val inHw = info.isInsideSecureHardware
                if (justCreatedStrongBox) {
                    Triple("android_strongbox", true, "StrongBox")
                } else if (inHw) {
                    Triple("android_tee", true, "TEE")
                } else {
                    Triple("android_tee", false, "Keystore")
                }
            }
        } catch (_: Throwable) {
            if (justCreatedStrongBox) {
                Triple("android_strongbox", true, "StrongBox")
            } else {
                Triple("android_tee", true, "TEE")
            }
        }
    }
}
