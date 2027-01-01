package com.svaka.messenger.security.keystore

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.svaka.messenger.crypto.EcdsaP1363
import com.svaka.messenger.security.attestation.AttestationSecurityLevel
import com.svaka.messenger.security.attestation.KeyDescription
import com.svaka.messenger.security.attestation.KeyDescriptionParser
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class KeystoreException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

data class DeviceRootKeyInfo(
    val alias: String,
    val publicKeyX509: ByteArray,
    val publicKeySha256: ByteArray,
    val deviceId: ByteArray,
    val securityLevel: AttestationSecurityLevel,
    val attestationCertificatesDer: List<ByteArray>,
    val keyDescription: KeyDescription,
)

/**
 * Non-exportable ECDSA P-256 Device Root Signing Key manager (productmap FF-01/NFR-SEC-04).
 *
 * Generation requests StrongBox when the device advertises the feature and falls back to TEE
 * only when [allowTeeFallback] is true. The generated key's attestation extension is parsed
 * immediately; a software-level key is deleted and rejected.
 *
 * Robolectric cannot prove hardware properties; tests for this class run on physical devices.
 */
class DeviceRootKeyManager(
    private val keyStore: KeyStore,
    private val strongBoxAvailable: Boolean,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) {
    /**
     * Generates [alias] with an attestation challenge. Returns parsed attestation metadata.
     * Throws [KeystoreException] if StrongBox is required, unavailable/unsupported, and TEE fallback
     * is disallowed; callers surface the exact reason in enrollment UI.
     */
    fun generateRootKey(
        alias: String,
        attestationChallenge: ByteArray,
        allowTeeFallback: Boolean,
        preferStrongBox: Boolean = true,
    ): DeviceRootKeyInfo {
        validateAlias(alias)
        require(attestationChallenge.size in 32..64) { "attestation challenge must be 32..64 bytes" }
        if (sdkInt < Build.VERSION_CODES.R) {
            // minSdk is 30; guard keeps behavior explicit if constructors are reused in tests.
            throw KeystoreException("Device Root Key requires API 30+")
        }
        if (keyStore.containsAlias(alias)) {
            throw KeystoreException("key alias already exists: $alias")
        }
        val wantStrongBox = preferStrongBox && strongBoxAvailable
        if (wantStrongBox || allowTeeFallback) {
            try {
                generate(alias, attestationChallenge, strongBox = wantStrongBox)
            } catch (e: StrongBoxUnavailableException) {
                if (!allowTeeFallback) {
                    throw KeystoreException("StrongBox unavailable and TEE fallback disallowed", e)
                }
                deleteAlias(alias)
                try {
                    generate(alias, attestationChallenge, strongBox = false)
                } catch (fallbackError: Exception) {
                    deleteAlias(alias)
                    throw KeystoreException("TEE key generation failed: ${fallbackError.javaClass.simpleName}", fallbackError)
                }
            } catch (e: Exception) {
                deleteAlias(alias)
                if (e is KeystoreException) throw e
                throw KeystoreException("Device Root Key generation failed: ${e.javaClass.simpleName}", e)
            }
        } else {
            throw KeystoreException("StrongBox unavailable and TEE fallback disallowed")
        }
        val info = readInfoOrDelete(alias)
        if (info.securityLevel == AttestationSecurityLevel.SOFTWARE) {
            if (!com.svaka.messenger.BuildConfig.DEBUG) {
                deleteAlias(alias)
                throw KeystoreException("generated key attestation reports software security level; refused")
            }
            // Debug (.dev, synthetic data only): emulators/software keystores are allowed so
            // UI flows can be exercised. Release/qa builds enforce hardware attestation.
        }
        return info
    }

    private fun generate(alias: String, challenge: ByteArray, strongBox: Boolean) {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setUserAuthenticationRequired(false)
        if (strongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        generator.initialize(builder.build())
        generator.generateKeyPair()
    }

    private fun readInfoOrDelete(alias: String): DeviceRootKeyInfo {
        return try {
            readInfo(alias)
        } catch (e: Exception) {
            deleteAlias(alias)
            if (e is KeystoreException) throw e
            throw KeystoreException("failed to read attestation for $alias: ${e.message}", e)
        }
    }

    fun readInfo(alias: String): DeviceRootKeyInfo {
        validateAlias(alias)
        val chain = keyStore.getCertificateChain(alias)
            ?: throw KeystoreException("no certificate chain for alias $alias")
        if (chain.size < 2) throw KeystoreException("attestation chain for $alias has fewer than 2 certificates")
        val leaf = chain[0]
        val description = try {
            KeyDescriptionParser.parseFromCertificate(
                leaf as java.security.cert.X509Certificate,
            )
        } catch (e: Exception) {
            throw KeystoreException("attestation extension parse failed for $alias", e)
        }
        val pubDer = leaf.publicKey.encoded
        val sha = MessageDigest.getInstance("SHA-256").digest(pubDer)
        return DeviceRootKeyInfo(
            alias = alias,
            publicKeyX509 = pubDer,
            publicKeySha256 = sha,
            deviceId = sha,
            securityLevel = description.effectiveSecurityLevel,
            attestationCertificatesDer = chain.map { it.encoded },
            keyDescription = description,
        )
    }

    /** Signs [message] with SHA-256withECDSA and returns P1363 64-byte low-S signature. */
    fun signP1363LowS(alias: String, message: ByteArray): ByteArray {
        validateAlias(alias)
        val key = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw KeystoreException("missing private key for alias $alias")
        val der = try {
            Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(message)
                sign()
            }
        } catch (e: Exception) {
            throw KeystoreException("device root signing failed", e)
        }
        return try {
            val raw = EcdsaP1363.derToP1363Strict(der)
            EcdsaP1363.normalizeLowS(raw)
        } catch (e: Exception) {
            throw KeystoreException("device root signature encoding failed", e)
        }
    }

    /** Signs a pre-hashed 32-byte digest (NONEwithECDSA) and returns low-S raw 64-byte P1363. */
    fun signDigestP1363LowS(alias: String, digest32: ByteArray): ByteArray {
        validateAlias(alias)
        require(digest32.size == 32) { "digest must be 32 bytes" }
        val key = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw KeystoreException("missing private key for alias $alias")
        val der = try {
            Signature.getInstance("NONEwithECDSA").run {
                initSign(key)
                update(digest32)
                sign()
            }
        } catch (e: Exception) {
            throw KeystoreException("device root digest signing failed", e)
        }
        return try {
            EcdsaP1363.normalizeLowS(EcdsaP1363.derToP1363Strict(der))
        } catch (e: Exception) {
            throw KeystoreException("device root digest signature encoding failed", e)
        }
    }

    fun containsAlias(alias: String): Boolean = keyStore.containsAlias(alias)

    fun deleteAlias(alias: String) {
        validateAlias(alias)
        try {
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        } catch (_: Exception) {
            // Deletion is best-effort on teardown; key erasure is verified by containsAlias.
        }
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private val ALIAS_PATTERN = Regex("^[A-Za-z0-9._-]{1,64}$")

        fun validateAlias(alias: String) {
            require(ALIAS_PATTERN.matches(alias)) { "invalid keystore alias" }
        }

        /** App wiring entry point: checks the device's advertised StrongBox feature. */
        fun create(context: Context): DeviceRootKeyManager {
            val strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            return DeviceRootKeyManager(keyStore, strongBox, Build.VERSION.SDK_INT)
        }
    }
}
