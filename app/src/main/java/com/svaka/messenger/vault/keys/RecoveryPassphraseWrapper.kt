package com.svaka.messenger.vault.keys

import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.security.kdf.Argon2idKdf
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.uint
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class RecoveryPassphraseException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Passphrase-wrapped copy of the Vault Envelope private keyset (productmap FF-03, UC-10).
 *
 * Argon2id derives a 256-bit KEK (Rust bridge); AES-256-GCM under that KEK encrypts the keyset.
 * The canonical CBOR envelope is exported/stored encrypted; parameters are bounds-checked before
 * KDF execution and authenticated as AAD with the salt/nonce so tampering fails closed.
 */
class RecoveryPassphraseWrapper(
    private val random: SecureRandom = SecureRandom(),
    private val kdf: (password: ByteArray, salt: ByteArray, params: Argon2Params, outputBytes: Int) -> ByteArray =
        { password, salt, params, outputBytes -> Argon2idKdf.derive(password, salt, params, outputBytes) },
    private val params: Argon2Params = Argon2Params.RECOVERY_DEFAULT,
) {
    data class SealedRecoveryKey(
        val memoryKiB: Int,
        val iterations: Int,
        val parallelism: Int,
        val salt: ByteArray,
        val nonce: ByteArray,
        val ciphertext: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is SealedRecoveryKey) return false
            return memoryKiB == other.memoryKiB && iterations == other.iterations &&
                parallelism == other.parallelism && salt.contentEquals(other.salt) &&
                nonce.contentEquals(other.nonce) && ciphertext.contentEquals(other.ciphertext)
        }

        override fun hashCode(): Int {
            var r = memoryKiB
            r = 31 * r + iterations
            r = 31 * r + parallelism
            r = 31 * r + salt.contentHashCode()
            r = 31 * r + nonce.contentHashCode()
            r = 31 * r + ciphertext.contentHashCode()
            return r
        }
    }

    fun seal(vaultEnvelopePrivateKeyset: ByteArray, passphrase: ByteArray): SealedRecoveryKey {
        validateInputs(vaultEnvelopePrivateKeyset, passphrase)
        val salt = ByteArray(SALT_BYTES).also { random.nextBytes(it) }
        val nonce = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        return sealWithSaltNonce(vaultEnvelopePrivateKeyset, passphrase, salt, nonce, params)
    }

    internal fun sealWithSaltNonce(
        plaintext: ByteArray,
        passphrase: ByteArray,
        salt: ByteArray,
        nonce: ByteArray,
        params: Argon2Params,
    ): SealedRecoveryKey {
        val kek = kdf(passphrase.copyOf(), salt.copyOf(), params, KEK_BYTES)
        try {
            require(kek.size == KEK_BYTES) { "KDF returned wrong output length" }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(128, nonce))
            val aad = associatedData(params, salt)
            cipher.updateAAD(aad)
            val ct = cipher.doFinal(plaintext)
            return SealedRecoveryKey(params.memoryKiB, params.iterations, params.parallelism, salt.copyOf(), nonce.copyOf(), ct)
        } catch (e: Exception) {
            throw RecoveryPassphraseException("recovery key wrap failed", e)
        } finally {
            Arrays.fill(kek, 0)
        }
    }

    /** Opens sealed bytes; wrong passphrase or tampered envelope throws [RecoveryPassphraseException]. */
    fun open(sealed: SealedRecoveryKey, passphrase: ByteArray): ByteArray {
        if (passphrase.size !in MIN_PASSPHRASE_BYTES..MAX_PASSPHRASE_BYTES) {
            throw RecoveryPassphraseException("invalid passphrase length")
        }
        val parsedParams = try {
            Argon2Params.forBackupHeader(sealed.memoryKiB, sealed.iterations, sealed.parallelism)
        } catch (e: Exception) {
            throw RecoveryPassphraseException("unsafe recovery KDF parameters", e)
        }
        if (parsedParams.memoryKiB > params.memoryKiB) {
            // A sealed envelope may not request more memory than the install policy allows.
            throw RecoveryPassphraseException("recovery KDF memory above local policy")
        }
        if (sealed.salt.size != SALT_BYTES || sealed.nonce.size != NONCE_BYTES || sealed.ciphertext.size < TAG_BYTES + 1) {
            throw RecoveryPassphraseException("malformed recovery envelope")
        }
        val kek = kdf(passphrase.copyOf(), sealed.salt.copyOf(), parsedParams, KEK_BYTES)
        try {
            if (kek.size != KEK_BYTES) throw RecoveryPassphraseException("KDF returned wrong output length")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(128, sealed.nonce))
            cipher.updateAAD(associatedData(parsedParams, sealed.salt))
            return try {
                cipher.doFinal(sealed.ciphertext)
            } catch (e: Exception) {
                throw RecoveryPassphraseException("wrong passphrase or corrupted recovery envelope", e)
            }
        } finally {
            Arrays.fill(kek, 0)
        }
    }

    fun encode(sealed: SealedRecoveryKey): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1L)
            .put(2, sealed.memoryKiB.toLong())
            .put(3, sealed.iterations.toLong())
            .put(4, sealed.parallelism.toLong())
            .put(5, sealed.salt)
            .put(6, sealed.nonce)
            .put(7, sealed.ciphertext)
            .build(),
    )

    fun decode(encoded: ByteArray): SealedRecoveryKey {
        val map = try {
            CanonicalCbor.decodeCanonical(encoded).asMap()
        } catch (e: Exception) {
            throw RecoveryPassphraseException("malformed recovery envelope CBOR", e)
        }
        return try {
            val version = map.uint(1)
            if (version != 1UL) throw RecoveryPassphraseException("unsupported recovery envelope version $version")
            val required = setOf(1UL, 2UL, 3UL, 4UL, 5UL, 6UL, 7UL)
            if (map.entries.map { (k, _) -> (k as CborValue.UInt).value }.toSet() != required) {
                throw RecoveryPassphraseException("unexpected recovery envelope fields")
            }
            val memory = map.uint(2)
            val iterations = map.uint(3)
            val parallelism = map.uint(4)
            if (memory > Int.MAX_VALUE.toULong() || iterations > Int.MAX_VALUE.toULong() || parallelism > Int.MAX_VALUE.toULong()) {
                throw RecoveryPassphraseException("recovery envelope numeric overflow")
            }
            SealedRecoveryKey(
                memoryKiB = memory.toInt(),
                iterations = iterations.toInt(),
                parallelism = parallelism.toInt(),
                salt = map.bytes(5),
                nonce = map.bytes(6),
                ciphertext = map.bytes(7),
            )
        } catch (e: RecoveryPassphraseException) {
            throw e
        } catch (e: Exception) {
            throw RecoveryPassphraseException("malformed recovery envelope fields", e)
        }
    }

    private fun validateInputs(plaintext: ByteArray, passphrase: ByteArray) {
        require(plaintext.isNotEmpty() && plaintext.size <= MAX_KEYSET_BYTES) { "vault envelope key bundle length out of bounds" }
        require(passphrase.size in MIN_PASSPHRASE_BYTES..MAX_PASSPHRASE_BYTES) {
            "passphrase must be $MIN_PASSPHRASE_BYTES..$MAX_PASSPHRASE_BYTES bytes"
        }
    }

    private fun associatedData(params: Argon2Params, salt: ByteArray): ByteArray {
        val out = ByteBuffer.allocate(DOMAIN_TAG.size + 16 + salt.size)
        out.put(DOMAIN_TAG)
        out.putInt(params.memoryKiB)
        out.putInt(params.iterations)
        out.putInt(params.parallelism)
        out.putInt(salt.size)
        out.put(salt)
        return out.array()
    }

    companion object {
        const val SALT_BYTES = 16
        const val NONCE_BYTES = 12
        const val KEK_BYTES = 32
        const val TAG_BYTES = 16
        const val MIN_PASSPHRASE_BYTES = 12
        const val MAX_PASSPHRASE_BYTES = 1024
        const val MAX_KEYSET_BYTES = 64 * 1024
        private val DOMAIN_TAG = "SVAKA/v1/recovery-wrap\u0000".toByteArray(Charsets.US_ASCII)
    }
}

/** Test/policy helper: constant-time verification of a candidate passphrase (UC-10 "Test recovery passphrase"). */
object RecoveryPassphraseTest {
    fun verify(wrapper: RecoveryPassphraseWrapper, sealed: RecoveryPassphraseWrapper.SealedRecoveryKey, candidate: ByteArray): Boolean {
        return try {
            val opened = wrapper.open(sealed, candidate)
            opened.fill(0)
            true
        } catch (_: RecoveryPassphraseException) {
            false
        }
    }

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
}
