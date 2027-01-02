package com.svaka.messenger.push

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.unifiedpush.android.connector.keys.KeyManager
import java.io.File
import java.math.BigInteger
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/** Public push target descriptor shared with peers for sending wakeups. */
data class PushCapability(
    val endpointUrl: String,
    val p256dhPub: ByteArray,
    val authSecret: ByteArray,
) {
    init {
        require(p256dhPub.size == 65 && p256dhPub[0] == 0x04.toByte()) { "p256dh must be 65B uncompressed SEC1" }
        require(authSecret.size == 16) { "auth secret must be 16B" }
        PushCrypto.validatePublicPoint(p256dhPub)
    }

    override fun equals(other: Any?): Boolean = other is PushCapability &&
        endpointUrl == other.endpointUrl && p256dhPub.contentEquals(other.p256dhPub) &&
        authSecret.contentEquals(other.authSecret)

    override fun hashCode(): Int = 31 * endpointUrl.hashCode() + p256dhPub.contentHashCode()
}

/** Receiver's own UnifiedPush subscription key material (never logged or written unencrypted). */
class PushSubscriptionSecrets(
    val uaPrivateScalar: ByteArray,
    val authSecret: ByteArray,
    val endpointUrl: String? = null,
    val uaPublic: ByteArray? = null,
) {
    init {
        require(uaPrivateScalar.size == 32) { "P-256 private scalar must be 32B" }
        require(authSecret.size == 16) { "auth secret must be 16B" }
        require(uaPublic == null || uaPublic.size == PushCrypto.PUBLIC_KEY_LENGTH) {
            "uaPublic must be ${PushCrypto.PUBLIC_KEY_LENGTH}B"
        }
    }

    fun effectiveUaPublic(): ByteArray = uaPublic ?: PushCrypto.publicPointFromScalar(uaPrivateScalar)

    fun wipe() {
        uaPrivateScalar.fill(0)
        authSecret.fill(0)
        uaPublic?.fill(0)
    }
}

interface PushKeyStore {
    fun save(instance: String, secrets: PushSubscriptionSecrets)

    fun updateEndpoint(instance: String, endpointUrl: String): PushSubscriptionSecrets?

    fun load(instance: String): PushSubscriptionSecrets?

    fun delete(instance: String)

    fun instances(): Set<String>
}

class InMemoryPushKeyStore : PushKeyStore {
    private val map = HashMap<String, PushSubscriptionSecrets>()

    @Synchronized override fun save(instance: String, secrets: PushSubscriptionSecrets) {
        map[instance]?.wipe()
        map[instance] = secrets
    }

    @Synchronized override fun updateEndpoint(instance: String, endpointUrl: String): PushSubscriptionSecrets? {
        val cur = map[instance] ?: return null
        val next = PushSubscriptionSecrets(cur.uaPrivateScalar.copyOf(), cur.authSecret.copyOf(), endpointUrl, cur.uaPublic?.copyOf())
        cur.wipe()
        map[instance] = next
        return next
    }

    @Synchronized override fun load(instance: String): PushSubscriptionSecrets? = map[instance]?.let {
        PushSubscriptionSecrets(it.uaPrivateScalar.copyOf(), it.authSecret.copyOf(), it.endpointUrl, it.uaPublic?.copyOf())
    }

    @Synchronized override fun delete(instance: String) {
        map.remove(instance)?.wipe()
    }

    @Synchronized override fun instances(): Set<String> = map.keys.toSet()
}

/**
 * Keystore-wrapped push subscription store: AES-256-GCM keys live in AndroidKeyStore with
 * `userAuthenticationRequired = false` so background push receipt can decrypt subscription keys
 * in Standard Mode without biometric unlock (FF-03). Each instance is a separate binary file.
 */
class KeystorePushKeyStore(
    context: Context,
    private val dir: File = File(context.filesDir, "push_subscriptions"),
    private val alias: String = "svaka.push.subscription.wrap",
    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) },
) : PushKeyStore {
    private val random = SecureRandom()
    private val appDir: File get() = dir.apply { mkdirs() }

    override fun save(instance: String, secrets: PushSubscriptionSecrets) {
        val plain = ByteArrayOutputStreamHolder.encode(secrets)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
            val ct = cipher.doFinal(plain)
            val out = File(appDir, fileName(instance))
            out.writeBytes(ivMarker(cipher.iv) + ct)
        } finally {
            Arrays.fill(plain, 0)
        }
    }

    override fun updateEndpoint(instance: String, endpointUrl: String): PushSubscriptionSecrets? {
        val cur = load(instance) ?: return null
        val next = PushSubscriptionSecrets(cur.uaPrivateScalar.copyOf(), cur.authSecret.copyOf(), endpointUrl, cur.uaPublic?.copyOf())
        cur.wipe()
        save(instance, next)
        return next
    }

    override fun load(instance: String): PushSubscriptionSecrets? {
        val f = File(appDir, fileName(instance))
        if (!f.isFile) return null
        val bytes = f.readBytes()
        if (bytes.size < 13) return null
        val ivLen = bytes[0].toInt() and 0xff
        val iv = bytes.copyOfRange(1, 1 + ivLen)
        val ct = bytes.copyOfRange(1 + ivLen, bytes.size)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, iv))
            val plain = cipher.doFinal(ct)
            try {
                ByteArrayOutputStreamHolder.decode(plain)
            } finally {
                Arrays.fill(plain, 0)
            }
        } catch (_: Exception) {
            null
        }
    }

    override fun delete(instance: String) {
        File(appDir, fileName(instance)).delete()
    }

    override fun instances(): Set<String> =
        appDir.listFiles()?.mapNotNull { f -> f.name.removeSuffix(".bin").takeIf { f.name.endsWith(".bin") } }?.toSet() ?: emptySet()

    private fun wrapKey(): java.security.Key {
        keyStore.getKey(alias, null)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(false).setRandomizedEncryptionRequired(true).build(),
        )
        return gen.generateKey()
    }

    private fun ivMarker(iv: ByteArray): ByteArray = byteArrayOf(iv.size.toByte()) + iv

    private fun fileName(instance: String): String {
        require(instance.matches(Regex("^[A-Za-z0-9_.-]{1,64}$"))) { "invalid push instance name" }
        return "$instance.bin"
    }

    private object ByteArrayOutputStreamHolder {
        fun encode(s: PushSubscriptionSecrets): ByteArray {
            val urlBytes = s.endpointUrl?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
            require(urlBytes.size <= 2048)
            val out = java.io.ByteArrayOutputStream()
            out.write(s.uaPrivateScalar)
            out.write(s.authSecret)
            out.write(byteArrayOf(((urlBytes.size ushr 8) and 0xff).toByte(), (urlBytes.size and 0xff).toByte()))
            out.write(urlBytes)
            return out.toByteArray()
        }

        fun decode(bytes: ByteArray): PushSubscriptionSecrets {
            require(bytes.size >= 50) { "short push secret blob" }
            val scalar = bytes.copyOfRange(0, 32)
            val auth = bytes.copyOfRange(32, 48)
            val ulen = ((bytes[48].toInt() and 0xff) shl 8) or (bytes[49].toInt() and 0xff)
            require(50 + ulen == bytes.size) { "bad push secret url length" }
            val url = if (ulen > 0) String(bytes.copyOfRange(50, 50 + ulen), Charsets.UTF_8) else null
            return PushSubscriptionSecrets(scalar, auth, url)
        }
    }
}

/** UnifiedPush `KeyManager` backed by our tested RFC 8291 `PushCrypto` and `PushKeyStore`. */
class SvakaPushKeyManager(
    private val store: PushKeyStore,
    private val random: SecureRandom = SecureRandom(),
) : KeyManager {
    override fun decrypt(instance: String, message: ByteArray): ByteArray {
        val secrets = store.load(instance) ?: return ByteArray(0)
        return try {
            PushCrypto.decrypt(message, secrets.uaPrivateScalar, secrets.effectiveUaPublic(), secrets.authSecret)
        } catch (_: Exception) {
            ByteArray(0)
        } finally {
            secrets.wipe()
        }
    }

    override fun generate(instance: String) {
        require(instance.matches(Regex("^[A-Za-z0-9_.-]{1,64}$"))) { "invalid instance name" }
        store.load(instance)?.let { existing ->
            existing.wipe()
            return // never rotate keys on re-register unless explicitly deleted
        }
        val scalar = generateScalar()
        val auth = ByteArray(16).also { random.nextBytes(it) }
        val uaPublic = PushCrypto.publicPointFromScalar(scalar)
        store.save(instance, PushSubscriptionSecrets(scalar, auth, null, uaPublic))
        scalar.fill(0)
        auth.fill(0)
        uaPublic.fill(0)
    }

    override fun getPublicKeySet(instance: String): org.unifiedpush.android.connector.data.PublicKeySet? {
        val s = store.load(instance) ?: return null
        return try {
            val pub = s.effectiveUaPublic()
            val enc = Base64.getUrlEncoder().withoutPadding()
            org.unifiedpush.android.connector.data.PublicKeySet(enc.encodeToString(pub), enc.encodeToString(s.authSecret))
        } finally {
            s.wipe()
        }
    }

    override fun exists(instance: String): Boolean = store.load(instance)?.let {
        it.wipe()
        true
    } ?: false

    override fun delete(instance: String) = store.delete(instance)

    private fun generateScalar(): ByteArray {
        val order = com.svaka.messenger.crypto.EcdsaP1363.N
        while (true) {
            val candidate = BigInteger(256, random)
            if (candidate.signum() > 0 && candidate < order.subtract(BigInteger.ONE)) {
                val out = ByteArray(32)
                val raw = candidate.toByteArray()
                when {
                    raw.size == 32 -> raw.copyInto(out)
                    raw.size == 33 && raw[0] == 0.toByte() -> raw.copyInto(out, 0, 1, 33)
                    else -> raw.copyInto(out, 32 - raw.size)
                }
                return out
            }
        }
    }
}
