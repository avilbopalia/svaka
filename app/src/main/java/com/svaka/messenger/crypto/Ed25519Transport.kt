package com.svaka.messenger.crypto

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import java.math.BigInteger
import java.security.MessageDigest

/**
 * Ed25519 transport keys (32-byte raw public key / 32-byte private seed).
 * Signing and verification use Tink's Ed25519 primitives so minSdk 30 works
 * without requiring JCA `Ed25519` provider availability.
 */
object Ed25519Transport {
    const val PUBLIC_KEY_BYTES = 32
    const val PRIVATE_SEED_BYTES = 32
    const val SIGNATURE_BYTES = 64

    private val X509_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )

    data class KeyPair(
        val publicKey: ByteArray,
        val privateSeed: ByteArray,
    ) {
        init {
            require(publicKey.size == PUBLIC_KEY_BYTES) { "publicKey must be 32 bytes" }
            require(privateSeed.size == PRIVATE_SEED_BYTES) { "privateSeed must be 32 bytes" }
        }

        override fun equals(other: Any?): Boolean =
            other is KeyPair && publicKey.contentEquals(other.publicKey) && privateSeed.contentEquals(other.privateSeed)

        override fun hashCode(): Int = 31 * publicKey.contentHashCode() + privateSeed.contentHashCode()

        fun wipe() {
            privateSeed.fill(0)
        }
    }

    fun generate(): KeyPair {
        val seed = ByteArray(PRIVATE_SEED_BYTES).also { java.security.SecureRandom().nextBytes(it) }
        return KeyPair(publicKey = publicFromSeed(seed), privateSeed = seed)
    }

    /** Derives the 32-byte Ed25519 public key from a 32-byte RFC 8032 seed. */
    fun publicFromSeed(privateSeed: ByteArray): ByteArray {
        require(privateSeed.size == PRIVATE_SEED_BYTES) { "seed must be 32 bytes" }
        val digest = MessageDigest.getInstance("SHA-512").digest(privateSeed)
        val scalarBytes = digest.copyOfRange(0, 32)
        scalarBytes[0] = (scalarBytes[0].toInt() and 248).toByte()
        scalarBytes[31] = (scalarBytes[31].toInt() and 63).toByte()
        scalarBytes[31] = (scalarBytes[31].toInt() or 64).toByte()
        var scalar = BigInteger.ZERO
        for (i in scalarBytes.size - 1 downTo 0) {
            scalar = scalar.shiftLeft(8).or((scalarBytes[i].toInt() and 0xff).toBigInteger())
        }
        return edwardsEncodeBase(scalar)
    }

    fun sign(privateSeed: ByteArray, message: ByteArray): ByteArray {
        require(privateSeed.size == PRIVATE_SEED_BYTES) { "seed must be 32 bytes" }
        return Ed25519Sign(privateSeed).sign(message)
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_BYTES || signature.size != SIGNATURE_BYTES) return false
        return try {
            Ed25519Verify(publicKey).verify(signature, message)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun fromX509(spki: ByteArray): ByteArray {
        require(spki.size == 44 && spki.copyOfRange(0, 12).contentEquals(X509_PREFIX)) {
            "not an Ed25519 SubjectPublicKeyInfo"
        }
        return spki.copyOfRange(12, 44)
    }

    fun toX509(rawPublic32: ByteArray): ByteArray {
        require(rawPublic32.size == PUBLIC_KEY_BYTES) { "public key must be 32 bytes" }
        return X509_PREFIX + rawPublic32
    }

    fun publicKeyFromJca(key: java.security.PublicKey): ByteArray = fromX509(key.encoded)

    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val D: BigInteger = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P)
    private val SQRT_M1: BigInteger = BigInteger.valueOf(2).modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)
    private val BASE_Y: BigInteger = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)
    private val BASE_X: BigInteger = run {
        val y2 = BASE_Y.multiply(BASE_Y).mod(P)
        val x2 = y2.subtract(BigInteger.ONE).multiply(D.multiply(y2).add(BigInteger.ONE).mod(P).modInverse(P)).mod(P)
        var x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P)
        if (x.multiply(x).mod(P) != x2) x = x.multiply(SQRT_M1).mod(P)
        if (x.testBit(0)) x = P.subtract(x)
        x
    }

    private fun edwardsEncodeBase(scalar: BigInteger): ByteArray {
        val bt = BASE_X.multiply(BASE_Y).mod(P)
        var accX = BigInteger.ZERO
        var accY = BigInteger.ONE
        var accZ = BigInteger.ONE
        var accT = BigInteger.ZERO
        var curX = BASE_X
        var curY = BASE_Y
        var curZ = BigInteger.ONE
        var curT = bt
        val s = scalar.and(BigInteger.ONE.shiftLeft(255).subtract(BigInteger.ONE))
        for (i in 0 until 256) {
            if (s.testBit(i)) {
                val r = edwardsAdd(accX, accY, accZ, accT, curX, curY, curZ, curT)
                accX = r[0]
                accY = r[1]
                accZ = r[2]
                accT = r[3]
            }
            val q = edwardsAdd(curX, curY, curZ, curT, curX, curY, curZ, curT)
            curX = q[0]
            curY = q[1]
            curZ = q[2]
            curT = q[3]
        }
        val zInv = accZ.modInverse(P)
        val ax = accX.multiply(zInv).mod(P)
        val ay = accY.multiply(zInv).mod(P)
        val out = ByteArray(32)
        val raw = ay.toByteArray()
        for (i in 0 until 32) {
            val src = raw.size - 1 - i
            out[i] = if (src >= 0) raw[src] else 0
        }
        out[31] = (out[31].toInt() or (if (ax.testBit(0)) 0x80 else 0)).toByte()
        return out
    }

    private fun edwardsAdd(
        x1: BigInteger, y1: BigInteger, z1: BigInteger, t1: BigInteger,
        x2: BigInteger, y2: BigInteger, z2: BigInteger, t2: BigInteger,
    ): List<BigInteger> {
        val a = y1.subtract(x1).multiply(y2.subtract(x2)).mod(P)
        val b = y1.add(x1).multiply(y2.add(x2)).mod(P)
        val c = t1.shiftLeft(1).multiply(D).multiply(t2).mod(P)
        val dd = z1.shiftLeft(1).multiply(z2).mod(P)
        val e = b.subtract(a).mod(P)
        val f = dd.subtract(c).mod(P)
        val g = dd.add(c).mod(P)
        val h = b.add(a).mod(P)
        return listOf(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P))
    }
}
