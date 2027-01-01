package com.svaka.messenger.crypto

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec

/**
 * SEC1 P-256 public-key decoding (compressed 33-byte / uncompressed 65-byte), raw low-S
 * ECDSA P-256 signatures (`r||s`, 64 bytes, §8.3.11), and `deviceId = SHA-256(uncompressed pub)`.
 */
object P256 {
    const val COMPRESSED_LENGTH = 33
    const val UNCOMPRESSED_LENGTH = 65
    const val SIGNATURE_LENGTH = 64
    const val DEVICE_ID_LENGTH = 32

    private const val CURVE_NAME = "secp256r1"

    private val params: java.security.spec.ECParameterSpec by lazy {
        val ap = java.security.AlgorithmParameters.getInstance("EC")
        ap.init(ECGenParameterSpec(CURVE_NAME))
        ap.getParameterSpec(java.security.spec.ECParameterSpec::class.java)
    }
    private val fp: ECFieldFp get() = params.curve.field as ECFieldFp
    private val p: BigInteger get() = fp.p
    private val a: BigInteger get() = params.curve.a
    private val b: BigInteger get() = params.curve.b

    data class PublicKeyMaterial(
        val uncompressed: ByteArray,
        val compressed: ByteArray,
        val jca: ECPublicKey,
    )

    fun params(): java.security.spec.ECParameterSpec = params

    fun generateKeyPair(random: SecureRandom = SecureRandom()): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(params, random)
        return gen.generateKeyPair()
    }

    /** Encodes any P-256 JCA public key into uncompressed + compressed SEC1. */
    fun encode(publicKey: PublicKey): PublicKeyMaterial {
        val ec = publicKey as? ECPublicKey ?: throw IllegalArgumentException("not an EC public key")
        val x = fixed32(ec.w.affineX)
        val y = fixed32(ec.w.affineY)
        val uncompressed = ByteArray(UNCOMPRESSED_LENGTH)
        uncompressed[0] = 0x04
        x.copyInto(uncompressed, 1)
        y.copyInto(uncompressed, 33)
        val compressed = ByteArray(COMPRESSED_LENGTH)
        compressed[0] = (if (ec.w.affineY.testBit(0)) 0x03 else 0x02).toByte()
        x.copyInto(compressed, 1)
        return PublicKeyMaterial(uncompressed, compressed, ec)
    }

    fun parseUncompressed(bytes: ByteArray): PublicKeyMaterial {
        require(bytes.size == UNCOMPRESSED_LENGTH && bytes[0] == 0x04.toByte()) {
            "P-256 uncompressed SEC1 key must be 65 bytes starting with 0x04"
        }
        val x = BigInteger(1, bytes.copyOfRange(1, 33))
        val y = BigInteger(1, bytes.copyOfRange(33, 65))
        return fromCoordinates(x, y)
    }

    fun parseCompressed(bytes: ByteArray): PublicKeyMaterial {
        require(bytes.size == COMPRESSED_LENGTH && (bytes[0] == 0x02.toByte() || bytes[0] == 0x03.toByte())) {
            "P-256 compressed SEC1 key must be 33 bytes starting with 0x02/0x03"
        }
        val x = BigInteger(1, bytes.copyOfRange(1, 33))
        require(x.signum() >= 0 && x < p) { "compressed key x out of range" }
        val rhs = (x.multiply(x).multiply(x).add(a.multiply(x)).add(b)).mod(p)
        // P-256 prime satisfies p ≡ 3 (mod 4); square root is rhs^((p+1)/4).
        var y = rhs.modPow(p.add(BigInteger.ONE).shiftRight(2), p)
        require(y.multiply(y).mod(p) == rhs) { "compressed key is not on P-256" }
        val odd = bytes[0] == 0x03.toByte()
        if (y.testBit(0) != odd) y = p.subtract(y).mod(p)
        return fromCoordinates(x, y)
    }

    /** Accepts either 33-byte compressed or 65-byte uncompressed SEC1. */
    fun parseSec1(bytes: ByteArray): PublicKeyMaterial = when {
        bytes.size == COMPRESSED_LENGTH -> parseCompressed(bytes)
        bytes.size == UNCOMPRESSED_LENGTH -> parseUncompressed(bytes)
        else -> throw IllegalArgumentException("SEC1 P-256 key must be 33 or 65 bytes")
    }

    /** `deviceId = SHA-256(uncompressed 65-byte SEC1 public key)`. */
    fun deviceId(uncompressed: ByteArray): ByteArray {
        require(uncompressed.size == UNCOMPRESSED_LENGTH) { "deviceId input must be uncompressed SEC1" }
        return MessageDigest.getInstance("SHA-256").digest(uncompressed)
    }

    fun deviceIdFromSec1(sec1: ByteArray): ByteArray = deviceId(parseSec1(sec1).uncompressed)

    /** Signs [message] with SHA256withECDSA and normalizes the 64-byte P1363 signature to low-S. */
    fun signRaw(privateKey: PrivateKey, message: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(message)
        val raw = EcdsaP1363.derToP1363Strict(signer.sign())
        return EcdsaP1363.normalizeLowS(raw)
    }

    /** Signs a pre-hashed 32-byte digest with NONEwithECDSA, returning low-S raw P1363. */
    fun signDigestRaw(privateKey: PrivateKey, digest: ByteArray): ByteArray {
        require(digest.size == 32) { "digest must be 32 bytes" }
        val signer = Signature.getInstance("NONEwithECDSA")
        signer.initSign(privateKey)
        signer.update(digest)
        val raw = EcdsaP1363.derToP1363Strict(signer.sign())
        return EcdsaP1363.normalizeLowS(raw)
    }

    /** Verifies a low-S raw 64-byte signature over [message] using SHA256withECDSA. */
    fun verifyRaw(publicKey: PublicKey, message: ByteArray, raw64: ByteArray): Boolean {
        if (!wellFormedLowS(raw64)) return false
        return try {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(publicKey)
            verifier.update(message)
            verifier.verify(EcdsaP1363.p1363ToDer(raw64))
        } catch (_: Exception) {
            false
        }
    }

    /** Verifies a low-S raw 64-byte signature over a pre-hashed 32-byte digest (NONEwithECDSA). */
    fun verifyDigestRaw(publicKey: PublicKey, digest: ByteArray, raw64: ByteArray): Boolean {
        if (digest.size != 32 || !wellFormedLowS(raw64)) return false
        return try {
            val verifier = Signature.getInstance("NONEwithECDSA")
            verifier.initVerify(publicKey)
            verifier.update(digest)
            verifier.verify(EcdsaP1363.p1363ToDer(raw64))
        } catch (_: Exception) {
            false
        }
    }

    fun verifyRaw(publicKeySec1: ByteArray, message: ByteArray, raw64: ByteArray): Boolean {
        val key = try {
            parseSec1(publicKeySec1)
        } catch (_: Exception) {
            return false
        }
        return verifyRaw(key.jca, message, raw64)
    }

    fun verifyDigestRaw(publicKeySec1: ByteArray, digest: ByteArray, raw64: ByteArray): Boolean {
        val key = try {
            parseSec1(publicKeySec1)
        } catch (_: Exception) {
            return false
        }
        return verifyDigestRaw(key.jca, digest, raw64)
    }

    /** Strict low-S check: signature must be 64 bytes with valid scalars and `s <= n/2`. */
    fun wellFormedLowS(raw64: ByteArray): Boolean {
        if (raw64.size != SIGNATURE_LENGTH) return false
        return try {
            EcdsaP1363.isLowS(raw64)
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    /** Encodes a PublicKey as X.509 SubjectPublicKeyInfo DER (used for recovery authority kit). */
    fun x509(publicKey: PublicKey): ByteArray = publicKey.encoded

    fun fromX509(encoded: ByteArray): PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded))

    private fun fromCoordinates(x: BigInteger, y: BigInteger): PublicKeyMaterial {
        val pf = fp.p
        require(x.signum() >= 0 && x < pf && y.signum() >= 0 && y < pf) { "point coordinates out of range" }
        val lhs = y.multiply(y).mod(pf)
        val rhs = x.multiply(x).multiply(x).add(a.multiply(x)).add(b).mod(pf)
        require(lhs == rhs) { "point is not on P-256" }
        val point = ECPoint(x, y)
        val pub = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, params)) as ECPublicKey
        return encode(pub)
    }

    private fun fixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        when {
            raw.size == 32 -> raw.copyInto(out)
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyInto(out, 0, 1, 33)
            raw.size < 32 -> raw.copyInto(out, 32 - raw.size)
            else -> throw IllegalArgumentException("coordinate does not fit 32 bytes")
        }
        return out
    }
}
