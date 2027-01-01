package com.svaka.messenger.transport

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Pure-DER self-signed P-256 X.509 v3 certificate for pinned TLS 1.3 peers (no BouncyCastle needed). */
object SelfSignedTlsCertificate {
    // ECDSA with SHA-256 OID 1.2.840.10045.4.3.2: SEQUENCE { OID, NULL }
    private val ECDSA_SHA256_ALG = byteArrayOf(
        0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02, 0x05, 0x00,
    )
    private val CN_OID = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)

    fun create(keyPair: KeyPair, commonName: String, validityDays: Long = 30, nowMs: Long = System.currentTimeMillis()): X509Certificate {
        require(commonName.isNotBlank() && commonName.toByteArray(Charsets.UTF_8).size <= 64) { "invalid CN" }
        val cnUtf8 = derTagged(0x0C, commonName.toByteArray(Charsets.UTF_8))
        val cnAttr = derSequence(CN_OID + cnUtf8)
        val name = derSequence(derTagged(0x31, cnAttr))
        val serialBytes = keyPair.public.encoded.copyOfRange(0, 16).also { it[0] = (it[0].toInt() and 0x7f).toByte() }
        if (serialBytes.all { it == 0.toByte() }) serialBytes[15] = 1
        val serial = derIntegerPositive(serialBytes)

        val fmt = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        val notBefore = derTagged(0x18, fmt.format(Date(nowMs - 60_000L)).toByteArray(Charsets.US_ASCII))
        val notAfter = derTagged(0x18, fmt.format(Date(nowMs + validityDays * 86_400_000L)).toByteArray(Charsets.US_ASCII))
        val validity = derSequence(notBefore + notAfter)
        val version3 = derTagged(0xA0, byteArrayOf(0x02, 0x01, 0x02))

        val tbs = derSequence(
            version3 + serial + ECDSA_SHA256_ALG + name + validity + name + keyPair.public.encoded,
        )
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(tbs)
        val sigDer = signer.sign()
        val bitString = derTagged(0x03, byteArrayOf(0x00) + sigDer)
        val certDer = derSequence(tbs + ECDSA_SHA256_ALG + bitString)
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(certDer.inputStream()) as X509Certificate
        cert.verify(keyPair.public)
        cert.checkValidity(Date(nowMs))
        return cert
    }

    fun spkiSha256(cert: X509Certificate): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)

    private fun derSequence(content: ByteArray) = derTagged(0x30, content)

    private fun derIntegerPositive(bytes: ByteArray): ByteArray {
        val clean = bytes.dropWhile { it == 0.toByte() }.toByteArray().let { if (it.isEmpty()) byteArrayOf(1) else it }
        val content = if (clean[0].toInt() and 0x80 != 0) byteArrayOf(0) + clean else clean
        return derTagged(0x02, content)
    }

    internal fun derTagged(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        when {
            content.size < 128 -> out.write(content.size)
            content.size <= 0xff -> {
                out.write(0x81)
                out.write(content.size)
            }
            else -> {
                out.write(0x82)
                out.write((content.size ushr 8) and 0xff)
                out.write(content.size and 0xff)
            }
        }
        out.write(content)
        return out.toByteArray()
    }
}

/** Cross-cert binding hardware P-256 device identity to software Ed25519 transport key and TLS SPKI hash. */
data class TransportCrossCert(
    val deviceId: ByteArray,
    val transportPubkeyEd25519: ByteArray,
    val tlsSpkiSha256: ByteArray,
    val issuedAtMs: Long,
    val expiryMs: Long,
    val signature: ByteArray,
) {
    init {
        require(deviceId.size == 32 && transportPubkeyEd25519.size == 32 && tlsSpkiSha256.size == 32)
        require(expiryMs > issuedAtMs) { "cross-cert expiry must exceed issue time" }
        require(signature.size == 64 && P256.wellFormedLowS(signature)) { "signature must be low-S 64B" }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1).put(2, deviceId).put(3, transportPubkeyEd25519)
            .put(4, tlsSpkiSha256).put(5, issuedAtMs).put(6, expiryMs).build(),
    )

    fun signingBytes(): ByteArray = DomainTags.TRANSPORT_CERT + encodeUnsigned()

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1).put(2, deviceId).put(3, transportPubkeyEd25519)
            .put(4, tlsSpkiSha256).put(5, issuedAtMs).put(6, expiryMs).put(7, signature).build(),
    )

    companion object {
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7)

        fun createSigned(
            deviceId: ByteArray,
            transportPub32: ByteArray,
            tlsSpkiSha256: ByteArray,
            issuedAtMs: Long,
            expiryMs: Long,
            signByKeystoreRoot: (ByteArray) -> ByteArray,
        ): TransportCrossCert {
            val u = TransportCrossCert(deviceId, transportPub32, tlsSpkiSha256, issuedAtMs, expiryMs, ByteArray(64) { 1 })
            return TransportCrossCert(deviceId, transportPub32, tlsSpkiSha256, issuedAtMs, expiryMs, signByKeystoreRoot(u.signingBytes()))
        }

        fun decodeAndVerify(bytes: ByteArray, deviceKeystorePubSec1: ByteArray, nowMs: Long): TransportCrossCert {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "cross-cert CBOR invalid", e)
            }
            map.requireFields(FIELDS)
            val issued = map.uint(5)
            val expiry = map.uint(6)
            if (issued > Long.MAX_VALUE.toULong() || expiry > Long.MAX_VALUE.toULong()) throw ProtocolException(ErrorCode.WIRE_MALFORMED, "timestamp overflow")
            val cert = try {
                TransportCrossCert(
                    map.bytesExact(2, 32), map.bytesExact(3, 32), map.bytesExact(4, 32),
                    issued.toLong(), expiry.toLong(), map.bytesExact(7, 64),
                )
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "cross-cert fields invalid", e)
            }
            if (deviceKeystorePubSec1.size != 65 || !P256.deviceId(deviceKeystorePubSec1).contentEquals(cert.deviceId)) {
                throw ProtocolException(ErrorCode.PEER_CERT_PIN_MISMATCH, "cross-cert deviceId not bound to hardware key")
            }
            if (!P256.verifyRaw(deviceKeystorePubSec1, cert.signingBytes(), cert.signature)) {
                throw ProtocolException(ErrorCode.PEER_CERT_PIN_MISMATCH, "cross-cert signature invalid")
            }
            if (nowMs > cert.expiryMs || cert.issuedAtMs > nowMs + 300_000L) {
                throw ProtocolException(ErrorCode.PEER_CERT_PIN_MISMATCH, "cross-cert expired or not yet valid")
            }
            return cert
        }
    }
}

/** Pinned SPKI X509TrustManager: accepts only exact SHA-256(SPKI DER) leaf within validity period. */
class PinnedSpkiTrustManager(private val expectedSpkiSha256: ByteArray) : javax.net.ssl.X509TrustManager {
    init {
        require(expectedSpkiSha256.size == 32) { "SPKI pin must be 32 bytes" }
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty()) throw java.security.cert.CertificateException("E-4002 empty peer chain")
        val leaf = chain[0]
        leaf.checkValidity()
        val spkiHash = MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded)
        if (!MessageDigest.isEqual(spkiHash, expectedSpkiSha256)) {
            throw java.security.cert.CertificateException("E-4002 PEER_CERT_PIN_MISMATCH SPKI mismatch")
        }
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        throw java.security.cert.CertificateException("client certificates not used in SVAKA peer transport")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}
