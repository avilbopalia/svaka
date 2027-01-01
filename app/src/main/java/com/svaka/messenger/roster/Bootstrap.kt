package com.svaka.messenger.roster

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * `BootstrapHello` sent over the QR-pinned TLS 1.3 channel (productmap §8.3.3):
 * `{ inviteId, joinClientNonce, joinerKeystorePubSec1(65B), joinerPopSig(64B) }`.
 *
 * PoP signature: `Sig_JoinerKeystore(SHA256("SVAKA/v1/device-pop\0" || inviteId ||
 * joinClientNonce || joinerKeystorePubSec1))` — a raw-digest ECDSA P-256 signature
 * (NONEwithECDSA, low-S; verified with [P256.verifyDigestRaw]).
 */
data class BootstrapHello(
    val inviteId: ByteArray,
    val joinClientNonce: ByteArray,
    val joinerKeystorePubSec1: ByteArray,
    val joinerPopSignature: ByteArray,
) {
    init {
        require(inviteId.size == 16) { "inviteId must be 16 bytes" }
        require(joinClientNonce.size == 32) { "joinClientNonce must be 32 bytes" }
        require(joinerKeystorePubSec1.size == P256.UNCOMPRESSED_LENGTH && joinerKeystorePubSec1[0] == 0x04.toByte()) {
            "joinerKeystorePubSec1 must be 65-byte uncompressed SEC1"
        }
        P256.parseUncompressed(joinerKeystorePubSec1)
        require(joinerPopSignature.size == P256.SIGNATURE_LENGTH) { "joinerPopSignature must be 64 bytes" }
        require(P256.wellFormedLowS(joinerPopSignature)) { "joinerPopSignature must be low-S" }
    }

    /** Canonical CBOR of fields 1..3 (without signature). */
    fun withoutSignatureBytes(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, inviteId)
            .put(2, joinClientNonce)
            .put(3, joinerKeystorePubSec1)
            .build(),
    )

    /** Canonical CBOR of fields 1..4 including signature. */
    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, inviteId)
            .put(2, joinClientNonce)
            .put(3, joinerKeystorePubSec1)
            .put(4, joinerPopSignature)
            .build(),
    )

    /** Digest signed for PoP: `SHA-256("SVAKA/v1/device-pop\0" || inviteId || joinClientNonce || pub)`. */
    fun popDigest(): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(DomainTags.DEVICE_POP)
        md.update(inviteId)
        md.update(joinClientNonce)
        md.update(joinerKeystorePubSec1)
        return md.digest()
    }

    fun verifyPop(): Boolean = P256.verifyDigestRaw(joinerKeystorePubSec1, popDigest(), joinerPopSignature)

    val joinerDeviceId: ByteArray get() = P256.deviceId(joinerKeystorePubSec1)

    companion object {
        private val FIELDS = setOf(1, 2, 3, 4)

        fun create(
            inviteId: ByteArray,
            joinClientNonce: ByteArray,
            joinerKeystorePubSec1: ByteArray,
            signDigest: (ByteArray) -> ByteArray,
        ): BootstrapHello {
            val unsigned = BootstrapHello(
                inviteId,
                joinClientNonce,
                joinerKeystorePubSec1,
                ByteArray(P256.SIGNATURE_LENGTH) { 1 },
            )
            val sig = signDigest(unsigned.popDigest())
            return unsigned.copy(joinerPopSignature = sig.copyOf())
        }

        /** Strict canonical decoder; verifies PoP and invite binding. */
        fun decodeAndVerify(bytes: ByteArray, expectedInviteId: ByteArray): BootstrapHello {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "hello CBOR malformed", e)
            }
            try {
                map.requireFields(FIELDS)
                val hello = BootstrapHello(
                    inviteId = map.bytesExact(1, 16),
                    joinClientNonce = map.bytesExact(2, 32),
                    joinerKeystorePubSec1 = map.bytesExact(3, P256.UNCOMPRESSED_LENGTH),
                    joinerPopSignature = map.bytesExact(4, P256.SIGNATURE_LENGTH),
                )
                if (!MessageDigest.isEqual(hello.inviteId, expectedInviteId)) {
                    throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "hello invite id mismatch")
                }
                if (!hello.verifyPop()) {
                    throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "joiner PoP signature invalid")
                }
                return hello
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid hello fields: ${e.message}", e)
            }
        }
    }
}

/**
 * Portable bootstrap transcript and HKDF-HMAC mutual proofs (productmap §8.3.3).
 * No JSSE TLS exporter dependency: binds exact QR bytes, exact server certificate DER,
 * admin server nonce, and canonical hello fields.
 */
object BootstrapProof {
    private val TRANSCRIPT_TAG = "SVAKA/v1/bootstrap-transcript\u0000".toByteArray(Charsets.US_ASCII)
    private val INFO_JOINER = "SVAKA/v1/bootstrap/proof/joiner".toByteArray(Charsets.US_ASCII)
    private val INFO_ADMIN = "SVAKA/v1/bootstrap/proof/admin".toByteArray(Charsets.US_ASCII)
    const val PROOF_BYTES = 32
    const val NONCE_BYTES = 32

    /** Exact TLS certificate bytes bound into the transcript. */
    fun transcriptHash(
        exactQrInviteBytes: ByteArray,
        exactServerCertDer: ByteArray,
        adminServerNonce: ByteArray,
        helloWithoutSignatureBytes: ByteArray,
    ): ByteArray {
        require(exactQrInviteBytes.isNotEmpty()) { "QR bytes required" }
        require(exactServerCertDer.isNotEmpty()) { "server certificate required" }
        require(adminServerNonce.size == NONCE_BYTES) { "adminServerNonce must be 32 bytes" }
        require(helloWithoutSignatureBytes.isNotEmpty()) { "hello bytes required" }
        val sha = MessageDigest.getInstance("SHA-256")
        val md = MessageDigest.getInstance("SHA-256")
        md.update(TRANSCRIPT_TAG)
        md.update(sha.digest(exactQrInviteBytes))
        md.update(sha.digest(exactServerCertDer))
        md.update(adminServerNonce)
        md.update(sha.digest(helloWithoutSignatureBytes))
        return md.digest()
    }

    /** `PRK = HMAC-SHA-256(key = inviteId, msg = inviteSecret)` (HKDF-Extract, salt=inviteId). */
    fun extract(inviteId: ByteArray, inviteSecret: ByteArray): ByteArray {
        require(inviteId.size == 16) { "inviteId must be 16 bytes" }
        require(inviteSecret.size == 32) { "inviteSecret must be 32 bytes" }
        return hmac(inviteId, inviteSecret)
    }

    fun joinerKey(inviteId: ByteArray, inviteSecret: ByteArray): ByteArray =
        hkdfExpand(extract(inviteId, inviteSecret), INFO_JOINER, PROOF_BYTES)

    fun adminKey(inviteId: ByteArray, inviteSecret: ByteArray): ByteArray =
        hkdfExpand(extract(inviteId, inviteSecret), INFO_ADMIN, PROOF_BYTES)

    fun joinerProof(inviteId: ByteArray, inviteSecret: ByteArray, transcriptHash: ByteArray): ByteArray {
        require(transcriptHash.size == 32) { "transcriptHash must be 32 bytes" }
        return hmac(joinerKey(inviteId, inviteSecret), transcriptHash)
    }

    fun adminProof(inviteId: ByteArray, inviteSecret: ByteArray, transcriptHash: ByteArray): ByteArray {
        require(transcriptHash.size == 32) { "transcriptHash must be 32 bytes" }
        return hmac(adminKey(inviteId, inviteSecret), transcriptHash)
    }

    fun verifyJoinerProof(
        inviteId: ByteArray,
        inviteSecret: ByteArray,
        transcriptHash: ByteArray,
        received: ByteArray,
    ): Boolean = MessageDigest.isEqual(joinerProof(inviteId, inviteSecret, transcriptHash), received)

    fun verifyAdminProof(
        inviteId: ByteArray,
        inviteSecret: ByteArray,
        transcriptHash: ByteArray,
        received: ByteArray,
    ): Boolean = MessageDigest.isEqual(adminProof(inviteId, inviteSecret, transcriptHash), received)

    private fun hmac(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }

    /** RFC 5869 HKDF-Expand with info strings that fit in a single 32-byte block (L <= 32). */
    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..32) { "single-block HKDF only" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        mac.update(info)
        mac.update(1.toByte())
        return mac.doFinal().copyOf(length)
    }
}

/** Sequence-numbered record framing inside the TLS bootstrap session (uint64 BE, strictly +1). */
object BootstrapRecordFraming {
    const val SEQUENCE_BYTES = 8

    fun encode(sequence: Long, payload: ByteArray): ByteArray {
        require(sequence >= 1) { "record sequence starts at 1" }
        require(payload.isNotEmpty() && payload.size <= MAX_RECORD_BYTES) { "record payload size out of bounds" }
        val out = ByteArrayOutputStream(SEQUENCE_BYTES + payload.size)
        for (shift in 56 downTo 0 step 8) out.write(((sequence ushr shift) and 0xff).toInt())
        out.write(payload)
        return out.toByteArray()
    }

    fun decodeSequence(frame: ByteArray): Long {
        require(frame.size > SEQUENCE_BYTES) { "record frame too short" }
        require(frame.size <= SEQUENCE_BYTES + MAX_RECORD_BYTES) { "record frame too large" }
        var value = 0L
        for (i in 0 until SEQUENCE_BYTES) {
            value = (value shl 8) or (frame[i].toLong() and 0xff)
        }
        require(value >= 1) { "sequence must be >= 1" }
        return value
    }

    fun payload(frame: ByteArray): ByteArray {
        decodeSequence(frame)
        return frame.copyOfRange(SEQUENCE_BYTES, frame.size)
    }

    const val MAX_RECORD_BYTES = 256 * 1024
}

/** Receiver-side replay/reorder guard for one direction of a sequenced TLS bootstrap session. */
class BootstrapSequenceGuard {
    private var expected: Long = 1

    @Synchronized
    fun accept(sequence: Long) {
        if (sequence != expected) {
            throw ProtocolException(
                ErrorCode.WIRE_MALFORMED,
                "bootstrap record sequence $sequence != expected $expected",
            )
        }
        expected = if (expected == Long.MAX_VALUE) Long.MAX_VALUE else expected + 1
    }

    @Synchronized
    fun expectedNext(): Long = expected
}
