package com.svaka.messenger.transport

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.security.MessageDigest

/**
 * Outer `RelayEnvelope` (productmap §8.3.7). Transport signature is 64-byte Ed25519 over
 * `DomainTags.RELAY_ENVELOPE || canonical(fields 1..6)` by origin's software transport key
 * (cross-certified by the hardware P-256 Keystore device key).
 */
data class RelayEnvelope(
    val groupTag: ByteArray,
    val originDeviceId: ByteArray,
    val originSeq: Long,
    val expiryUnixSec: Long,
    val mlsCiphertextBytes: ByteArray,
    val transportSignature: ByteArray,
) {
    init {
        require(groupTag.size == 16) { "groupTag must be 16 bytes" }
        require(originDeviceId.size == 32) { "originDeviceId must be 32 bytes" }
        require(originSeq >= 1) { "originSeq must be >= 1" }
        require(expiryUnixSec > 0) { "expiryUnixSec must be positive" }
        require(mlsCiphertextBytes.isNotEmpty() && mlsCiphertextBytes.size <= MAX_CIPHERTEXT_BYTES) {
            "mlsCiphertextBytes length out of bounds"
        }
        require(transportSignature.size == 64) { "transportSignature must be 64 bytes" }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, groupTag)
            .put(3, originDeviceId)
            .put(4, originSeq)
            .put(5, expiryUnixSec)
            .put(6, mlsCiphertextBytes)
            .build(),
    )

    fun signingBytes(): ByteArray = DomainTags.RELAY_ENVELOPE + encodeUnsigned()

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, groupTag)
            .put(3, originDeviceId)
            .put(4, originSeq)
            .put(5, expiryUnixSec)
            .put(6, mlsCiphertextBytes)
            .put(7, transportSignature)
            .build(),
    )

    fun envelopeHash(): ByteArray = MessageDigest.getInstance("SHA-256").digest(encode())

    /** Receiver clamps expiry to `min(receivedWallNow + 72h, expiryUnixSec)`. */
    fun clampedExpiryUnixSec(nowUnixSec: Long): Long =
        minOf(nowUnixSec + MAX_RELAY_TTL_SEC, expiryUnixSec)

    companion object {
        const val VERSION = 1
        const val MAX_CIPHERTEXT_BYTES = 256 * 1024
        const val MAX_ENVELOPE_BYTES = MAX_CIPHERTEXT_BYTES + 1024
        const val MAX_RELAY_TTL_SEC = 72L * 3600L
        const val MAX_CLOCK_SKEW_SEC = 60L
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7)

        fun createWithSigner(
            groupTag: ByteArray,
            originDeviceId: ByteArray,
            originSeq: Long,
            expiryUnixSec: Long,
            mlsCiphertextBytes: ByteArray,
            sign: (ByteArray) -> ByteArray,
        ): RelayEnvelope {
            val unsigned = RelayEnvelope(
                groupTag, originDeviceId, originSeq, expiryUnixSec, mlsCiphertextBytes, ByteArray(64),
            )
            val sig = sign(unsigned.signingBytes())
            require(sig.size == 64) { "transport signature must be 64 bytes" }
            return RelayEnvelope(groupTag, originDeviceId, originSeq, expiryUnixSec, mlsCiphertextBytes, sig)
        }

        fun createSigned(
            groupTag: ByteArray,
            originDeviceId: ByteArray,
            originSeq: Long,
            expiryUnixSec: Long,
            mlsCiphertextBytes: ByteArray,
            transportPrivateSeed32: ByteArray,
        ): RelayEnvelope {
            val unsigned = RelayEnvelope(
                groupTag, originDeviceId, originSeq, expiryUnixSec, mlsCiphertextBytes, ByteArray(64),
            )
            val sig = Ed25519Transport.sign(transportPrivateSeed32, unsigned.signingBytes())
            return RelayEnvelope(groupTag, originDeviceId, originSeq, expiryUnixSec, mlsCiphertextBytes, sig)
        }

        /**
         * Strict canonical decode + expiry + active origin transport key + Ed25519 signature check.
         * `transportPublicKeyFor` returns raw 32-byte transport public key for an ACTIVE roster
         * origin device (or null if revoked/unknown -> rejected).
         */
        fun decodeAndVerify(
            bytes: ByteArray,
            nowUnixSec: Long,
            transportPublicKeyFor: (ByteArray) -> ByteArray?,
            skewSec: Long = MAX_CLOCK_SKEW_SEC,
        ): RelayEnvelope {
            if (bytes.size > MAX_ENVELOPE_BYTES) {
                throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "relay envelope exceeds cap before decode")
            }
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "relay envelope CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                map.uintIn(1, 1u, 1u)
                val seq = map.uint(4)
                val exp = map.uint(5)
                if (seq > Long.MAX_VALUE.toULong() || exp > Long.MAX_VALUE.toULong()) {
                    throw IllegalArgumentException("integer overflow")
                }
                val cipher = map.bytes(6)
                if (cipher.size > MAX_CIPHERTEXT_BYTES) throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "ciphertext too large")
                val env = RelayEnvelope(
                    groupTag = map.bytesExact(2, 16),
                    originDeviceId = map.bytesExact(3, 32),
                    originSeq = seq.toLong(),
                    expiryUnixSec = exp.toLong(),
                    mlsCiphertextBytes = cipher,
                    transportSignature = map.bytesExact(7, 64),
                )
                // Past TTL rejected (allow only positive skew for slightly stale sender clocks? No: expiry is hard deadline).
                if (nowUnixSec > env.expiryUnixSec + skewSec) {
                    throw ProtocolException(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED, "relay envelope past TTL")
                }
                val pub = transportPublicKeyFor(env.originDeviceId)
                    ?: throw ProtocolException(ErrorCode.MLS_POLICY_REJECTED, "origin device not an active transport key owner")
                if (!Ed25519Transport.verify(pub, env.signingBytes(), env.transportSignature)) {
                    throw ProtocolException(ErrorCode.WIRE_MALFORMED, "relay transport signature invalid")
                }
                return env
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid relay envelope fields: ${e.message}", e)
            }
        }
    }
}

/** Bounded relay cache policy constants (§6.2, Algorithm E). */
object RelayCachePolicy {
    const val RELAY_TTL_SEC = 72L * 3600L
    const val MAX_CACHE_BYTES = 100L * 1024 * 1024
    val OUTBOX_LIFETIME_DAYS_OPTIONS: Set<Int> = setOf(3, 7, 14)
    const val DEFAULT_OUTBOX_LIFETIME_DAYS = 14

    fun validateOutboxLifetimeDays(days: Int) {
        require(days in OUTBOX_LIFETIME_DAYS_OPTIONS) { "outbox lifetime must be 3, 7 or 14 days" }
    }

    /**
     * Conservative contiguous floor advance on eviction: advances across sequences starting at
     * `currentFloor` that are all in `evictedSeqs`; never skips a gap (`oldestEvictedSeq + 1` would
     * otherwise mark a missing middle sequence as permanently evicted).
     */
    fun advanceFloorAfterEviction(currentFloor: Long, evictedSeqs: Set<Long>): Long {
        require(currentFloor >= 1)
        var floor = currentFloor
        while (evictedSeqs.contains(floor)) floor++
        return floor
    }
}
