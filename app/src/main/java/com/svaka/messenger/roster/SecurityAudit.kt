package com.svaka.messenger.roster

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.SecurityEventEntity
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.WireFormatException
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.nullableBytes
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.util.Base64

/** Stable security audit event types (`security_events.event_type`, FF-20, domain tag `security-event`). */
enum class SecurityEventType(val wire: Int, val requiresUserAck: Boolean) {
    DEVICE_ADDED(1, false),
    DEVICE_REVOKED(2, true),
    MEMBER_REMOVED(3, true),
    ADMIN_PROMOTED(4, true),
    ADMIN_DEMOTED(5, true),
    INVITE_FAILED(6, false),
    INVITE_CONSUMED(7, false),
    ADMIN_RECOVERY_SUCCESSION(8, true),
    LOCAL_WIPE(9, true),
    KEY_CHANGED(10, true),
    CRL_STALE_WARNING(11, false),
    QUORUM_POLICY_CHANGED(12, true),
    SELF_LEAVE(13, true),
    PANIC_LOCK_TRIGGERED(14, false),
    ;

    companion object {
        fun fromWire(value: Int): SecurityEventType = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown security event type $value")
    }
}

/**
 * Append-only signed security audit record. Fields 1..7 unsigned, signature field 8 is a
 * 64-byte low-S ECDSA P-256 signature by originating device (or Recovery Authority) over
 * `DomainTags.SECURITY_EVENT || canonical(fields 1..7)`. Local-only non-attributable events
 * pass a `signature` produced by the local device key; `actorDeviceId` may be null when the
 * local actor isn't a roster device yet.
 */
data class SecurityAuditRecord(
    val eventId: ByteArray,
    val occurredAtMs: Long,
    val type: SecurityEventType,
    val actorDeviceId: ByteArray?,
    val subjectId: ByteArray?,
    val details: ByteArray,
    val signature: ByteArray,
) {
    init {
        require(eventId.size == 16) { "eventId must be 16 bytes" }
        require(occurredAtMs >= 0) { "occurredAtMs must be >= 0" }
        actorDeviceId?.let { require(it.size == 32) { "actorDeviceId must be 32 bytes" } }
        subjectId?.let { require(it.size in 1..64) { "subjectId length out of bounds" } }
        require(details.size <= MAX_DETAILS_BYTES) { "details too large" }
        require(signature.size == 64 && P256.wellFormedLowS(signature)) { "signature must be low-S 64B" }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1)
            .put(2, eventId)
            .put(3, occurredAtMs)
            .put(4, type.wire)
            .put(5, actorDeviceId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(6, subjectId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(7, details)
            .build(),
    )

    fun signingBytes(): ByteArray = DomainTags.SECURITY_EVENT + encodeUnsigned()

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1)
            .put(2, eventId)
            .put(3, occurredAtMs)
            .put(4, type.wire)
            .put(5, actorDeviceId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(6, subjectId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(7, details)
            .put(8, signature)
            .build(),
    )

    fun verifySignatureWith(publicKeySec1: ByteArray): Boolean =
        P256.verifyRaw(publicKeySec1, signingBytes(), signature)

    fun toEntity(): SecurityEventEntity = SecurityEventEntity(
        eventId = eventId.copyOf(),
        occurredAtMs = occurredAtMs,
        eventType = type.wire,
        actorDeviceId = actorDeviceId?.copyOf(),
        subjectId = subjectId?.copyOf(),
        eventCbor = encode(),
        acknowledgedAtMs = if (type.requiresUserAck) null else occurredAtMs,
    )

    companion object {
        const val MAX_DETAILS_BYTES = 8192
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8)

        fun create(
            eventId: ByteArray,
            occurredAtMs: Long,
            type: SecurityEventType,
            actorDeviceId: ByteArray?,
            subjectId: ByteArray?,
            details: ByteArray = ByteArray(0),
            sign: (ByteArray) -> ByteArray,
        ): SecurityAuditRecord {
            val unsigned = SecurityAuditRecord(
                eventId, occurredAtMs, type, actorDeviceId, subjectId, details, ByteArray(64) { 1 },
            )
            val sig = sign(unsigned.signingBytes())
            require(sig.size == 64 && P256.wellFormedLowS(sig))
            return unsigned.copyWithSig(sig)
        }

        private fun SecurityAuditRecord.copyWithSig(sig: ByteArray) =
            SecurityAuditRecord(eventId, occurredAtMs, type, actorDeviceId, subjectId, details, sig.copyOf())

        fun decode(bytes: ByteArray): SecurityAuditRecord {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "audit CBOR invalid", e)
            }
            map.requireFields(FIELDS)
            map.uintIn(1, 1u, 1u)
            val at = map.uint(3)
            if (at > Long.MAX_VALUE.toULong()) throw WireFormatException("occurredAtMs overflow")
            return SecurityAuditRecord(
                eventId = map.bytesExact(2, 16),
                occurredAtMs = at.toLong(),
                type = SecurityEventType.fromWire(map.uintIn(4, 1u, 64u).toInt()),
                actorDeviceId = map.nullableBytes(5),
                subjectId = map.nullableBytes(6),
                details = map.bytes(7),
                signature = map.bytesExact(8, 64),
            )
        }

        fun detailsOfAction(action: GovernanceAction, quorum: Int, reasonCode: String? = null): ByteArray {
            val b = CborMapBuilder().put(1, action.code).put(2, quorum)
            if (reasonCode != null) b.put(3, reasonCode.take(64))
            return CanonicalCbor.encode(b.build())
        }

        fun encodeBase64ForBackup(event: SecurityAuditRecord): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(event.encode())
    }
}
