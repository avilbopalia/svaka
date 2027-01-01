package com.svaka.messenger.push

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.Ed25519Transport

/**
 * Inner `PushTicket` (LLD §8.3.9) — the plaintext carried inside an RFC 8291 push body.
 *
 * Fixed-width big-endian layout:
 *
 * ```
 * offset  size  field
 *      0     1  version          = 1
 *      1    16  ticketId         SecureRandom, replay-database key
 *     17     1  kind             see [Kind]
 *     18    32  originDeviceId   roster device that originated the ticket
 *     50    16  callSessionId    present only when kind == CALL_INVITE
 *     66     8  createdAtUnixSec uint64 seconds since the Unix epoch
 *     74     2  endpointHintsLen uint16, <= [MAX_ENDPOINT_HINTS]
 *     76   0-512 endpointHints   compact binary hints
 *           64  signature        Ed25519 over domain tag + fields 1..7
 * ```
 *
 * Fixed size is 124 octets (140 for `CALL_INVITE`), well below the 3,055-octet ticket budget of
 * a single `rs=3072` record. No secret material is held by this type and [toString] prints only
 * field lengths and identifiers.
 */
class PushTicket(
    /** 16-octet unique ticket identifier; the receiver's replay-database key. */
    val ticketId: ByteArray,
    /** Message kind. */
    val kind: Kind,
    /** 32-octet device id of the originator; must be in the receiver's roster. */
    val originDeviceId: ByteArray,
    /** 16-octet call session id, required for [Kind.CALL_INVITE] and forbidden otherwise. */
    val callSessionId: ByteArray?,
    /** Creation time in Unix seconds; the receiver checks the freshness window. */
    val createdAtUnixSec: Long,
    /** Optional compact binary connect hints, at most [MAX_ENDPOINT_HINTS] octets. */
    val endpointHints: ByteArray,
    /** 64-octet Ed25519 signature by the origin over the domain tag and fields 1..7. */
    val signature: ByteArray,
) {
    init {
        require(ticketId.size == TICKET_ID_LENGTH) {
            "ticketId must be $TICKET_ID_LENGTH octets, was ${ticketId.size}"
        }
        require(originDeviceId.size == ORIGIN_DEVICE_ID_LENGTH) {
            "originDeviceId must be $ORIGIN_DEVICE_ID_LENGTH octets, was ${originDeviceId.size}"
        }
        require(signature.size == SIGNATURE_LENGTH) {
            "signature must be $SIGNATURE_LENGTH octets, was ${signature.size}"
        }
        require(endpointHints.size <= MAX_ENDPOINT_HINTS) {
            "endpointHints of ${endpointHints.size} octets exceeds the $MAX_ENDPOINT_HINTS octet maximum"
        }
        require(createdAtUnixSec >= 0) {
            "createdAtUnixSec must not be negative, was $createdAtUnixSec"
        }
        if (kind == Kind.CALL_INVITE) {
            require(callSessionId?.size == CALL_SESSION_ID_LENGTH) {
                "callSessionId must be $CALL_SESSION_ID_LENGTH octets for ${Kind.CALL_INVITE}"
            }
        } else {
            require(callSessionId == null) {
                "callSessionId is only valid for ${Kind.CALL_INVITE}, was ${kind.name}"
            }
        }
    }

    /** Canonical encoded length of this ticket, including the two-byte hints length. */
    val encodedLength: Int
        get() = fixedLength + endpointHints.size

    private val fixedLength: Int
        get() = 1 + TICKET_ID_LENGTH + 1 + ORIGIN_DEVICE_ID_LENGTH +
            (if (kind == Kind.CALL_INVITE) CALL_SESSION_ID_LENGTH else 0) +
            8 + 2 + SIGNATURE_LENGTH

    /** Fields 1..7 canonical bytes (without signature) — input to the Ed25519 signature. */
    fun fieldsBytes(): ByteArray {
        val full = encode()
        return full.copyOfRange(0, full.size - SIGNATURE_LENGTH)
    }

    /** Bytes signed by origin transport Ed25519 key: `DomainTags.PUSH_TICKET || fields 1..7`. */
    fun signingBytes(): ByteArray = DomainTags.PUSH_TICKET + fieldsBytes()

    /** Encodes the ticket to its canonical big-endian byte layout. */
    fun encode(): ByteArray {
        val out = ByteArray(encodedLength)
        var offset = 0
        out[offset++] = VERSION
        System.arraycopy(ticketId, 0, out, offset, TICKET_ID_LENGTH)
        offset += TICKET_ID_LENGTH
        out[offset++] = kind.code.toByte()
        System.arraycopy(originDeviceId, 0, out, offset, ORIGIN_DEVICE_ID_LENGTH)
        offset += ORIGIN_DEVICE_ID_LENGTH
        if (kind == Kind.CALL_INVITE) {
            val session = callSessionId!!
            System.arraycopy(session, 0, out, offset, CALL_SESSION_ID_LENGTH)
            offset += CALL_SESSION_ID_LENGTH
        }
        for (shift in 7 downTo 0) {
            out[offset++] = (createdAtUnixSec ushr (8 * shift)).toByte()
        }
        out[offset++] = (endpointHints.size ushr 8).toByte()
        out[offset++] = endpointHints.size.toByte()
        System.arraycopy(endpointHints, 0, out, offset, endpointHints.size)
        offset += endpointHints.size
        System.arraycopy(signature, 0, out, offset, SIGNATURE_LENGTH)
        return out
    }

    override fun toString(): String = buildString {
        append("PushTicket(version=").append(VERSION)
        append(", ticketId=").append(ticketId.joinToString("") { "%02x".format(it) })
        append(", kind=").append(kind.name)
        append(", originDeviceId=").append(originDeviceId.joinToString("") { "%02x".format(it) })
        append(", callSessionId=").append(
            callSessionId?.joinToString("") { "%02x".format(it) } ?: "none",
        )
        append(", createdAtUnixSec=").append(createdAtUnixSec)
        append(", endpointHints=").append(endpointHints.size).append(" octets")
        append(", signature=<").append(signature.size).append(" octets>)")
    }

    /** Message kinds carried by a ticket (LLD §8.3.9). */
    enum class Kind(val code: Int) {
        CHAT_WAKE(1),
        CALL_INVITE(2),
        SELF_TEST(3),
        ENDPOINT_ROTATION_NOTICE(4),
        ;

        /** Freshness lifetime in seconds (§8.3.9): chat 180s, call 45s, self-test 60s, rotation 120s. */
        val maxAgeSec: Long
            get() = when (this) {
                CHAT_WAKE -> 180L
                CALL_INVITE -> 45L
                SELF_TEST -> 60L
                ENDPOINT_ROTATION_NOTICE -> 120L
            }

        val ttlHeaderSec: String
            get() = when (this) {
                CALL_INVITE -> "30"
                CHAT_WAKE -> "120"
                SELF_TEST -> "30"
                ENDPOINT_ROTATION_NOTICE -> "30"
            }

        val urgencyHeader: String
            get() = if (this == CALL_INVITE) "high" else "normal"

        companion object {
            fun fromCode(code: Int): Kind = entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("unknown ticket kind $code")
        }
    }

    companion object {
        /** Wire version of this layout. */
        const val VERSION: Byte = 0x01

        const val TICKET_ID_LENGTH: Int = 16
        const val ORIGIN_DEVICE_ID_LENGTH: Int = 32
        const val CALL_SESSION_ID_LENGTH: Int = 16
        const val SIGNATURE_LENGTH: Int = 64
        const val MAX_ENDPOINT_HINTS: Int = 512

        /** Fixed portion of the encoding, before `endpointHints`. */
        const val FIXED_LENGTH: Int =
            1 + TICKET_ID_LENGTH + 1 + ORIGIN_DEVICE_ID_LENGTH + 8 + 2 + SIGNATURE_LENGTH

        /** Decodes and validates a canonical [encode]d ticket. */
        fun decode(bytes: ByteArray): PushTicket {
            var offset = 0

            fun take(length: Int, field: String): ByteArray {
                require(offset + length <= bytes.size) {
                    "truncated ticket while reading $field at offset $offset"
                }
                return bytes.copyOfRange(offset, (offset + length).also { offset = it })
            }

            val version = take(1, "version")[0]
            require(version == VERSION) { "unsupported ticket version $version" }
            val ticketId = take(TICKET_ID_LENGTH, "ticketId")
            val kind = Kind.fromCode(take(1, "kind")[0].toInt() and 0xFF)
            val originDeviceId = take(ORIGIN_DEVICE_ID_LENGTH, "originDeviceId")
            val callSessionId = if (kind == Kind.CALL_INVITE) {
                take(CALL_SESSION_ID_LENGTH, "callSessionId")
            } else {
                null
            }
            val timestampBytes = take(8, "createdAtUnixSec")
            var createdAt = 0L
            for (octet in timestampBytes) {
                createdAt = createdAt shl 8 or (octet.toLong() and 0xFF)
            }
            require(createdAt >= 0) { "createdAtUnixSec overflows a signed 64-bit value" }
            val hintsLengthBytes = take(2, "endpointHintsLen")
            val hintsLength =
                ((hintsLengthBytes[0].toInt() and 0xFF) shl 8) or (hintsLengthBytes[1].toInt() and 0xFF)
            require(hintsLength <= MAX_ENDPOINT_HINTS) {
                "endpointHints length $hintsLength exceeds the $MAX_ENDPOINT_HINTS octet maximum"
            }
            val endpointHints = take(hintsLength, "endpointHints")
            val signature = take(SIGNATURE_LENGTH, "signature")
            require(offset == bytes.size) {
                "ticket has ${bytes.size - offset} trailing octet(s) after the signature"
            }
            return PushTicket(
                ticketId = ticketId,
                kind = kind,
                originDeviceId = originDeviceId,
                callSessionId = callSessionId,
                createdAtUnixSec = createdAt,
                endpointHints = endpointHints,
                signature = signature,
            )
        }
    }
}

/** Signs, verifies, and enforces freshness + single-use replay protection for [PushTicket]. */
object PushTicketCodec {
    fun createSigned(
        ticketId: ByteArray,
        kind: PushTicket.Kind,
        originDeviceId: ByteArray,
        callSessionId: ByteArray?,
        createdAtUnixSec: Long,
        endpointHints: ByteArray,
        privateSeed32: ByteArray,
    ): PushTicket {
        val unsigned = PushTicket(
            ticketId = ticketId,
            kind = kind,
            originDeviceId = originDeviceId,
            callSessionId = callSessionId,
            createdAtUnixSec = createdAtUnixSec,
            endpointHints = endpointHints,
            signature = ByteArray(PushTicket.SIGNATURE_LENGTH),
        )
        val signature = Ed25519Transport.sign(privateSeed32, unsigned.signingBytes())
        return unsigned.copy(signature = signature)
    }

    private fun PushTicket.copy(signature: ByteArray): PushTicket = PushTicket(
        ticketId, kind, originDeviceId, callSessionId, createdAtUnixSec, endpointHints, signature,
    )
}

sealed interface PushTicketVerdict {
    data object Accepted : PushTicketVerdict

    data class Rejected(val code: com.svaka.messenger.roster.ErrorCode) : PushTicketVerdict
}

/**
 * Receiver-side push ticket gate: Ed25519 signature by active roster origin, age/future-skew
 * window per kind (§8.3.9), and persistent replay check (`seen_push_tickets`).
 */
class PushTicketVerifier(
    private val isActiveRosterDevice: (ByteArray) -> Boolean,
    private val isTicketSeen: (ByteArray) -> Boolean,
    private val markTicketSeen: (ByteArray, Long) -> Unit,
) {
    fun verifyAndConsume(ticket: PushTicket, nowUnixSec: Long, transportPubKey32: ByteArray): PushTicketVerdict {
        if (ticket.signature.size != PushTicket.SIGNATURE_LENGTH) {
            return PushTicketVerdict.Rejected(com.svaka.messenger.roster.ErrorCode.WIRE_MALFORMED)
        }
        val age = nowUnixSec - ticket.createdAtUnixSec
        val window = ticket.kind.maxAgeSec
        // Reject future timestamps beyond a small clock skew too.
        if (age < -30L || age > window) {
            return PushTicketVerdict.Rejected(
                com.svaka.messenger.roster.ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED,
            )
        }
        if (!isActiveRosterDevice(ticket.originDeviceId)) {
            return PushTicketVerdict.Rejected(com.svaka.messenger.roster.ErrorCode.WIRE_MALFORMED)
        }
        val validSig = com.svaka.messenger.crypto.Ed25519Transport.verify(
            transportPubKey32,
            ticket.signingBytes(),
            ticket.signature,
        )
        if (!validSig) return PushTicketVerdict.Rejected(com.svaka.messenger.roster.ErrorCode.WIRE_MALFORMED)
        // Constant-time lookup result; replay key is non-secret ticket id.
        if (isTicketSeen(ticket.ticketId)) {
            return PushTicketVerdict.Rejected(
                com.svaka.messenger.roster.ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED,
            )
        }
        markTicketSeen(ticket.ticketId, nowUnixSec * 1000L)
        return PushTicketVerdict.Accepted
    }

    fun verifyAndConsumeEncoded(encoded: ByteArray, nowUnixSec: Long, transportPubKey32: ByteArray): PushTicketVerdict {
        val ticket = try {
            PushTicket.decode(encoded)
        } catch (_: Exception) {
            return PushTicketVerdict.Rejected(com.svaka.messenger.roster.ErrorCode.WIRE_MALFORMED)
        }
        return verifyAndConsume(ticket, nowUnixSec, transportPubKey32)
    }
}

/** HTTP headers for a push POST (productmap §8.3.8; privacy-preserving Urgency/TTL only). */
object PushHttpHeaders {
    const val CONTENT_ENCODING_VALUE = "aes128gcm"
    const val CONTENT_TYPE_VALUE = "application/octet-stream"

    fun forKind(kind: PushTicket.Kind): Map<String, String> = mapOf(
        "Content-Encoding" to CONTENT_ENCODING_VALUE,
        "Content-Type" to CONTENT_TYPE_VALUE,
        "TTL" to kind.ttlHeaderSec,
        "Urgency" to kind.urgencyHeader,
    )
}
