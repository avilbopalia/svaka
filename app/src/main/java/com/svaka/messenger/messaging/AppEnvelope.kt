package com.svaka.messenger.messaging

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.nullableBytes
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/** `AppEnvelope` kind codes (productmap §8.3.6). */
enum class AppEnvelopeKind(val wire: Int, val maxBodyBytes: Int) {
    TEXT(1, 64 * 1024),
    FILE_META(2, 64 * 1024),
    FILE_KEY(3, 4096),
    VOICE_NOTE_META(4, 64 * 1024),
    RECEIPT(5, 4096),
    DELETE_TOMBSTONE(6, 1024),
    CHAT_SETTING(7, 16 * 1024),
    HISTORY_BACKFILL(8, 256 * 1024),
    CALL_SIGNAL(9, 256 * 1024),
    CALL_SESSION(10, 16 * 1024),
    ROSTER_UPDATE(11, 1024 * 1024),
    KEY_PACKAGE_BATCH(12, 512 * 1024),
    SEQUENCER_GRANT(13, 256 * 1024),
    SEQUENCED_COMMIT(14, 512 * 1024),
    VAULT_MANIFEST(15, 64 * 1024),
    VAULT_FILE_KEY(16, 4096),
    ;

    companion object {
        fun fromWire(value: Int): AppEnvelopeKind = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown AppEnvelope kind $value")
    }
}

/**
 * Inner MLS application envelope serialized as canonical CBOR inside MLS `PrivateMessage`
 * plaintext (productmap §8.3.6). Not separately signed — MLS AEAD authenticates sender leaf.
 */
data class AppEnvelope(
    val msgId: ByteArray,
    val conversationId: ByteArray,
    val senderDeviceId: ByteArray,
    val senderMemberId: ByteArray,
    val lamportClock: Long,
    val replyToMsgId: ByteArray?,
    val expiresAtUnixMs: Long?,
    val kind: AppEnvelopeKind,
    val bodyBytes: ByteArray,
) {
    init {
        require(msgId.size == 16) { "msgId must be 16 bytes" }
        require(conversationId.size == 16) { "conversationId must be 16 bytes" }
        require(senderDeviceId.size == 32) { "senderDeviceId must be 32 bytes" }
        require(senderMemberId.size == 16) { "senderMemberId must be 16 bytes" }
        require(lamportClock >= 1) { "lamportClock must be >= 1" }
        replyToMsgId?.let { require(it.size == 16) { "replyToMsgId must be 16 bytes" } }
        require(expiresAtUnixMs == null || expiresAtUnixMs >= 0) { "expiresAtUnixMs must be >= 0" }
        require(bodyBytes.size <= kind.maxBodyBytes) { "${kind.name} body exceeds ${kind.maxBodyBytes} bytes" }
        if (kind == AppEnvelopeKind.TEXT) {
            val text = decodeUtf8Strict(bodyBytes)
            require(text.length <= MAX_TEXT_CHARS) { "TEXT exceeds $MAX_TEXT_CHARS characters" }
        }
    }

    fun textBody(): String = decodeUtf8Strict(bodyBytes)

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, msgId)
            .put(3, conversationId)
            .put(4, senderDeviceId)
            .put(5, senderMemberId)
            .put(6, lamportClock)
            .put(7, replyToMsgId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(8, expiresAtUnixMs?.let { CborValue.UInt(it.toULong()) } ?: CborValue.Null)
            .put(9, kind.wire)
            .put(10, bodyBytes)
            .build(),
    )

    companion object {
        const val VERSION = 1
        const val MAX_TEXT_CHARS = 16_000
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)

        fun decode(bytes: ByteArray): AppEnvelope {
            if (bytes.size > MAX_ENCODED_BYTES) {
                throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "AppEnvelope exceeds max wire size")
            }
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "AppEnvelope CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                map.uintIn(1, 1u, 1u)
                val lamport = map.uint(6)
                if (lamport > Long.MAX_VALUE.toULong() || lamport == 0UL) throw IllegalArgumentException("lamport out of range")
                val expiresRaw = map.get(8UL)
                val expires: Long? = when (expiresRaw) {
                    null, CborValue.Null -> null
                    is CborValue.UInt -> {
                        if (expiresRaw.value > Long.MAX_VALUE.toULong()) throw IllegalArgumentException("expires overflow")
                        expiresRaw.value.toLong()
                    }
                    else -> throw IllegalArgumentException("expires must be uint or null")
                }
                return AppEnvelope(
                    msgId = map.bytesExact(2, 16),
                    conversationId = map.bytesExact(3, 16),
                    senderDeviceId = map.bytesExact(4, 32),
                    senderMemberId = map.bytesExact(5, 16),
                    lamportClock = lamport.toLong(),
                    replyToMsgId = map.nullableBytes(7),
                    expiresAtUnixMs = expires,
                    kind = AppEnvelopeKind.fromWire(map.uintIn(9, 1u, 16u).toInt()),
                    bodyBytes = com.svaka.messenger.wire.bytes(map, 10),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                // Distinguish oversized body from generic malformed wire.
                val msg = e.message.orEmpty()
                if (msg.contains("exceeds") || msg.contains("characters")) {
                    throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, msg, e)
                }
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid AppEnvelope fields: $msg", e)
            }
        }

        private val MAX_ENCODED_BYTES: Int =
            AppEnvelopeKind.entries.maxOf { it.maxBodyBytes } + 2048
    }
}

internal fun decodeUtf8Strict(bytes: ByteArray): String {
    val decoder = StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
    return try {
        decoder.decode(ByteBuffer.wrap(bytes)).toString()
    } catch (e: java.nio.charset.CharacterCodingException) {
        throw IllegalArgumentException("invalid UTF-8 text body", e)
    }
}

/** Persisted logical Lamport counter helper (§8.3.6). */
object LamportClock {
    fun next(localLogicalCounter: Long, lastSeenLamport: Long): Long {
        require(localLogicalCounter >= 0 && lastSeenLamport >= 0) { "clock counters must be >= 0" }
        val a = if (localLogicalCounter == Long.MAX_VALUE) Long.MAX_VALUE else localLogicalCounter + 1
        val b = if (lastSeenLamport == Long.MAX_VALUE) Long.MAX_VALUE else lastSeenLamport + 1
        return maxOf(a, b)
    }
}

enum class ReceiptType(val wire: Int) {
    DELIVERED(1),
    READ(2),
}

/** Receipt body `{originalMsgId, originalConversationId, recipientDeviceId, receiptType, receiptTimeMs}` (§8.3.6). */
data class ReceiptBody(
    val originalMsgId: ByteArray,
    val originalConversationId: ByteArray,
    val recipientDeviceId: ByteArray,
    val receiptType: ReceiptType,
    val receiptTimeMs: Long,
) {
    init {
        require(originalMsgId.size == 16 && originalConversationId.size == 16) { "receipt ids must be 16B" }
        require(recipientDeviceId.size == 32) { "recipientDeviceId must be 32B" }
        require(receiptTimeMs >= 0) { "receiptTimeMs must be >= 0" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, originalMsgId)
            .put(2, originalConversationId)
            .put(3, recipientDeviceId)
            .put(4, receiptType.wire)
            .put(5, receiptTimeMs)
            .build(),
    )

    companion object {
        private val FIELDS = setOf(1, 2, 3, 4, 5)

        fun decode(bytes: ByteArray): ReceiptBody {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "receipt CBOR invalid", e)
            }
            map.requireFields(FIELDS)
            val type = when (map.uintIn(4, 1u, 2u).toInt()) {
                1 -> ReceiptType.DELIVERED
                else -> ReceiptType.READ
            }
            val at = map.uint(5)
            if (at > Long.MAX_VALUE.toULong()) throw ProtocolException(ErrorCode.WIRE_MALFORMED, "receiptTime overflow")
            return ReceiptBody(
                map.bytesExact(1, 16), map.bytesExact(2, 16), map.bytesExact(3, 32), type, at.toLong(),
            )
        }
    }
}

/** Receipt privacy routing (§8.3.6 confidentiality routing rule). */
object ReceiptRouting {
    /**
     * Receipts about messages sent by S (read by M) travel inside `DIRECT(S, M)` — never
     * in the Family MLS group, which would leak read timing to third family members.
     */
    fun targetConversationId(
        originIsFamilyGroup: Boolean,
        originConversationId: ByteArray,
        directConversationIdForSenderAndReader: ByteArray?,
    ): ByteArray = if (originIsFamilyGroup) {
        directConversationIdForSenderAndReader
            ?: throw ProtocolException(ErrorCode.MLS_POLICY_REJECTED, "receipt routing needs DIRECT(S,M) group")
    } else {
        originConversationId.copyOf()
    }

    /** Receiver applies receipt only to locally possessed outgoing messages; READ honors setting. */
    fun shouldApply(localMessageExists: Boolean, isOutgoing: Boolean, type: ReceiptType, readReceiptsEnabled: Boolean): Boolean {
        if (!localMessageExists || !isOutgoing) return false
        return type != ReceiptType.READ || readReceiptsEnabled
    }
}

data class DecryptedIntakeDecision(
    val commitMlsRatchetState: Boolean,
    val recordCiphertextHash: Boolean,
    val insertVisibleMessage: Boolean,
    val dropReason: String?,
)

/**
 * Ratchet safety rule (§8.3.6): after OpenMLS authenticates a message the ratchet advanced.
 * Expired or duplicate application payloads still commit MLS state + ciphertext hash and only
 * skip visible message insertion.
 */
object DecryptedMessageGate {
    fun decide(envelope: AppEnvelope, nowUnixMs: Long, alreadyInMessagesTable: Boolean): DecryptedIntakeDecision {
        val expired = envelope.expiresAtUnixMs?.let { nowUnixMs >= it } == true
        val skip = expired || alreadyInMessagesTable
        val reason = when {
            expired -> "expired-before-display"
            alreadyInMessagesTable -> "duplicate-msgId"
            else -> null
        }
        return DecryptedIntakeDecision(
            commitMlsRatchetState = true,
            recordCiphertextHash = true,
            insertVisibleMessage = !skip,
            dropReason = reason,
        )
    }
}
