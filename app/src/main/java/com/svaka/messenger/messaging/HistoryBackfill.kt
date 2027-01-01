package com.svaka.messenger.messaging

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.array
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.text
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn

/**
 * `HISTORY_BACKFILL` (FF-11 opt-in history transfer, §8.3.6) chunk payload:
 * canonical CBOR `{1: requestId(16), 2: chunkIndex, 3: totalChunks, 4: records[]}`.
 * Each record is `{1: originalMsgId(16), 2: kind, 3: lamport, 4: localReceivedAtMs,
 * 5: textBody or null, 6: payloadCbor or null}`. Receivers deduplicate by original `msgId`
 * and store a conflict entry when an existing row has different content.
 */
data class HistoryRecord(
    val msgId: ByteArray,
    val kind: Int,
    val lamport: Long,
    val localReceivedAtMs: Long,
    val textBody: String?,
    val payloadCbor: ByteArray?,
) {
    init {
        require(msgId.size == 16) { "msgId must be 16 bytes" }
        require((textBody?.toByteArray(Charsets.UTF_8)?.size ?: 0) <= 64 * 1024) { "text too large" }
        require((payloadCbor?.size ?: 0) <= 256 * 1024) { "payload too large" }
    }

    fun encode(): CborValue.Map = CborMapBuilder()
        .put(1, msgId)
        .put(2, kind.toLong())
        .put(3, lamport)
        .put(4, localReceivedAtMs)
        .put(5, textBody?.let { CborValue.Text(it) } ?: CborValue.Null)
        .put(6, payloadCbor?.let { CborValue.Bytes(it) } ?: CborValue.Null)
        .build()

    companion object {
        fun decode(map: CborValue.Map): HistoryRecord {
            map.requireFields(setOf(1, 2, 3, 4, 5, 6))
            val text = map.get(5UL).let { if (it is CborValue.Text) it.value else null }
            val payload = map.get(6UL).let { if (it is CborValue.Bytes) it.value else null }
            return HistoryRecord(
                msgId = map.bytesExact(1, 16),
                kind = map.uintIn(2, 1u, 16u).toInt(),
                lamport = map.uint(3).toLong(),
                localReceivedAtMs = map.uint(4).toLong(),
                textBody = text,
                payloadCbor = payload,
            )
        }
    }
}

data class HistoryBackfillBody(
    val requestId: ByteArray,
    val chunkIndex: Long,
    val totalChunks: Long,
    val records: List<HistoryRecord>,
) {
    init {
        require(requestId.size == 16) { "requestId must be 16 bytes" }
        require(chunkIndex >= 0 && totalChunks >= 1 && chunkIndex < totalChunks) { "bad chunk indices" }
        require(records.size <= MAX_RECORDS_PER_CHUNK) { "too many records in chunk" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, requestId)
            .put(2, chunkIndex)
            .put(3, totalChunks)
            .put(4, CborValue.Arr(records.map { it.encode() }))
            .build(),
    )

    companion object {
        const val MAX_RECORDS_PER_CHUNK = 50
        private val FIELDS = setOf(1, 2, 3, 4)

        fun decode(bytes: ByteArray): HistoryBackfillBody {
            if (bytes.size > AppEnvelopeKind.HISTORY_BACKFILL.maxBodyBytes) {
                throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "history backfill chunk too large")
            }
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "history backfill CBOR invalid", e)
            }
            map.requireFields(FIELDS)
            return try {
                val items = map.array(4)
                require(items.size <= MAX_RECORDS_PER_CHUNK) { "records exceed chunk cap" }
                HistoryBackfillBody(
                    requestId = map.bytesExact(1, 16),
                    chunkIndex = map.uint(2).toLong(),
                    totalChunks = map.uint(3).toLong(),
                    records = items.map { HistoryRecord.decode(it.asMap()) },
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "history backfill fields invalid: ${e.message}", e)
            }
        }

        /** Splits [records] into bounded chunks of [chunkSize] (max [MAX_RECORDS_PER_CHUNK]). */
        fun chunk(requestId: ByteArray, records: List<HistoryRecord>, chunkSize: Int = 20): List<HistoryBackfillBody> {
            require(records.isNotEmpty()) { "nothing to backfill" }
            val size = chunkSize.coerceIn(1, MAX_RECORDS_PER_CHUNK)
            val chunks = records.chunked(size)
            return chunks.mapIndexed { idx, chunk -> HistoryBackfillBody(requestId, idx.toLong(), chunks.size.toLong(), chunk) }
        }
    }
}

/** `VAULT_FILE_KEY` body `{1: blobId, 2: sealedDek, 3: aadBytes}` (public-key sealed DEK only). */
data class VaultFileKeyBody(
    val blobId: String,
    val sealedDek: ByteArray,
    val aadBytes: ByteArray,
) {
    init {
        require(blobId.toByteArray(Charsets.UTF_8).size in 1..128) { "blobId length invalid" }
        require(sealedDek.isNotEmpty() && sealedDek.size <= 4096) { "sealedDek length invalid" }
        require(aadBytes.isNotEmpty() && aadBytes.size <= 512) { "aadBytes length invalid" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder().put(1, blobId).put(2, sealedDek).put(3, aadBytes).build(),
    )

    companion object {
        fun decode(bytes: ByteArray): VaultFileKeyBody {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "VAULT_FILE_KEY CBOR invalid", e)
            }
            map.requireFields(setOf(1, 2, 3))
            return try {
                VaultFileKeyBody(map.text(1), map.bytes(2), map.bytes(3))
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "VAULT_FILE_KEY fields invalid: ${e.message}", e)
            }
        }
    }
}
