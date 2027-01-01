package com.svaka.messenger.sync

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
import com.svaka.messenger.wire.uint

/**
 * `SVAKA/v1/sync-hello` (Algorithm E): exchanged at LAN sync session start before draining
 * the outbox. Carries:
 * - `origins`: per `(groupTag, originDeviceId)` [SequenceVector] so the peer computes
 *   `wantRanges` and replies with the exact `RelayEnvelope`s we are missing;
 * - `commits`: per group `(groupId, lastCommitSeq, lastCommitHash)` for the
 *   before-encrypt commit catch-up rule: if the peer's head is ahead, it sends the missing
 *   `commit_log` envelopes; we apply them before sending new group application ciphertext.
 */
data class SyncOriginState(
    val groupTag: ByteArray,
    val originDeviceId: ByteArray,
    val vector: SequenceVector,
) {
    init {
        require(groupTag.size == 16) { "groupTag must be 16 bytes" }
        require(originDeviceId.size == 32) { "originDeviceId must be 32 bytes" }
    }
}

data class SyncGroupCommit(
    val groupId: ByteArray,
    val lastCommitSeq: Long,
    val lastCommitHash: ByteArray,
) {
    init {
        require(groupId.size == 32) { "groupId must be 32 bytes" }
        require(lastCommitHash.size == 32) { "lastCommitHash must be 32 bytes" }
        require(lastCommitSeq >= 0) { "lastCommitSeq must be >= 0" }
    }
}

data class SyncHello(
    val origins: List<SyncOriginState>,
    val commits: List<SyncGroupCommit>,
) {
    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(
                1,
                CborValue.Arr(
                    origins.map { o ->
                        CborMapBuilder()
                            .put(1, o.groupTag)
                            .put(2, o.originDeviceId)
                            .put(3, o.vector.encode())
                            .build()
                    },
                ),
            )
            .put(
                2,
                CborValue.Arr(
                    commits.map { c ->
                        CborMapBuilder()
                            .put(1, c.groupId)
                            .put(2, c.lastCommitSeq)
                            .put(3, c.lastCommitHash)
                            .build()
                    },
                ),
            )
            .build(),
    )

    fun commitFor(groupId: ByteArray): SyncGroupCommit? = commits.firstOrNull { it.groupId.contentEquals(groupId) }

    companion object {
        const val MAX_ORIGINS = 256
        const val MAX_COMMITS = 256

        fun decode(bytes: ByteArray): SyncHello {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "sync hello CBOR invalid", e)
            }
            map.requireFields(setOf(1, 2))
            return try {
                val originItems = map.array(1)
                val commitItems = map.array(2)
                require(originItems.size <= MAX_ORIGINS && commitItems.size <= MAX_COMMITS) { "sync hello exceeds caps" }
                SyncHello(
                    origins = originItems.map { item ->
                        val m = item.asMap()
                        m.requireFields(setOf(1, 2, 3))
                        SyncOriginState(
                            groupTag = m.bytesExact(1, 16),
                            originDeviceId = m.bytesExact(2, 32),
                            vector = SequenceVector.decode(m.bytes(3)),
                        )
                    },
                    commits = commitItems.map { item ->
                        val m = item.asMap()
                        m.requireFields(setOf(1, 2, 3))
                        SyncGroupCommit(
                            groupId = m.bytesExact(1, 32),
                            lastCommitSeq = m.uint(2).toLong(),
                            lastCommitHash = m.bytesExact(3, 32),
                        )
                    },
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "sync hello fields invalid: ${e.message}", e)
            }
        }
    }
}
