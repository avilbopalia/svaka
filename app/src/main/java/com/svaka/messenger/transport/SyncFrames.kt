package com.svaka.messenger.transport

import com.svaka.messenger.data.db.OutboxEntity
import com.svaka.messenger.messaging.OutboxTargetKind
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.bytes

/**
 * LAN sync frame kinds carried inside authenticated `LanTlsTransport` sessions:
 * - `1` relay envelope bytes (application/commit MLS wire inside a signed RelayEnvelope)
 * - `2` Welcome delivery: CBOR `{1: descriptorBytes, 2: welcomeBytes}` (kind 2 conveys the
 *   signed ConversationDescriptor a non-member joiner needs before `TX_JoinFromWelcome`)
 */
object SyncFrames {
    const val KIND_RELAY: Byte = 1
    const val KIND_WELCOME: Byte = 2
    const val KIND_HELLO: Byte = 3
    const val KIND_COMMIT_CATCHUP: Byte = 4
    const val MAX_FRAME_BYTES = 4 * 1024 * 1024

    fun helloFrame(helloBytes: ByteArray): ByteArray {
        require(helloBytes.isNotEmpty() && helloBytes.size <= MAX_FRAME_BYTES)
        return byteArrayOf(KIND_HELLO) + helloBytes
    }

    fun commitCatchUpFrame(mlsCommitBytes: ByteArray): ByteArray {
        require(mlsCommitBytes.isNotEmpty() && mlsCommitBytes.size <= MAX_FRAME_BYTES)
        return byteArrayOf(KIND_COMMIT_CATCHUP) + mlsCommitBytes
    }

    data class Parsed(val kind: Byte, val payload: ByteArray, val descriptorBytes: ByteArray? = null)

    fun relayFrame(relayWireBytes: ByteArray): ByteArray {
        require(relayWireBytes.isNotEmpty() && relayWireBytes.size <= MAX_FRAME_BYTES)
        return byteArrayOf(KIND_RELAY) + relayWireBytes
    }

    fun welcomeFrame(descriptorBytes: ByteArray, welcomeBytes: ByteArray): ByteArray {
        val body = CanonicalCbor.encode(
            CborMapBuilder().put(1, descriptorBytes).put(2, welcomeBytes).build(),
        )
        return byteArrayOf(KIND_WELCOME) + body
    }

    fun parse(frame: ByteArray): Parsed? {
        if (frame.isEmpty() || frame.size > MAX_FRAME_BYTES) return null
        val kind = frame[0]
        val body = frame.copyOfRange(1, frame.size)
        return when (kind) {
            KIND_RELAY, KIND_HELLO, KIND_COMMIT_CATCHUP -> Parsed(kind, body)
            KIND_WELCOME -> {
                val map = runCatching { CanonicalCbor.decodeCanonical(body).asMap() }.getOrNull() ?: return null
                val descriptor = runCatching { map.bytes(1) }.getOrNull() ?: return null
                val welcome = runCatching { map.bytes(2) }.getOrNull() ?: return null
                Parsed(kind, welcome, descriptor)
            }
            else -> null
        }
    }

    /** MLSMessage wire format sniff: version u16=1, wire_format u16=2 (welcome). */
    fun isWelcomeWire(mlsBytes: ByteArray): Boolean =
        mlsBytes.size >= 4 && mlsBytes[0] == 0.toByte() && mlsBytes[1] == 1.toByte() &&
            mlsBytes[2] == 0.toByte() && mlsBytes[3] == 2.toByte()

    /** Extracts field 6 (mlsCiphertextBytes) from a RelayEnvelope CBOR without verifying. */
    fun relayCiphertextBytes(relayWireBytes: ByteArray): ByteArray? =
        runCatching { CanonicalCbor.decodeCanonical(relayWireBytes).asMap().bytes(6) }.getOrNull()

    /**
     * Builds the outbound sync frame for an outbox row destined to [peerDeviceId]:
     * Welcome rows targeted at this peer become kind-2 frames (with the group descriptor);
     * everything else is the signed relay envelope as-is.
     */
    fun outboundFor(
        row: OutboxEntity,
        peerDeviceId: ByteArray,
        descriptorForGroup: (groupId: ByteArray) -> ByteArray?,
    ): ByteArray {
        val isWelcomeToPeer = row.targetKind == OutboxTargetKind.DIRECT_DEVICE &&
            row.targetDeviceId != null && row.targetDeviceId.contentEquals(peerDeviceId) &&
            relayCiphertextBytes(row.outerEnvelopeBytes)?.let { isWelcomeWire(it) } == true
        if (isWelcomeToPeer) {
            val descriptor = descriptorForGroup(row.targetGroupId)
            val mlsBytes = relayCiphertextBytes(row.outerEnvelopeBytes)
            if (descriptor != null && mlsBytes != null) {
                return welcomeFrame(descriptor, mlsBytes)
            }
        }
        return relayFrame(row.outerEnvelopeBytes)
    }
}
