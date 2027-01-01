package com.svaka.messenger.messaging

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.GrantGroupContext
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.UnsignedBytes
import com.svaka.messenger.wire.array
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn

/**
 * Group `ConversationDescriptor` (HLD §B, domain tag `conversation-descriptor`):
 * `groupId` is random 32 bytes, signed by creator device key (low-S raw ECDSA P-256) over
 * `DomainTags.CONVERSATION_DESCRIPTOR || canonical(fields 1..9)`.
 * Scope member list: `FAMILY` = empty array (dynamic all active members), `DIRECT` = sorted
 * `[memberA, memberB]` (`memberA < memberB` unsigned lexicographic), `SELF_SYNC` = `[ownerMemberId]`.
 */
data class ConversationDescriptor(
    val conversationId: ByteArray,
    val groupId: ByteArray,
    val type: ConversationType,
    val scopeMemberIds: List<ByteArray>,
    val cipherSuite: Long,
    val rosterVersion: Long,
    val sequencerPriorityDeviceIds: List<ByteArray>,
    val creatorDeviceId: ByteArray,
    val creatorSignature: ByteArray,
) {
    init {
        require(conversationId.size == 16) { "conversationId must be 16 bytes" }
        require(groupId.size == 32) { "groupId must be 32 bytes" }
        require(cipherSuite == CIPHER_SUITE_WIRE) { "unsupported MLS cipher suite $cipherSuite" }
        require(rosterVersion >= 0) { "rosterVersion must be >= 0" }
        require(creatorDeviceId.size == 32) { "creatorDeviceId must be 32 bytes" }
        require(creatorSignature.size == 64 && P256.wellFormedLowS(creatorSignature)) { "signature must be low-S 64B" }
        require(sequencerPriorityDeviceIds.isNotEmpty() && sequencerPriorityDeviceIds.size <= 64) {
            "sequencerPriorityDeviceIds must have 1..64 entries"
        }
        for (id in sequencerPriorityDeviceIds) require(id.size == 32) { "priority deviceId must be 32B" }
        require(
            sequencerPriorityDeviceIds.indices.all { i ->
                sequencerPriorityDeviceIds.drop(i + 1).none {
                    it.contentEquals(sequencerPriorityDeviceIds[i])
                }
            }
        ) {
            "duplicate device in sequencerPriorityDeviceIds"
        }
        when (type) {
            ConversationType.FAMILY -> require(scopeMemberIds.isEmpty()) { "FAMILY descriptor scope member list must be empty" }
            ConversationType.DIRECT -> {
                require(scopeMemberIds.size == 2) { "DIRECT needs exactly 2 scope memberIds" }
                for (m in scopeMemberIds) require(m.size == 16) { "memberId must be 16B" }
                require(UnsignedBytes.COMPARATOR.compare(scopeMemberIds[0], scopeMemberIds[1]) < 0) {
                    "DIRECT memberIds must be sorted ascending with A < B"
                }
            }
            ConversationType.SELF_SYNC -> {
                require(scopeMemberIds.size == 1 && scopeMemberIds[0].size == 16) { "SELF_SYNC needs single owner" }
            }
        }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, conversationId)
            .put(3, groupId)
            .put(4, type.wire)
            .put(5, CborValue.Arr(scopeMemberIds.map { CborValue.Bytes(it) }))
            .put(6, cipherSuite)
            .put(7, rosterVersion)
            .put(8, CborValue.Arr(sequencerPriorityDeviceIds.map { CborValue.Bytes(it) }))
            .put(9, creatorDeviceId)
            .build(),
    )

    fun signingBytes(): ByteArray = DomainTags.CONVERSATION_DESCRIPTOR + encodeUnsigned()

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, conversationId)
            .put(3, groupId)
            .put(4, type.wire)
            .put(5, CborValue.Arr(scopeMemberIds.map { CborValue.Bytes(it) }))
            .put(6, cipherSuite)
            .put(7, rosterVersion)
            .put(8, CborValue.Arr(sequencerPriorityDeviceIds.map { CborValue.Bytes(it) }))
            .put(9, creatorDeviceId)
            .put(10, creatorSignature)
            .build(),
    )

    fun toGrantGroupContext(highestCommittedTerm: Long, currentSequencerDeviceId: ByteArray? = null): GrantGroupContext =
        when (type) {
            ConversationType.FAMILY -> GrantGroupContext(
                conversationType = type, groupId = groupId, sequencerPriorityDeviceIds = sequencerPriorityDeviceIds,
                highestCommittedTerm = highestCommittedTerm, currentSequencerDeviceId = currentSequencerDeviceId,
            )
            ConversationType.DIRECT -> GrantGroupContext(
                conversationType = type, groupId = groupId, sequencerPriorityDeviceIds = sequencerPriorityDeviceIds,
                memberA = scopeMemberIds[0], memberB = scopeMemberIds[1],
                highestCommittedTerm = highestCommittedTerm, currentSequencerDeviceId = currentSequencerDeviceId,
            )
            ConversationType.SELF_SYNC -> GrantGroupContext(
                conversationType = type, groupId = groupId, sequencerPriorityDeviceIds = sequencerPriorityDeviceIds,
                selfSyncOwnerMemberId = scopeMemberIds[0],
                highestCommittedTerm = highestCommittedTerm, currentSequencerDeviceId = currentSequencerDeviceId,
            )
        }

    /**
     * Verifies signature + scope consistency against current roster (mandatory before accepting
     * a Welcome into this group, per HLD §B "mandatory post-enrollment group-join sequence").
     */
    fun verifyAgainstRoster(state: RosterStateView): AuthorityVerdict {
        val creatorDevice = state.device(creatorDeviceId)
            ?: return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "creator device not in roster")
        if (!state.isActiveDevice(creatorDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "creator device not active")
        }
        if (!P256.verifyRaw(creatorDevice.keystorePubSec1, signingBytes(), creatorSignature)) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "conversation descriptor signature invalid")
        }
        val creatorInScope: Boolean = when (type) {
            ConversationType.FAMILY -> creatorDevice.status == com.svaka.messenger.roster.DeviceStatus.ACTIVE
            else -> scopeMemberIds.any { creatorDevice.memberId.contentEquals(it) }
        }
        if (!creatorInScope) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "creator device outside declared group scope")
        }
        for (pid in sequencerPriorityDeviceIds) {
            if (!state.isActiveDevice(pid)) {
                return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "priority device is not an active roster device")
            }
            val d = state.device(pid)!!
            when (type) {
                ConversationType.FAMILY -> if (!state.isActiveAdminDevice(pid)) {
                    return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "FAMILY priority device must be admin")
                }
                ConversationType.DIRECT, ConversationType.SELF_SYNC -> if (!scopeMemberIds.any { d.memberId.contentEquals(it) }) {
                    return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "priority device outside member scope")
                }
            }
        }
        return AuthorityVerdict.Allowed
    }

    companion object {
        const val VERSION = 1

        /** RFC 9420 IANA value 0x0001 = MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519. */
        const val CIPHER_SUITE_WIRE = 1L
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)

        fun createSigned(
            conversationId: ByteArray,
            groupId: ByteArray,
            type: ConversationType,
            scopeMemberIds: List<ByteArray>,
            rosterVersion: Long,
            sequencerPriorityDeviceIds: List<ByteArray>,
            creatorDeviceId: ByteArray,
            sign: (ByteArray) -> ByteArray,
        ): ConversationDescriptor {
            val unsigned = ConversationDescriptor(
                conversationId, groupId, type, scopeMemberIds, CIPHER_SUITE_WIRE, rosterVersion,
                sequencerPriorityDeviceIds, creatorDeviceId, ByteArray(64) { 1 },
            )
            val sig = sign(unsigned.signingBytes())
            require(sig.size == 64 && P256.wellFormedLowS(sig))
            return ConversationDescriptor(
                conversationId, groupId, type, scopeMemberIds, CIPHER_SUITE_WIRE, rosterVersion,
                sequencerPriorityDeviceIds, creatorDeviceId, sig.copyOf(),
            )
        }

        fun decode(bytes: ByteArray): ConversationDescriptor {
            if (bytes.size > MAX_DESCRIPTOR_BYTES) throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "descriptor too large")
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "descriptor CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                map.uintIn(1, 1u, 1u)
                val rv = map.uint(7)
                if (rv > Long.MAX_VALUE.toULong()) throw IllegalArgumentException("rosterVersion overflow")
                val scope = map.array(5).map { item ->
                    val b = (item as? CborValue.Bytes)?.value ?: throw IllegalArgumentException("scope item must be bytes")
                    if (b.size != 16) throw IllegalArgumentException("scope memberId must be 16B")
                    b
                }
                val priority = map.array(8).map { item ->
                    val b = (item as? CborValue.Bytes)?.value ?: throw IllegalArgumentException("priority item must be bytes")
                    if (b.size != 32) throw IllegalArgumentException("priority deviceId must be 32B")
                    b
                }
                return ConversationDescriptor(
                    conversationId = map.bytesExact(2, 16),
                    groupId = map.bytesExact(3, 32),
                    type = ConversationType.fromWire(map.uintIn(4, 1u, 3u).toInt()),
                    scopeMemberIds = scope,
                    cipherSuite = map.uint(6).toLong(),
                    rosterVersion = rv.toLong(),
                    sequencerPriorityDeviceIds = priority,
                    creatorDeviceId = map.bytesExact(9, 32),
                    creatorSignature = map.bytesExact(10, 64),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "descriptor fields invalid: ${e.message}", e)
            }
        }

        private const val MAX_DESCRIPTOR_BYTES = 16 * 1024
    }
}
