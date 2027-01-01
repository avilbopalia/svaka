package com.svaka.messenger.roster

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.UnsignedBytes
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.nullableBytes
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.security.MessageDigest

enum class GrantReason(val wire: Int) {
    INIT(1),
    FAILOVER(2),
    ;

    companion object {
        fun fromWire(value: Int): GrantReason = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown grant reason $value")
    }
}

/**
 * `SequencerGrant` (Algorithm B): canonical unsigned fields 1..8, domain tag
 * `"SVAKA/v1/sequencer-grant\0"`, stored in `sequencer_grants.grant_cbor`; signatures blob
 * stored separately in `signatures_blob` (sorted by signer deviceId).
 */
data class SequencerGrant(
    val groupId: ByteArray,
    val newTerm: Long,
    val newSequencerDeviceId: ByteArray,
    val previousSequencerDeviceId: ByteArray?,
    val rosterVersion: Long,
    val issuedAtMs: Long,
    val reason: GrantReason,
) {
    init {
        require(groupId.size in 16..64) { "groupId must be 16..64 bytes" }
        require(newTerm in 1..Long.MAX_VALUE) { "newTerm must be >= 1" }
        require(newSequencerDeviceId.size == 32) { "newSequencerDeviceId must be 32 bytes" }
        previousSequencerDeviceId?.let { require(it.size == 32) { "previousSequencerDeviceId must be 32B" } }
        require(rosterVersion >= 0 && issuedAtMs >= 0) { "rosterVersion and issuedAtMs must be >= 0" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1)
            .put(2, groupId)
            .put(3, newTerm)
            .put(4, newSequencerDeviceId)
            .put(5, previousSequencerDeviceId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(6, rosterVersion)
            .put(7, issuedAtMs)
            .put(8, reason.wire)
            .build(),
    )

    fun signingBytes(): ByteArray = DomainTags.SEQUENCER_GRANT + encode()

    companion object {
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8)

        fun decode(bytes: ByteArray): SequencerGrant {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "grant CBOR malformed", e)
            }
            map.requireFields(FIELDS)
            map.uintIn(1, 1u, 1u)
            val term = map.uint(3)
            val rv = map.uint(6)
            val at = map.uint(7)
            val maxL = Long.MAX_VALUE.toULong()
            if (term > maxL || rv > maxL || at > maxL) throw ProtocolException(ErrorCode.WIRE_MALFORMED, "grant integer overflow")
            return try {
                SequencerGrant(
                    groupId = map.bytes(2).let { b ->
                        require(b.size in 16..64)
                        b
                    },
                    newTerm = term.toLong(),
                    newSequencerDeviceId = map.bytesExact(4, 32),
                    previousSequencerDeviceId = map.nullableBytes(5),
                    rosterVersion = rv.toLong(),
                    issuedAtMs = at.toLong(),
                    reason = GrantReason.fromWire(map.uintIn(8, 1u, 2u).toInt()),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid grant fields", e)
            }
        }
    }
}

/** Sorted unique (deviceId, signature) blob encoding for `sequencer_grants.signatures_blob`. */
object SequencerGrantSignatures {
    fun encode(signatures: List<Pair<ByteArray, ByteArray>>): ByteArray {
        require(signatures.isNotEmpty() && signatures.size <= 64) { "1..64 signatures required" }
        val sorted = signatures.sortedWith { a, b -> UnsignedBytes.COMPARATOR.compare(a.first, b.first) }
        for (i in sorted.indices) {
            require(sorted[i].first.size == 32 && sorted[i].second.size == 64 && P256.wellFormedLowS(sorted[i].second))
            if (i > 0) require(!sorted[i].first.contentEquals(sorted[i - 1].first)) { "duplicate signer device" }
        }
        return CanonicalCbor.encode(
            CborValue.Arr(
                sorted.map { (id, sig) -> CborMapBuilder().put(1, id).put(2, sig).build() },
            ),
        )
    }

    fun decode(bytes: ByteArray): List<Pair<ByteArray, ByteArray>> {
        val list = try {
            CanonicalCbor.decodeCanonical(bytes)
        } catch (e: Exception) {
            throw ProtocolException(ErrorCode.WIRE_MALFORMED, "signatures blob not canonical CBOR", e)
        }
        val arr = (list as? CborValue.Arr)?.items ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "signatures must be array")
        val out = arr.map {
            val m = it.asMap()
            m.requireFields(setOf(1, 2))
            m.bytesExact(1, 32) to m.bytesExact(2, 64)
        }
        require(out.isNotEmpty() && out.size <= 64)
        return SequencerGrantSignaturesHolder.sortedUnique(out)
    }

    private object SequencerGrantSignaturesHolder {
        fun sortedUnique(list: List<Pair<ByteArray, ByteArray>>): List<Pair<ByteArray, ByteArray>> {
            val sorted = list.sortedWith { a, b -> UnsignedBytes.COMPARATOR.compare(a.first, b.first) }
            require(sorted.zipWithNext().none { (a, b) -> a.first.contentEquals(b.first) }) { "duplicate signer" }
            require(sorted.all { it.first.size == 32 && it.second.size == 64 && P256.wellFormedLowS(it.second) })
            return sorted
        }
    }
}

data class GrantGroupContext(
    val conversationType: ConversationType,
    val groupId: ByteArray,
    val sequencerPriorityDeviceIds: List<ByteArray>,
    val memberA: ByteArray? = null,
    val memberB: ByteArray? = null,
    val selfSyncOwnerMemberId: ByteArray? = null,
    val highestCommittedTerm: Long,
    val currentSequencerDeviceId: ByteArray? = null,
) {
    init {
        require(sequencerPriorityDeviceIds.isNotEmpty()) { "sequencer priority list must not be empty" }
        when (conversationType) {
            ConversationType.FAMILY -> Unit
            ConversationType.DIRECT -> require(
                memberA != null && memberB != null && memberA.size == 16 && memberB.size == 16 &&
                    !memberA.contentEquals(memberB),
            ) { "DIRECT requires distinct memberA/memberB" }
            ConversationType.SELF_SYNC -> require(selfSyncOwnerMemberId?.size == 16) { "SELF_SYNC requires owner" }
        }
    }

    fun belongsToScope(device: RosterDeviceView?): Boolean {
        if (device == null) return false
        return when (conversationType) {
            ConversationType.FAMILY -> stateScopeActiveMember(device)
            ConversationType.DIRECT -> device.memberId.let { m ->
                (memberA != null && m.contentEquals(memberA)) || (memberB != null && m.contentEquals(memberB))
            }
            ConversationType.SELF_SYNC -> device.memberId.contentEquals(selfSyncOwnerMemberId)
        }
    }

    private fun stateScopeActiveMember(device: RosterDeviceView): Boolean = device.status == DeviceStatus.ACTIVE
}

/** Algorithm B pure verifier for `SequencerGrant` (prevents split-brain higher terms). */
object SequencerGrantVerifier {
    fun requiredGrantQuorum(activeAdminMemberCount: Int): Int = minOf(2, maxOf(1, activeAdminMemberCount))

    fun verify(
        grant: SequencerGrant,
        signatures: List<Pair<ByteArray, ByteArray>>,
        group: GrantGroupContext,
        state: RosterStateView,
    ): AuthorityVerdict {
        if (!MessageDigest.isEqual(grant.groupId, group.groupId)) {
            return AuthorityVerdict.Denied(ErrorCode.WIRE_MALFORMED, "grant groupId mismatch")
        }
        if (grant.newTerm <= group.highestCommittedTerm) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_SEQUENCER_TERM_STALE, "newTerm must exceed highestCommittedTerm")
        }
        val priorityMatch = group.sequencerPriorityDeviceIds.any { MessageDigest.isEqual(it, grant.newSequencerDeviceId) }
        if (!priorityMatch) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "new sequencer not in sequencerPriorityDeviceIds")
        }
        if (!state.isActiveDevice(grant.newSequencerDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "new sequencer is not an active roster device")
        }
        val newDevice = state.device(grant.newSequencerDeviceId)
        if (!group.belongsToScope(newDevice)) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "new sequencer outside group scope")
        }
        if (signatures.isEmpty() || signatures.size > 64) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "invalid signature count")
        }
        if (signatures.map { hexKey(it.first) }.toSet().size != signatures.size) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "duplicate signer deviceIds")
        }

        // Verify every supplied signature cryptographically and check signer scope.
        val verifiedDevices = ArrayList<RosterDeviceView>(signatures.size)
        for ((deviceId, sig) in signatures) {
            val d = state.device(deviceId)
            if (d == null || !state.isActiveDevice(deviceId)) {
                return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "signer device not active in roster")
            }
            if (!P256.verifyRaw(d.keystorePubSec1, grant.signingBytes(), sig)) {
                return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "grant signature invalid")
            }
            verifiedDevices.add(d)
        }

        return when (group.conversationType) {
            ConversationType.FAMILY -> {
                if (!state.isActiveAdminDevice(grant.newSequencerDeviceId)) {
                    return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "family sequencer must be an active admin")
                }
                for (d in verifiedDevices) {
                    if (!state.isActiveAdminDevice(d.deviceId)) {
                        return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "non-admin signed family grant")
                    }
                }
                val distinctMembers = verifiedDevices.map { hexKey(it.memberId) }.toSet().size
                val need = requiredGrantQuorum(state.activeAdminMemberCount())
                if (distinctMembers < need) {
                    AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "family grant needs $need distinct admin members")
                } else {
                    AuthorityVerdict.Allowed
                }
            }

            ConversationType.DIRECT -> {
                val sigMemberIds = verifiedDevices.map { hexKey(it.memberId) }.toSet()
                val hasA = group.memberA?.let { sigMemberIds.contains(hexKey(it)) } == true
                val hasB = group.memberB?.let { sigMemberIds.contains(hexKey(it)) } == true
                val nonParticipant = verifiedDevices.any { !group.belongsToScope(it) }
                if (nonParticipant) {
                    return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "non-participant signed DIRECT grant")
                }
                val handover = grant.previousSequencerDeviceId != null &&
                    group.currentSequencerDeviceId != null &&
                    MessageDigest.isEqual(grant.previousSequencerDeviceId, group.currentSequencerDeviceId) &&
                    verifiedDevices.any { MessageDigest.isEqual(it.deviceId, group.currentSequencerDeviceId) }
                if ((hasA && hasB) || handover) {
                    AuthorityVerdict.Allowed
                } else {
                    AuthorityVerdict.Denied(
                        ErrorCode.QUORUM_INSUFFICIENT,
                        "DIRECT grant needs one device of each member or valid sequencer handover",
                    )
                }
            }

            ConversationType.SELF_SYNC -> {
                val owner = group.selfSyncOwnerMemberId!!
                val allOwner = verifiedDevices.all { MessageDigest.isEqual(it.memberId, owner) }
                if (!allOwner) {
                    AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "SELF_SYNC grant signed outside owner member")
                } else {
                    AuthorityVerdict.Allowed
                }
            }
        }
    }
}

/** Local monotonic term fence used before accepting commits for a group. */
class SequencerTermFence(initialTerm: Long = 0, initialSequencerDeviceId: ByteArray? = null) {
    var highestTerm: Long = initialTerm
        private set
    var currentSequencerDeviceId: ByteArray? = initialSequencerDeviceId?.copyOf()
        private set

    @Synchronized
    fun applyVerifiedGrant(grant: SequencerGrant): Boolean {
        if (grant.newTerm <= highestTerm) return false
        highestTerm = grant.newTerm
        currentSequencerDeviceId = grant.newSequencerDeviceId.copyOf()
        return true
    }

    @Synchronized
    fun checkCommit(term: Long, authorDeviceId: ByteArray): AuthorityVerdict {
        if (term < highestTerm) return AuthorityVerdict.Denied(ErrorCode.MLS_SEQUENCER_TERM_STALE, "commit term $term < $highestTerm")
        if (term > highestTerm) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_SEQUENCER_TERM_STALE, "commit references unknown future lease term")
        }
        val leader = currentSequencerDeviceId
        if (leader != null && !MessageDigest.isEqual(leader, authorDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_SEQUENCER_TERM_STALE, "commit not authored by current lease holder")
        }
        return AuthorityVerdict.Allowed
    }
}
