package com.svaka.messenger.roster

import java.security.MessageDigest

data class ConversationScope(
    val type: ConversationType,
    val memberA: ByteArray? = null,
    val memberB: ByteArray? = null,
    val selfSyncOwnerMemberId: ByteArray? = null,
) {
    init {
        when (type) {
            ConversationType.FAMILY -> Unit
            ConversationType.DIRECT -> require(
                memberA?.size == 16 && memberB?.size == 16 && !memberA.contentEquals(memberB),
            ) { "DIRECT scope needs distinct memberA/memberB" }
            ConversationType.SELF_SYNC -> require(selfSyncOwnerMemberId?.size == 16) { "SELF_SYNC needs owner" }
        }
    }

    fun memberInScope(memberId: ByteArray): Boolean = when (type) {
        ConversationType.FAMILY -> true
        ConversationType.DIRECT -> memberId.contentEquals(memberA) || memberId.contentEquals(memberB)
        ConversationType.SELF_SYNC -> memberId.contentEquals(selfSyncOwnerMemberId)
    }

    fun signerInScope(memberId: ByteArray): Boolean = when (type) {
        ConversationType.FAMILY -> true
        ConversationType.DIRECT -> memberId.contentEquals(memberA) || memberId.contentEquals(memberB)
        ConversationType.SELF_SYNC -> memberId.contentEquals(selfSyncOwnerMemberId)
    }
}

/**
 * Pure deterministic MLS staged-tree membership diff predicate (HLD §B table, RosterService
 * `evaluateMembershipDiff`). Shared by local admin UI and remote commit policy checks.
 *
 * `authorizationsVerified` must contain only already-verified signed revocation/self-leave records
 * (verified via [GovernanceVerifier] by the caller before passing in).
 */
object MembershipPolicy {
    fun evaluateMembershipDiff(
        scope: ConversationScope,
        beforeDeviceIds: List<ByteArray>,
        afterDeviceIds: List<ByteArray>,
        commitSignerDeviceId: ByteArray,
        state: RosterStateView,
        authorizationsVerified: List<ByteArray> = emptyList(),
        authorizedKindIsSelfLeave: (ByteArray) -> Boolean = { false },
    ): AuthorityVerdict {
        fun containsId(list: List<ByteArray>, id: ByteArray) = list.any { MessageDigest.isEqual(it, id) }

        if (!state.isActiveDevice(commitSignerDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "commit signer is not an active roster device")
        }
        val signerDevice = state.device(commitSignerDeviceId)!!
        if (!scope.signerInScope(signerDevice.memberId)) {
            return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "commit signer outside conversation scope")
        }

        val beforeUnique = beforeDeviceIds.map { hexKey(it) }.toSet().size
        val afterUnique = afterDeviceIds.map { hexKey(it) }.toSet().size
        if (beforeUnique != beforeDeviceIds.size || afterUnique != afterDeviceIds.size) {
            return AuthorityVerdict.Denied(ErrorCode.WIRE_MALFORMED, "duplicate deviceId in MLS leaf list")
        }

        // BEFORE leaves must belong to the conversation's member scope (removes unrecorded foreign leaves).
        for (id in beforeDeviceIds) {
            val d = state.device(id)
                ?: return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "before leaf unknown in roster")
            if (!scope.memberInScope(d.memberId)) {
                return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "before leaf outside group scope")
            }
        }
        // AFTER leaves must be ACTIVE roster devices inside scope and on ACTIVE members.
        for (id in afterDeviceIds) {
            if (!state.isActiveDevice(id)) {
                return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "after leaf is not an ACTIVE roster device")
            }
            val d = state.device(id)!!
            if (!scope.memberInScope(d.memberId)) {
                return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "after leaf outside group member scope")
            }
        }

        val added = afterDeviceIds.filter { !containsId(beforeDeviceIds, it) }
        val removed = beforeDeviceIds.filter { !containsId(afterDeviceIds, it) }

        // Family group: non-admin committer may never add/remove other people's devices.
        if (scope.type == ConversationType.FAMILY && !state.isActiveAdminDevice(commitSignerDeviceId)) {
            val touchesOthers = (added + removed).any {
                val owner = state.device(it)!!.memberId
                !owner.contentEquals(signerDevice.memberId)
            }
            if (touchesOthers) {
                return AuthorityVerdict.Denied(ErrorCode.MLS_POLICY_REJECTED, "non-admin family commit touches other members")
            }
        }

        // Removals must be backed by revocation / self-leave / removal of already-removed member
        // (and in non-FAMILY groups, removal by an owning member's own device is owner-authorized).
        val authIds = authorizationsVerified.map { hexKey(it) }.toSet()
        for (id in removed) {
            val d = state.device(id)!!
            val deviceRevokedInRoster = d.status == DeviceStatus.REVOKED
            val memberRemovedInRoster = state.member(d.memberId)?.status == MemberStatus.REMOVED
            val inSignedAuthList = authIds.contains(hexKey(id))
            val ownerSelfRemoval = scope.type != ConversationType.FAMILY &&
                MessageDigest.isEqual(signerDevice.memberId, d.memberId)
            val ownFamilySelfLeave = inSignedAuthList &&
                authorizedKindIsSelfLeave(id) &&
                MessageDigest.isEqual(signerDevice.memberId, d.memberId)
            if (!(deviceRevokedInRoster || memberRemovedInRoster || inSignedAuthList || ownerSelfRemoval || ownFamilySelfLeave)) {
                return AuthorityVerdict.Denied(
                    ErrorCode.MLS_POLICY_REJECTED,
                    "removal of device ${hexKey(id).take(8)} lacks revocation or self-leave authorization",
                )
            }
        }

        // Self-Sync removals also must not be arbitrary: enforced above (owner or signed auth).
        return AuthorityVerdict.Allowed
    }
}
