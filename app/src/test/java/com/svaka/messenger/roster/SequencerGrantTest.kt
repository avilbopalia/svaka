package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SequencerGrantTest {
    private fun device() = com.svaka.messenger.crypto.P256.generateKeyPair().let { kp ->
        val pub = P256.encode(kp.public).uncompressed
        Triple(P256.deviceId(pub), pub, kp)
    }

    private val aDev = device()
    private val aDev2 = device()
    private val bDev = device()

    private val aId = aDev.first
    private val aPub = aDev.second
    private val aKey = aDev.third.private
    private val a2Id = aDev2.first
    private val a2Pub = aDev2.second
    private val a2Key = aDev2.third.private
    private val bId = bDev.first
    private val bPub = bDev.second
    private val bKey = bDev.third.private

    private val mA = ByteArray(16) { 1 }
    private val mB = ByteArray(16) { 2 }
    private val groupId = ByteArray(32) { 7 }

    private fun state(memberAAdmin: Boolean = true, memberBAdmin: Boolean = false): RosterStateView {
        val roleA = if (memberAAdmin) MemberRole.CO_ADMIN else MemberRole.MEMBER
        val roleB = if (memberBAdmin) MemberRole.CO_ADMIN else MemberRole.MEMBER
        val policy = FamilyPolicy(1, 1, listOf(aId, bId))
        return RosterStateView(
            listOf(RosterMemberView(mA, roleA, MemberStatus.ACTIVE), RosterMemberView(mB, roleB, MemberStatus.ACTIVE)),
            listOf(
                RosterDeviceView(aId, mA, aPub, DeviceStatus.ACTIVE),
                RosterDeviceView(a2Id, mA, a2Pub, DeviceStatus.ACTIVE),
                RosterDeviceView(bId, mB, bPub, DeviceStatus.ACTIVE),
            ),
            policy,
            ByteArray(32) { 3 },
        )
    }

    private fun grant(term: Long, newSeq: ByteArray = aId, prevSeq: ByteArray? = null) = SequencerGrant(
        groupId = groupId,
        newTerm = term,
        newSequencerDeviceId = newSeq,
        previousSequencerDeviceId = prevSeq,
        rosterVersion = 4,
        issuedAtMs = 1000,
        reason = if (term == 1L) GrantReason.INIT else GrantReason.FAILOVER,
    )

    private fun sign(kpPriv: java.security.PrivateKey, g: SequencerGrant) =
        P256.signRaw(kpPriv, g.signingBytes())

    @Test
    fun family_grant_requires_admin_priority_and_distinct_admin_quorum_and_monotonic_term() {
        val st = state(memberAAdmin = true, memberBAdmin = false)
        val ctx = GrantGroupContext(ConversationType.FAMILY, groupId, listOf(aId, bId), highestCommittedTerm = 1)
        val g = grant(2, newSeq = aId)

        // Non-admin new sequencer rejected even if listed in priority.
        val ctxNonAdmin = GrantGroupContext(ConversationType.FAMILY, groupId, listOf(bId), highestCommittedTerm = 1)
        val gB = grant(2, newSeq = bId)
        val sigB = listOf(bId to sign(bKey, gB))
        assertTrue(SequencerGrantVerifier.verify(gB, sigB, ctxNonAdmin, st) is AuthorityVerdict.Denied)

        // Term 2 when highest committed = 1 passes monotonicity; non-admin signer B fails family rule.
        assertTrue(SequencerGrantVerifier.verify(g, sigB.map { Pair(bId, sign(bKey, g)) }, ctx, st) is AuthorityVerdict.Denied)

        // Valid admin A signature works.
        val sigA = listOf(aId to sign(aKey, g))
        assertEquals(AuthorityVerdict.Allowed, SequencerGrantVerifier.verify(g, sigA, ctx, st))
        assertEquals(AuthorityVerdict.Allowed, SequencerGrantVerifier.verify(SequencerGrant.decode(g.encode()), SequencerGrantSignatures.decode(SequencerGrantSignatures.encode(sigA)), ctx, st))

        // Stale term rejected with E-3005.
        val stale = grant(1, newSeq = aId)
        val v = SequencerGrantVerifier.verify(stale, listOf(aId to sign(aKey, stale)), ctx, st)
        assertTrue(v is AuthorityVerdict.Denied && (v as AuthorityVerdict.Denied).code == ErrorCode.MLS_SEQUENCER_TERM_STALE)

        // Two distinct admins needed when 2 admins exist: second admin B promoted here.
        val stTwoAdmins = state(memberAAdmin = true, memberBAdmin = true)
        val ctxTwo = GrantGroupContext(ConversationType.FAMILY, groupId, listOf(aId, bId), highestCommittedTerm = 1)
        val onlyA = listOf(aId to sign(aKey, g), a2Id to sign(a2Key, g)) // 2 devices of A = still 1 member
        assertTrue(SequencerGrantVerifier.verify(g, onlyA, ctxTwo, stTwoAdmins) is AuthorityVerdict.Denied)
        val both = listOf(aId to sign(aKey, g), bId to sign(bKey, g))
        assertEquals(AuthorityVerdict.Allowed, SequencerGrantVerifier.verify(g, both, ctxTwo, stTwoAdmins))
    }

    @Test
    fun direct_and_self_sync_scope_rules_and_term_fence() {
        val st = state()
        val directCtx = GrantGroupContext(
            ConversationType.DIRECT, groupId, listOf(aId, bId), memberA = mA, memberB = mB, highestCommittedTerm = 5,
        )
        val g = grant(6, newSeq = aId)
        // Alice alone cannot hijack Bob's 1:1 sequencer.
        assertTrue(SequencerGrantVerifier.verify(g, listOf(aId to sign(aKey, g)), directCtx, st) is AuthorityVerdict.Denied)
        // Both members' devices -> allowed.
        assertEquals(
            AuthorityVerdict.Allowed,
            SequencerGrantVerifier.verify(g, listOf(aId to sign(aKey, g), bId to sign(bKey, g)), directCtx, st),
        )
        // Clean handover by current valid sequencer (B) with B signature only -> allowed.
        val handoverCtx = directCtx.copy(currentSequencerDeviceId = bId)
        val gHandover = grant(6, newSeq = aId, prevSeq = bId)
        assertEquals(
            AuthorityVerdict.Allowed,
            SequencerGrantVerifier.verify(gHandover, listOf(bId to sign(bKey, gHandover)), handoverCtx, st),
        )

        // SELF_SYNC owned by M_A: B's signature rejected; A's accepted.
        val selfCtx = GrantGroupContext(
            ConversationType.SELF_SYNC, groupId, listOf(aId), selfSyncOwnerMemberId = mA, highestCommittedTerm = 0,
        )
        val gSelf = grant(1, newSeq = aId)
        assertEquals(
            AuthorityVerdict.Allowed,
            SequencerGrantVerifier.verify(gSelf, listOf(aId to sign(aKey, gSelf)), selfCtx, st),
        )
        assertTrue(SequencerGrantVerifier.verify(gSelf, listOf(bId to sign(bKey, gSelf)), selfCtx, st) is AuthorityVerdict.Denied)

        // Term fence rejects stale and non-leader authors.
        val fence = SequencerTermFence(5, bId)
        assertTrue(fence.checkCommit(4, bId) is AuthorityVerdict.Denied)
        assertTrue(fence.checkCommit(5, aId) is AuthorityVerdict.Denied)
        assertEquals(AuthorityVerdict.Allowed, fence.checkCommit(5, bId))
        assertTrue(fence.applyVerifiedGrant(gHandover))
        assertEquals(6L, fence.highestTerm)
    }
}
