package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.sync.SequenceReconciler
import com.svaka.messenger.sync.SequenceVector
import com.svaka.messenger.vault.crypto.BlobAAD
import com.svaka.messenger.vault.crypto.BlobKeyEnvelope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicyBranchCoverageTest {
    private class Node {
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public).uncompressed
        val devId = P256.deviceId(pub)

        fun sign(m: ByteArray) = P256.signRaw(kp.private, m)
    }

    private val nA = Node()
    private val nA2 = Node()
    private val nB = Node()
    private val nC = Node()
    private val nC2 = Node()
    private val recKp = P256.generateKeyPair()
    private val recPub = P256.encode(recKp.public).uncompressed
    private val genesisHash = ByteArray(32) { 0x44 }

    private fun memberIdOf(node: Node): ByteArray = when (node) {
        nA, nA2 -> ByteArray(16) { 0xA1.toByte() }
        nB -> ByteArray(16) { 0xB1.toByte() }
        else -> ByteArray(16) { 0xC1.toByte() }
    }

    private fun baseMembers(cRole: MemberRole = MemberRole.MEMBER) = listOf(
        RosterMemberView(memberIdOf(nA), MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
        RosterMemberView(memberIdOf(nB), MemberRole.CO_ADMIN, MemberStatus.ACTIVE),
        RosterMemberView(memberIdOf(nC), cRole, MemberStatus.ACTIVE),
    )

    private fun baseDevices() = listOf(
        RosterDeviceView(nA.devId, memberIdOf(nA), nA.pub, DeviceStatus.ACTIVE),
        RosterDeviceView(nA2.devId, memberIdOf(nA), nA2.pub, DeviceStatus.ACTIVE),
        RosterDeviceView(nB.devId, memberIdOf(nB), nB.pub, DeviceStatus.ACTIVE),
        RosterDeviceView(nC.devId, memberIdOf(nC), nC.pub, DeviceStatus.ACTIVE),
        RosterDeviceView(nC2.devId, memberIdOf(nC), nC2.pub, DeviceStatus.ACTIVE),
    )

    private fun state(
        members: List<RosterMemberView> = baseMembers(),
        devices: List<RosterDeviceView> = baseDevices(),
        policy: FamilyPolicy = FamilyPolicy(2, 1, listOf(nA.devId)),
        recPubOverride: ByteArray? = recPub,
    ) = RosterStateView(members, devices, policy, genesisHash, recPubOverride)

    private fun rec(
        action: GovernanceAction, targetM: ByteArray? = null, targetD: ByteArray? = null,
        role: MemberRole? = null, qp: Int = 0, actor: ByteArray = nA.devId, genesis: ByteArray = genesisHash,
    ) = GovernanceRecord(action, genesis, actor, targetM, targetD, role, qp, 10_000, ByteArray(16) { 7 })

    private fun env(record: GovernanceRecord, vararg signers: Pair<ByteArray, ByteArray>): GovernanceEnvelope {
        val list = if (signers.isEmpty()) listOf(nB.devId to nB.sign(record.signingBytes())) else signers.toList()
        return GovernanceEnvelope(record, list)
    }

    private fun sigFor(r: GovernanceRecord, devId: ByteArray, signer: Node) =
        GovernanceVerifier.signWithDevice(r, devId, signer::sign)

    private fun assertDenied(v: AuthorityVerdict, expected: ErrorCode? = null) {
        assertTrue("Expected Denied got $v", v is AuthorityVerdict.Denied)
        if (expected != null) assertEquals(expected, (v as AuthorityVerdict.Denied).code)
    }

    private fun assertAllowed(v: AuthorityVerdict) = assertEquals(AuthorityVerdict.Allowed, v)

    @Test
    fun governance_admin_actions_all_precondition_and_quorum_branches() {
        val st = state()

        val wrongGen = rec(GovernanceAction.PROMOTE_CO_ADMIN, targetM = memberIdOf(nC), role = MemberRole.CO_ADMIN, genesis = ByteArray(32) { 0x99.toByte() })
        assertDenied(GovernanceVerifier.verifyAction(env(wrongGen, sigFor(wrongGen, nA.devId, nA)), st), ErrorCode.QUORUM_INSUFFICIENT)

        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.PROMOTE_CO_ADMIN, role = MemberRole.CO_ADMIN)), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        val missingM = ByteArray(16) { 0x7F }
        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.PROMOTE_CO_ADMIN, targetM = missingM, role = MemberRole.CO_ADMIN)), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.PROMOTE_CO_ADMIN, targetM = memberIdOf(nB), role = MemberRole.CO_ADMIN)), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.PROMOTE_CO_ADMIN, targetM = memberIdOf(nC), role = MemberRole.MEMBER)), st), ErrorCode.QUORUM_INSUFFICIENT)
        val pRec = rec(GovernanceAction.PROMOTE_CO_ADMIN, targetM = memberIdOf(nC), role = MemberRole.CO_ADMIN)
        assertDenied(GovernanceVerifier.verifyAction(env(pRec, sigFor(pRec, nC.devId, nC)), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertAllowed(GovernanceVerifier.verifyAction(env(pRec, sigFor(pRec, nA.devId, nA)), st))

        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.DEMOTE_CO_ADMIN, targetM = memberIdOf(nC), role = MemberRole.MEMBER)), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.DEMOTE_CO_ADMIN, targetM = memberIdOf(nB), role = MemberRole.CO_ADMIN)), st), ErrorCode.QUORUM_INSUFFICIENT)
        val dRec = rec(GovernanceAction.DEMOTE_CO_ADMIN, targetM = memberIdOf(nB), role = MemberRole.MEMBER)
        assertDenied(GovernanceVerifier.verifyAction(env(dRec, sigFor(dRec, nA.devId, nA)), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertAllowed(GovernanceVerifier.verifyAction(env(dRec, sigFor(dRec, nA.devId, nA), sigFor(dRec, nB.devId, nB)), st))

        val stOnlyB = state(
            members = listOf(
                RosterMemberView(memberIdOf(nA), MemberRole.MEMBER, MemberStatus.ACTIVE),
                RosterMemberView(memberIdOf(nB), MemberRole.CO_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(memberIdOf(nC), MemberRole.MEMBER, MemberStatus.ACTIVE),
            )
        )
        assertDenied(GovernanceVerifier.verifyAction(env(dRec, sigFor(dRec, nB.devId, nB)), stOnlyB), ErrorCode.QUORUM_INSUFFICIENT)

        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.REMOVE_MEMBER)), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        val stRemovedC = state(
            members = listOf(
                baseMembers()[0], baseMembers()[1], RosterMemberView(memberIdOf(nC), MemberRole.MEMBER, MemberStatus.REMOVED),
            )
        )
        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.REMOVE_MEMBER, targetM = memberIdOf(nC))), stRemovedC), ErrorCode.TARGET_MEMBER_MISMATCH)
        val remNonAdmin = rec(GovernanceAction.REMOVE_MEMBER, targetM = memberIdOf(nC))
        assertAllowed(GovernanceVerifier.verifyAction(env(remNonAdmin, sigFor(remNonAdmin, nA.devId, nA)), st))
        val remAdmin = rec(GovernanceAction.REMOVE_MEMBER, targetM = memberIdOf(nB))
        assertDenied(GovernanceVerifier.verifyAction(env(remAdmin, sigFor(remAdmin, nA.devId, nA)), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertAllowed(GovernanceVerifier.verifyAction(env(remAdmin, sigFor(remAdmin, nA.devId, nA), sigFor(remAdmin, nB.devId, nB)), st))
        assertDenied(GovernanceVerifier.verifyAction(env(remAdmin, sigFor(remAdmin, nB.devId, nB)), stOnlyB), ErrorCode.QUORUM_INSUFFICIENT)

        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.REVOKE_DEVICE)), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        val revokedDevs = baseDevices().map { if (it.deviceId.contentEquals(nC.devId)) it.copy(status = DeviceStatus.REVOKED) else it }
        val rRev = rec(GovernanceAction.REVOKE_DEVICE, targetD = nC.devId)
        assertDenied(GovernanceVerifier.verifyAction(env(rRev, sigFor(rRev, nA.devId, nA)), state(devices = revokedDevs)), ErrorCode.TARGET_MEMBER_MISMATCH)
        val mismMem = rec(GovernanceAction.REVOKE_DEVICE, targetD = nC.devId, targetM = memberIdOf(nA))
        assertDenied(GovernanceVerifier.verifyAction(env(mismMem, sigFor(mismMem, nA.devId, nA)), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        val stSoloAdminDevice = state(
            members = listOf(RosterMemberView(memberIdOf(nA), MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE)),
            devices = listOf(RosterDeviceView(nA.devId, memberIdOf(nA), nA.pub, DeviceStatus.ACTIVE)),
            policy = FamilyPolicy(1, 1, listOf(nA.devId)),
        )
        val revSolo = rec(GovernanceAction.REVOKE_DEVICE, targetD = nA.devId, targetM = memberIdOf(nA))
        assertDenied(GovernanceVerifier.verifyAction(env(revSolo, sigFor(revSolo, nA.devId, nA)), stSoloAdminDevice), ErrorCode.QUORUM_INSUFFICIENT)
        val revValid = rec(GovernanceAction.REVOKE_DEVICE, targetD = nA2.devId)
        assertAllowed(GovernanceVerifier.verifyAction(env(revValid, sigFor(revValid, nA.devId, nA)), st))

        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.CHANGE_QUORUM_POLICY, qp = 0)), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(rec(GovernanceAction.CHANGE_QUORUM_POLICY, qp = 9)), st), ErrorCode.QUORUM_INSUFFICIENT)
        val qpRec = rec(GovernanceAction.CHANGE_QUORUM_POLICY, qp = 1)
        assertAllowed(GovernanceVerifier.verifyAction(env(qpRec, sigFor(qpRec, nA.devId, nA), sigFor(qpRec, nB.devId, nB)), st))
        val rootPol = rec(GovernanceAction.CHANGE_ROOT_POLICY)
        assertAllowed(GovernanceVerifier.verifyAction(env(rootPol, sigFor(rootPol, nA.devId, nA), sigFor(rootPol, nB.devId, nB)), st))

        val badSigRec = rec(GovernanceAction.REVOKE_DEVICE, targetD = nA2.devId)
        assertDenied(GovernanceVerifier.verifyAction(env(badSigRec, Pair(nA.devId, ByteArray(64) { 1 })), st), ErrorCode.QUORUM_INSUFFICIENT)
    }

    @Test
    fun governance_self_leave_and_recovery_succession_branches() {
        val st = state()
        val slBase = rec(GovernanceAction.SELF_LEAVE_DEVICE, targetM = memberIdOf(nC), targetD = nC2.devId, actor = nC2.devId)
        val validSelfSig = Pair(nC2.devId, nC2.sign(slBase.signingBytes()))

        assertAllowed(GovernanceVerifier.verifyAction(env(slBase, validSelfSig), st))
        assertDenied(GovernanceVerifier.verifyAction(env(slBase.copy(targetMemberId = null), validSelfSig), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        assertDenied(GovernanceVerifier.verifyAction(env(slBase, validSelfSig, Pair(nC.devId, nC.sign(slBase.signingBytes()))), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(slBase, Pair(nC.devId, nC.sign(slBase.signingBytes()))), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(slBase, Pair(nA.devId, nA.sign(slBase.signingBytes()))), st), ErrorCode.QUORUM_INSUFFICIENT)
        // SELF_LEAVE_DEVICE with mismatched targetDeviceId (signer nC own device, target nC2):
        val mismTarget = rec(GovernanceAction.SELF_LEAVE_DEVICE, targetM = memberIdOf(nC), targetD = nC2.devId, actor = nC.devId)
        assertDenied(GovernanceVerifier.verifyAction(env(mismTarget, Pair(nC.devId, nC.sign(mismTarget.signingBytes()))), st), ErrorCode.TARGET_MEMBER_MISMATCH)
        // Invalid signature with active owner signer:
        assertDenied(GovernanceVerifier.verifyAction(env(slBase, Pair(nC2.devId, ByteArray(64) { 1 })), st), ErrorCode.QUORUM_INSUFFICIENT)

        // Self-leave on removed member:
        val stRem = state(
            members = listOf(
                baseMembers()[0], baseMembers()[1], RosterMemberView(memberIdOf(nC), MemberRole.MEMBER, MemberStatus.REMOVED),
            )
        )
        assertDenied(GovernanceVerifier.verifyAction(env(slBase, validSelfSig), stRem), ErrorCode.TARGET_MEMBER_MISMATCH)

        // SELF_LEAVE_MEMBER valid path:
        val slm = rec(GovernanceAction.SELF_LEAVE_MEMBER, targetM = memberIdOf(nC), actor = nC.devId)
        assertAllowed(GovernanceVerifier.verifyAction(env(slm, Pair(nC.devId, nC.sign(slm.signingBytes()))), st))

        // Recovery succession branches:
        val succ = rec(
            GovernanceAction.ADMIN_RECOVERY_SUCCESSION, targetM = memberIdOf(nC), targetD = nC2.devId,
            role = MemberRole.CO_ADMIN, actor = nC2.devId,
        )
        val recSig = Pair(GovernanceVerifier.recoverySignerId(recPub), P256.signRaw(recKp.private, succ.signingBytes()))
        assertAllowed(GovernanceVerifier.verifyAction(env(succ, recSig), st))
        assertDenied(GovernanceVerifier.verifyAction(env(succ, recSig), state(recPubOverride = null)), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(succ.copy(targetMemberId = null), recSig), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(succ.copy(actorDeviceId = nA.devId), recSig), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(succ, recSig, recSig.copy(first = ByteArray(32) { 0x77 })), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(succ, Pair(ByteArray(32) { 0x77 }, recSig.second)), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(GovernanceVerifier.verifyAction(env(succ, Pair(recSig.first, ByteArray(64) { 2 })), st), ErrorCode.QUORUM_INSUFFICIENT)
        assertDenied(
            GovernanceVerifier.verifyAction(
                env(succ, recSig),
                state(
                    members = baseMembers(cRole = MemberRole.MEMBER).map {
                        if (it.role == MemberRole.MEMBER && it.memberId.contentEquals(memberIdOf(nC))) it.copy(status = MemberStatus.REMOVED) else it
                    }
                )
            ),
            ErrorCode.TARGET_MEMBER_MISMATCH
        )
    }

    @Test
    fun governance_record_and_envelope_strict_decoding_errors() {
        val r = rec(GovernanceAction.REVOKE_DEVICE, targetD = nC.devId)
        val e = env(r, sigFor(r, nA.devId, nA))
        assertTrue(GovernanceEnvelope.decode(e.encode()).record.signingBytes().contentEquals(r.signingBytes()))
        assertTrue(GovernanceEnvelope.decode(e.encode()).encode().contentEquals(e.encode()))

        for (bad in listOf(
            byteArrayOf(0x01), r.encodeUnsigned(), ByteArray(0),
        )) {
            try {
                GovernanceEnvelope.decode(bad)
                throw AssertionError("bad envelope accepted")
            } catch (_: ProtocolException) {
            }
        }
        // Envelope with high-S signature rejected by constructor.
        try {
            val highS = EcdsaP1363TestHighS.highS()
            GovernanceEnvelope(r, listOf(Pair(nA.devId, highS)))
            throw AssertionError("high-S accepted")
        } catch (_: IllegalArgumentException) {
        }
        // Decode envelope with duplicate signer ids -> init require fails wrapped in ProtocolException.
        val sig = sigFor(r, nA.devId, nA)
        val rawDup = com.svaka.messenger.wire.CborMapBuilder()
            .put(1, 1).put(2, r.encodeUnsigned())
            .put(
                3,
                com.svaka.messenger.wire.CborValue.Arr(
                    listOf(
                        com.svaka.messenger.wire.CborMapBuilder().put(1, sig.first).put(2, sig.second).build(),
                        com.svaka.messenger.wire.CborMapBuilder().put(1, sig.first).put(2, sig.second).build(),
                    ),
                ),
            ).build()
        try {
            GovernanceEnvelope.decode(com.svaka.messenger.wire.CanonicalCbor.encode(rawDup))
            throw AssertionError("duplicate signer ids accepted")
        } catch (_: ProtocolException) {
        }
    }

    private object EcdsaP1363TestHighS {
        fun highS(): ByteArray {
            // r = 1, s = n - 1 (> halfN)
            val r = java.math.BigInteger.ONE
            val s = com.svaka.messenger.crypto.EcdsaP1363.N.subtract(java.math.BigInteger.ONE)
            val out = ByteArray(64)
            val rb = r.toByteArray()
            rb.copyInto(out, 32 - rb.size)
            val sb = s.toByteArray()
            if (sb.size == 32) sb.copyInto(out, 32) else sb.copyInto(out, 64 - sb.size)
            return out
        }
    }

    @Test
    fun membership_policy_all_branch_conditions() {
        val st = state()
        val scopeFam = ConversationScope(ConversationType.FAMILY)
        val scopeDir = ConversationScope(ConversationType.DIRECT, memberA = memberIdOf(nA), memberB = memberIdOf(nB))
        val scopeSelf = ConversationScope(ConversationType.SELF_SYNC, selfSyncOwnerMemberId = memberIdOf(nA))

        // Signer not active:
        val unknownSigner = ByteArray(32) { 0x99.toByte() }
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeFam, emptyList(), emptyList(), unknownSigner, st), ErrorCode.MLS_POLICY_REJECTED)
        // DIRECT signer outside {A,B}:
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeDir, listOf(nC.devId), listOf(nC.devId), nC.devId, st), ErrorCode.MLS_POLICY_REJECTED)
        // Duplicate deviceIds:
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(nA.devId, nA.devId), listOf(nA.devId), nA.devId, st), ErrorCode.WIRE_MALFORMED)
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(nA.devId), listOf(nA.devId, nA.devId), nA.devId, st), ErrorCode.WIRE_MALFORMED)
        // BEFORE unknown in roster:
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(ByteArray(32) { 0x77 }), listOf(nA.devId), nA.devId, st), ErrorCode.MLS_POLICY_REJECTED)
        // BEFORE outside scope (C in DIRECT):
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeDir, listOf(nC.devId), listOf(nC.devId), nA.devId, st), ErrorCode.MLS_POLICY_REJECTED)
        // AFTER not active roster device:
        val stCRev = state(devices = baseDevices().map { if (it.deviceId.contentEquals(nC.devId)) it.copy(status = DeviceStatus.REVOKED) else it })
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(nA.devId), listOf(nA.devId, nC.devId), nA.devId, stCRev), ErrorCode.MLS_POLICY_REJECTED)
        // AFTER outside DIRECT scope:
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeDir, listOf(nA.devId), listOf(nA.devId, nC.devId), nA.devId, st), ErrorCode.MLS_POLICY_REJECTED)
        // SELF_SYNC scope mismatch:
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeSelf, listOf(nA.devId), listOf(nA.devId, nB.devId), nA.devId, st), ErrorCode.MLS_POLICY_REJECTED)
        // Non-admin family removal touching others rejected:
        assertDenied(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(nC.devId, nA.devId), listOf(nC.devId), nC.devId, st, authorizationsVerified = listOf(nA.devId)), ErrorCode.MLS_POLICY_REJECTED)
        // Non-admin family own removal with auth allowed:
        assertAllowed(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(nC.devId), emptyList(), nC.devId, st, authorizationsVerified = listOf(nC.devId)))
        // Removal of member already REMOVED in roster allowed without extra auth:
        val stRemovedC = state(members = listOf(baseMembers()[0], baseMembers()[1], RosterMemberView(memberIdOf(nC), MemberRole.MEMBER, MemberStatus.REMOVED)))
        assertAllowed(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(nC.devId), emptyList(), nA.devId, stRemovedC))
        // Removal of device already REVOKED in roster allowed:
        val stRevC = state(devices = baseDevices().map { if (it.deviceId.contentEquals(nC.devId)) it.copy(status = DeviceStatus.REVOKED) else it })
        assertAllowed(MembershipPolicy.evaluateMembershipDiff(scopeFam, listOf(nC.devId), emptyList(), nA.devId, stRevC))
        // Owner self-removal in SELF_SYNC allowed:
        val twoOfA = listOf(nA.devId, nA2.devId)
        assertAllowed(MembershipPolicy.evaluateMembershipDiff(scopeSelf, twoOfA, listOf(nA.devId), nA.devId, st))
    }

    @Test
    fun invite_nonce_machine_full_state_by_event_matrix() {
        val allEvents = listOf(
            InviteEvent.Consume, InviteEvent.TimerExpired, InviteEvent.CancelOrRegenerate,
            InviteEvent.SasMismatchOrCancel, InviteEvent.BootstrapHello(1_000), InviteEvent.BootstrapHello(5_000),
            InviteEvent.BootstrapProofFailed, InviteEvent.AttestationFailed, InviteEvent.VerifyAt(5_000),
        )
        for (st in InviteState.entries) {
            for (ev in allEvents) {
                val step = InviteNonceMachine.apply(st, ev, expiryUnixSec = 2_000)
                if (st.isTerminal) {
                    assertEquals(st, step.state)
                    assertFalse(step.changed)
                    assertNotNull(step.error)
                } else {
                    val expectedState = when (ev) {
                        is InviteEvent.Consume -> InviteState.CONSUMED
                        is InviteEvent.TimerExpired -> InviteState.EXPIRED
                        is InviteEvent.CancelOrRegenerate -> InviteState.BURNED
                        is InviteEvent.SasMismatchOrCancel -> InviteState.BURNED
                        is InviteEvent.BootstrapProofFailed -> InviteState.BURNED
                        is InviteEvent.AttestationFailed -> InviteState.ACTIVE
                        is InviteEvent.BootstrapHello -> if (ev.nowUnixSec > 2_060) InviteState.EXPIRED else InviteState.ACTIVE
                        is InviteEvent.VerifyAt -> if (ev.nowUnixSec > 2_060) InviteState.EXPIRED else InviteState.ACTIVE
                    }
                    assertEquals("ev=$ev", expectedState, step.state)
                }
            }
        }
        assertEquals(ErrorCode.SAS_MISMATCH_OR_CANCELLED, InviteNonceMachine.apply(InviteState.ACTIVE, InviteEvent.SasMismatchOrCancel, 2_000).error)
        assertEquals(InviteState.CONSUMED, InviteNonceMachine.consumeAt(InviteState.ACTIVE, 1_500, 2_000).state)
        assertEquals(InviteState.EXPIRED, InviteNonceMachine.consumeAt(InviteState.ACTIVE, 2_061, 2_000).state)
        try {
            InviteNonceMachine.initial(0, 301)
            throw AssertionError("invalid lifetime accepted")
        } catch (_: IllegalArgumentException) {
        }
        try {
            InviteNonceMachine.apply(InviteState.ACTIVE, InviteEvent.VerifyAt(1), 2_000, skewSec = 61)
            throw AssertionError("skew > 60 accepted")
        } catch (_: IllegalArgumentException) {
        }
        assertEquals(ErrorCode.INVITE_NONCE_BURNED, InviteNonceMachine.terminalError(InviteState.BURNED))
        assertEquals(ErrorCode.INVITE_EXPIRED, InviteNonceMachine.terminalError(InviteState.EXPIRED))
        assertEquals(null, InviteNonceMachine.terminalError(InviteState.ACTIVE))
    }

    @Test
    fun sequence_reconciler_and_vector_edge_branches() {
        val v = SequenceVector(10, 12, ByteArray(512))
        assertTrue(v.peerHas(11))
        assertFalse(v.peerHas(13)) // bitmap all zero
        assertFalse(v.peerHas(12 + 5000))
        assertFalse(v.peerHas(9))
        assertTrue(SequenceVector.decode(v.encode()).presentBitmap.contentEquals(v.presentBitmap))

        for (b in listOf(ByteArray(10), SequenceVector(10, 12, ByteArray(512)).encode() + byteArrayOf(1))) {
            try {
                SequenceVector.decode(b)
                throw AssertionError("bad vector bytes accepted")
            } catch (_: ProtocolException) {
            }
        }
        try {
            SequenceVector(10, 5, ByteArray(512))
            throw AssertionError("highest below floor-1 accepted")
        } catch (_: IllegalArgumentException) {
        }

        try {
            SequenceReconciler.validateGetPageRequest(0, 5, 10)
            throw AssertionError("start 0 accepted")
        } catch (_: ProtocolException) {
        }
        try {
            SequenceReconciler.validateGetPageRequest(5, 2, 10)
            throw AssertionError("end < start accepted")
        } catch (_: ProtocolException) {
        }
        try {
            SequenceReconciler.validateGetPageRequest(5, 20, 129)
            throw AssertionError("maxCount > 128 accepted")
        } catch (_: ProtocolException) {
        }
        assertEquals(listOf(5L..8L), SequenceReconciler.validateGetPageRequest(5, 20, 4))
        val big = ByteArray(SequenceReconciler.MAX_PAGE_BYTES - 4)
        assertEquals(1, SequenceReconciler.buildPage(listOf(big, big), 1).size)
        try {
            SequenceReconciler.buildPage(listOf(ByteArray(SequenceReconciler.MAX_PAGE_BYTES)), 1)
            throw AssertionError("oversize single frame silently dropped")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.FRAME_TOO_LARGE, e.error)
        }
        // maxRanges cap respected:
        val ranges = SequenceReconciler.computeWantRanges(SequenceVector(1, 10, ByteArray(512)), 1, { false }, maxRanges = 1)
        assertEquals(1, ranges.size)
    }

    @Test
    fun key_package_pool_policy_bounds_and_rate_limiter_branches() {
        assertEquals(40, KeyPackagePoolPolicy.targetBatch(true, 40))
        assertEquals(0, KeyPackagePoolPolicy.targetBatch(false, 40))
        for (bad in listOf(29, 51)) {
            try {
                KeyPackagePoolPolicy.validateBatchSize(bad)
                throw AssertionError("bad batch size $bad accepted")
            } catch (_: IllegalArgumentException) {
            }
        }
        assertTrue(KeyPackagePoolPolicy.needsReplenish(0, true))
        assertFalse(KeyPackagePoolPolicy.needsReplenish(0, false))
        assertEquals(0, KeyPackagePoolPolicy.replenishCount(10, 40))
        assertEquals(30, KeyPackagePoolPolicy.replenishCount(0, 30))
        assertTrue(KeyPackagePoolPolicy.ordinaryExpirySec(100) > 100)
        assertTrue(KeyPackagePoolPolicy.lastResortExpirySec(100) < KeyPackagePoolPolicy.ordinaryExpirySec(100))

        var now = 0L
        val rl = KeyPackagePoolPolicy.LastResortRateLimiter(maxPerWindow = 1, windowMs = 1_000, monotonicMs = { now })
        assertTrue(rl.tryAcquire(nA.devId))
        assertFalse(rl.tryAcquire(nA.devId))
        assertFalse(rl.shouldRotate(nowMs = now + 999, lastResortConsumed = false))
        now += 1_001
        assertTrue(rl.shouldRotate(nowMs = now, lastResortConsumed = false))
        assertTrue(rl.tryAcquire(nA.devId))
        rl.recordRotated(now)
        assertFalse(rl.shouldRotate(nowMs = now + 1, lastResortConsumed = false))
        try {
            rl.tryAcquire(ByteArray(16))
            throw AssertionError("short requester id accepted")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun blob_key_envelope_and_aad_validation_branches() {
        val uuid = "123e4567-e89b-12d3-a456-426614174000"
        val k = BlobKeyEnvelope.create(uuid, ByteArray(32) { 1 }, ByteArray(32) { 2 }, ByteArray(32) { 3 }, 999)
        assertEquals(k, BlobKeyEnvelope.decode(k.encode()))
        assertEquals("123e4567-e89b-12d3-a456-426614174000", k.aadDescriptor().blobId)
        try {
            BlobKeyEnvelope.create("UPPERCASE".lowercase(), ByteArray(32), ByteArray(32), ByteArray(32), 100)
            throw AssertionError("non-UUID blobId accepted")
        } catch (_: IllegalArgumentException) {
        }
        try {
            BlobAAD(blobId = uuid, creatorDeviceId = ByteArray(31))
            throw AssertionError("short creatorDeviceId accepted")
        } catch (_: IllegalArgumentException) {
        }
        val foreignAad = BlobAAD(blobId = "123e4567-e89b-12d3-a456-426614174111", creatorDeviceId = ByteArray(32)).encode()
        val swapped = BlobKeyEnvelope(uuid, ByteArray(32), foreignAad, ByteArray(32), 10)
        try {
            BlobKeyEnvelope.decode(swapped.encode())
            throw AssertionError("AAD blobId mismatch accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.WIRE_MALFORMED, e.error)
        }
    }
}
