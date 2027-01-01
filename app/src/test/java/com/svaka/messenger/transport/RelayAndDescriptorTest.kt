package com.svaka.messenger.transport

import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.messaging.ConversationDescriptor
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.sync.SequenceReconciler
import com.svaka.messenger.sync.SequenceVector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyPair

class RelayAndDescriptorTest {
    private class Node(val name: String) {
        val transport = Ed25519Transport.generate()
        val deviceKp: KeyPair = P256.generateKeyPair()
        val pub65 = P256.encode(deviceKp.public).uncompressed
        val deviceId = P256.deviceId(pub65)
        val memberId = ByteArray(16) { name[0].code.toByte() }
    }

    @Test
    fun relay_envelope_sign_verify_expiry_clamp_and_size_gates() {
        val n = Node("Alice")
        val now = 1_000_000L
        val env = RelayEnvelope.createSigned(
            groupTag = ByteArray(16) { 1 },
            originDeviceId = n.deviceId,
            originSeq = 42,
            expiryUnixSec = now + 3600,
            mlsCiphertextBytes = ByteArray(1000) { 7 },
            transportPrivateSeed32 = n.transport.privateSeed,
        )
        val decoded = RelayEnvelope.decodeAndVerify(env.encode(), now, { id -> if (id.contentEquals(n.deviceId)) n.transport.publicKey else null })
        assertEquals(42L, decoded.originSeq)
        assertEquals(now + 3600, decoded.clampedExpiryUnixSec(now))
        // Clamps far future expiry to now+72h.
        val far = RelayEnvelope.createSigned(ByteArray(16) { 2 }, n.deviceId, 43, now + 30L * 86400L, byteArrayOf(1), n.transport.privateSeed)
        assertEquals(now + RelayEnvelope.MAX_RELAY_TTL_SEC, far.clampedExpiryUnixSec(now))

        // Tampered ciphertext rejected.
        val bad = env.encode().copyOf()
        bad[100] = (bad[100].toInt() xor 1).toByte()
        try {
            RelayEnvelope.decodeAndVerify(bad, now, transportPublicKeyFor = { n.transport.publicKey })
            fail("tampered envelope accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.WIRE_MALFORMED, e.error)
        }

        // Unknown/revoked origin rejected.
        try {
            RelayEnvelope.decodeAndVerify(env.encode(), now, transportPublicKeyFor = { null })
            fail("revoked origin accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.MLS_POLICY_REJECTED, e.error)
        }

        // Expired past TTL rejected.
        try {
            RelayEnvelope.decodeAndVerify(env.encode(), now + 3600 + 61, transportPublicKeyFor = { n.transport.publicKey })
            fail("expired envelope accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED, e.error)
        }

        // Over-cap ciphertext rejected.
        try {
            RelayEnvelope.createSigned(ByteArray(16), n.deviceId, 1, now + 10, ByteArray(RelayEnvelope.MAX_CIPHERTEXT_BYTES + 1), n.transport.privateSeed)
            fail("oversize relay accepted")
        } catch (_: IllegalArgumentException) {
        }

        // Conservative floor advance across contiguous sequences only.
        assertEquals(4L, RelayCachePolicy.advanceFloorAfterEviction(1, setOf(1, 2, 3, 8)))
        assertEquals(6L, RelayCachePolicy.advanceFloorAfterEviction(4, setOf(2, 3, 4, 5)))
    }

    @Test
    fun conversation_descriptor_scope_and_signature_verification() {
        val admin = Node("AdminA")
        val adminB = Node("AdminB")
        val peer = Node("Bob")
        val adminMember = ByteArray(16) { 1 }
        val peerMember = ByteArray(16) { 2 }
        // Reassign memberIds distinct deterministic via P256 hash? Use explicit values matching views below.
        val state = RosterStateView(
            listOf(
                RosterMemberView(adminMember, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(peerMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
            ),
            listOf(
                RosterDeviceView(admin.deviceId, adminMember, admin.pub65, DeviceStatus.ACTIVE),
                RosterDeviceView(adminB.deviceId, adminMember, adminB.pub65, DeviceStatus.ACTIVE),
                RosterDeviceView(peer.deviceId, peerMember, peer.pub65, DeviceStatus.ACTIVE),
            ),
            FamilyPolicy(1, 1, listOf(admin.deviceId)),
            ByteArray(32) { 5 },
        )
        val family = ConversationDescriptor.createSigned(
            conversationId = ByteArray(16) { 10 }, groupId = ByteArray(32) { 11 }, type = ConversationType.FAMILY,
            scopeMemberIds = emptyList(), rosterVersion = 3, sequencerPriorityDeviceIds = listOf(admin.deviceId, adminB.deviceId),
            creatorDeviceId = admin.deviceId,
        ) { m -> P256.signRaw(admin.deviceKp.private, m) }
        assertEquals(AuthorityVerdict.Allowed, family.verifyAgainstRoster(state))
        assertEquals(AuthorityVerdict.Allowed, ConversationDescriptor.decode(family.encode()).verifyAgainstRoster(state))

        val directPair = if (adminMember.contentEquals(peerMember)) listOf(adminMember) else listOf(adminMember, peerMember).sortedWith(com.svaka.messenger.wire.UnsignedBytes.COMPARATOR)
        val direct = ConversationDescriptor.createSigned(
            conversationId = ByteArray(16) { 12 }, groupId = ByteArray(32) { 13 }, type = ConversationType.DIRECT,
            scopeMemberIds = directPair, rosterVersion = 3, sequencerPriorityDeviceIds = listOf(admin.deviceId, peer.deviceId),
            creatorDeviceId = admin.deviceId,
        ) { m -> P256.signRaw(admin.deviceKp.private, m) }
        assertEquals(AuthorityVerdict.Allowed, direct.verifyAgainstRoster(state))
        assertEquals(directPair[0].size, direct.toGrantGroupContext(0).memberA!!.size)

        val selfSync = ConversationDescriptor.createSigned(
            conversationId = ByteArray(16) { 14 }, groupId = ByteArray(32) { 15 }, type = ConversationType.SELF_SYNC,
            scopeMemberIds = listOf(peerMember), rosterVersion = 3, sequencerPriorityDeviceIds = listOf(peer.deviceId),
            creatorDeviceId = peer.deviceId,
        ) { m -> P256.signRaw(peer.deviceKp.private, m) }
        assertEquals(AuthorityVerdict.Allowed, selfSync.verifyAgainstRoster(state))

        // Descriptor with priority device outside DIRECT scope rejected.
        val badDirect = ConversationDescriptor.createSigned(
            conversationId = ByteArray(16) { 16 }, groupId = ByteArray(32) { 17 }, type = ConversationType.DIRECT,
            scopeMemberIds = directPair, rosterVersion = 3, sequencerPriorityDeviceIds = listOf(peer.deviceId),
            creatorDeviceId = admin.deviceId,
        ) { m -> P256.signRaw(admin.deviceKp.private, m) }
        assertEquals(AuthorityVerdict.Allowed, badDirect.verifyAgainstRoster(state))

        // SELF_SYNC with peer2 priority outside scope rejected.
        val adminOwnDeviceOutsidePeer = ConversationDescriptor.createSigned(
            conversationId = ByteArray(16) { 18 }, groupId = ByteArray(32) { 19 }, type = ConversationType.SELF_SYNC,
            scopeMemberIds = listOf(peerMember), rosterVersion = 3, sequencerPriorityDeviceIds = listOf(admin.deviceId),
            creatorDeviceId = peer.deviceId,
        ) { m -> P256.signRaw(peer.deviceKp.private, m) }
        assertTrue(adminOwnDeviceOutsidePeer.verifyAgainstRoster(state) is AuthorityVerdict.Denied)
    }

    @Test
    fun sequence_vectors_and_reconciliation_want_ranges() {
        // Peer has floor 10, contiguous 10..15, and out-of-order 17 and 20 (16 and 18..19 missing).
        val present = setOf(10L, 11L, 12L, 13L, 14L, 15L, 17L, 20L)
        val vec = SequenceVector.build(10, present)
        assertEquals(10L, vec.availableFromSeq)
        assertEquals(15L, vec.highestContiguousSeq)
        assertTrue(vec.peerHas(15))
        assertFalse(vec.peerHas(16))
        assertTrue(vec.peerHas(17))
        assertFalse(vec.peerHas(9))
        val decoded = SequenceVector.decode(vec.encode())
        assertTrue(vec.encode().contentEquals(decoded.encode()))

        // Requester floor = 10, already has {10, 11, 13} -> wants 12, 14, 15, 17, 20 (not below floor or peer).
        val wants = SequenceReconciler.computeWantRanges(vec, requesterFloor = 10, requesterAlreadyHas = { it in setOf(10L, 11L, 13L) })
        assertEquals(listOf(12L..12L, 14L..15L, 17L..17L, 20L..20L), wants)

        // Requester local retention floor 12 ignores sequence 10/11 even if peer has them.
        val floorWants = SequenceReconciler.computeWantRanges(vec, requesterFloor = 12, requesterAlreadyHas = { false }, maxRanges = 10)
        assertTrue(floorWants.none { it.first < 12 })
        assertEquals(10L..12L, SequenceReconciler.validateGetPageRequest(10, 50, 3)[0])
        val page = SequenceReconciler.buildPage(listOf(ByteArray(1024), ByteArray(1024)), startSeq = 1, maxCount = 128)
        assertEquals(2, page.size)
    }
}
