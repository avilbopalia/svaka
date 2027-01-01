package com.svaka.messenger.roster

import com.svaka.messenger.data.db.AvailableKeyPackageEntity
import com.svaka.messenger.data.db.IssuedKeyPackageLogEntity
import com.svaka.messenger.data.db.KeyPackageDao
import com.svaka.messenger.roster.KeyPackagePoolPolicy.LastResortRateLimiter
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.vault.keys.RecoveryPassphraseWrapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import java.security.MessageDigest

class AuthorityAndPoolTest {
    private class Party(val name: String) {
        val kp = com.svaka.messenger.crypto.P256.generateKeyPair()
        val pub = com.svaka.messenger.crypto.P256.encode(kp.public).uncompressed
        val deviceId = com.svaka.messenger.crypto.P256.deviceId(pub)
        val memberId = MessageDigest.getInstance("SHA-256").digest(name.toByteArray()).copyOf(16)

        fun sign(m: ByteArray) = com.svaka.messenger.crypto.P256.signRaw(kp.private, m)
    }

    private class Fixture {
        val a = Party("FounderA")
        val aDev2Key = com.svaka.messenger.crypto.P256.generateKeyPair()
        val aDev2Pub = com.svaka.messenger.crypto.P256.encode(aDev2Key.public).uncompressed
        val aDev2Id = com.svaka.messenger.crypto.P256.deviceId(aDev2Pub)

        val b = Party("FounderB")
        val c = Party("MemberC")
        val c2 = Party("MemberC2")
        val cDev2Pub = com.svaka.messenger.crypto.P256.encode(c2.kp.public).uncompressed
        val cDev2Id = com.svaka.messenger.crypto.P256.deviceId(cDev2Pub)

        val recoveryMaterial = RecoveryAuthorityMaterial.generate()
        val genesis: FamilyGenesis
        val policy = FamilyPolicy(2, 1, listOf(a.deviceId, b.deviceId))

        init {
            val founders = listOf(
                Founder(a.deviceId, a.memberId, a.pub, "A"),
                Founder(b.deviceId, b.memberId, b.pub, "B"),
            ).sortedWith { x, y -> com.svaka.messenger.wire.UnsignedBytes.COMPARATOR.compare(x.deviceId, y.deviceId) }
            genesis = FamilyGenesis.sign(
                GenesisBody(
                    familyId = ByteArray(16) { 9 },
                    createdAtMs = 1_000L,
                    protocolVersion = 1,
                    familyLabel = "QuorumFam",
                    founders = founders,
                    policy = policy,
                    recoveryAuthorityPubSec1 = recoveryMaterial.publicSec1,
                ),
            ) { deviceId, msg ->
                when {
                    deviceId.contentEquals(a.deviceId) -> a.sign(msg)
                    deviceId.contentEquals(b.deviceId) -> b.sign(msg)
                    else -> error("unknown founder")
                }
            }
        }

        fun state(
            members: List<RosterMemberView> = listOf(
                RosterMemberView(a.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(b.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(c.memberId, MemberRole.MEMBER, MemberStatus.ACTIVE),
            ),
            devices: List<RosterDeviceView> = defaultDevices(),
            policyOverride: FamilyPolicy = policy,
        ) = RosterStateView(members, devices, policyOverride, genesis.familyGenesisHash(), recoveryMaterial.publicSec1)

        fun defaultDevices() = listOf(
            RosterDeviceView(a.deviceId, a.memberId, a.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(aDev2Id, a.memberId, aDev2Pub, DeviceStatus.ACTIVE),
            RosterDeviceView(b.deviceId, b.memberId, b.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(c.deviceId, c.memberId, c.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(cDev2Id, c.memberId, cDev2Pub, DeviceStatus.ACTIVE),
        )

        fun record(
            action: GovernanceAction,
            targetMember: ByteArray? = null,
            targetDevice: ByteArray? = null,
            newRole: MemberRole? = null,
            qp: Int = 0,
            actor: ByteArray = a.deviceId,
        ) = GovernanceRecord(action, genesis.familyGenesisHash(), actor, targetMember, targetDevice, newRole, qp, 10_000, ByteArray(16) { 1 })
    }

    @Test
    fun quorum_promote_demote_and_sybil_device_resistance() {
        val f = Fixture()
        val st = f.state()

        // Routine promote: 1 admin signature enough.
        val promoteRec = f.record(GovernanceAction.PROMOTE_CO_ADMIN, targetMember = f.c.memberId, newRole = MemberRole.CO_ADMIN)
        val promoteEnv = GovernanceEnvelope(promoteRec, listOf(GovernanceVerifier.signWithDevice(promoteRec, f.a.deviceId, f.a::sign)))
        assertEquals(AuthorityVerdict.Allowed, GovernanceVerifier.verifyAction(promoteEnv, st))

        // Non-admin signature rejected.
        val nonAdminEnv = GovernanceEnvelope(promoteRec, listOf(GovernanceVerifier.signWithDevice(promoteRec, f.c.deviceId, f.c::sign)))
        assertTrue(GovernanceVerifier.verifyAction(nonAdminEnv, st) is AuthorityVerdict.Denied)

        // After promotion, C is CO_ADMIN; demotion is critical (needs 2 distinct admin members).
        val membersAfterPromote = listOf(
            RosterMemberView(f.a.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
            RosterMemberView(f.b.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
            RosterMemberView(f.c.memberId, MemberRole.CO_ADMIN, MemberStatus.ACTIVE),
        )
        val stPromoted = f.state(members = membersAfterPromote)
        val demoteRec = f.record(GovernanceAction.DEMOTE_CO_ADMIN, targetMember = f.c.memberId, newRole = MemberRole.MEMBER)
        val oneSig = GovernanceEnvelope(demoteRec, listOf(GovernanceVerifier.signWithDevice(demoteRec, f.a.deviceId, f.a::sign)))
        val denied = GovernanceVerifier.verifyAction(oneSig, stPromoted)
        assertTrue(denied is AuthorityVerdict.Denied && (denied as AuthorityVerdict.Denied).code == ErrorCode.QUORUM_INSUFFICIENT)

        // Sybil resistance: A signs with TWO of A's devices -> still only 1 distinct admin member.
        val aSybil = GovernanceEnvelope(
            demoteRec,
            listOf(
                GovernanceVerifier.signWithDevice(demoteRec, f.a.deviceId, f.a::sign),
                GovernanceVerifier.signWithDevice(demoteRec, f.aDev2Id, { m -> com.svaka.messenger.crypto.P256.signRaw(f.aDev2Key.private, m) }),
            ),
        )
        assertTrue(GovernanceVerifier.verifyAction(aSybil, stPromoted) is AuthorityVerdict.Denied)

        // Two distinct admin members -> Allowed.
        val twoAdmins = GovernanceEnvelope(
            demoteRec,
            listOf(
                GovernanceVerifier.signWithDevice(demoteRec, f.a.deviceId, f.a::sign),
                GovernanceVerifier.signWithDevice(demoteRec, f.b.deviceId, f.b::sign),
            ),
        )
        assertEquals(AuthorityVerdict.Allowed, GovernanceVerifier.verifyAction(twoAdmins, stPromoted))

        // Roundtrip envelope decode and canonical re-encode.
        assertEquals(hex(twoAdmins.encode()), hex(GovernanceEnvelope.decode(twoAdmins.encode()).encode()))
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test
    fun revoke_remove_and_self_leave_guards() {
        val f = Fixture()
        val st = f.state()

        // Revoke one admin device (A still has second device) allowed with 1 admin signature.
        val revokeA2 = f.record(GovernanceAction.REVOKE_DEVICE, targetDevice = f.aDev2Id, targetMember = f.a.memberId)
        val e1 = GovernanceEnvelope(revokeA2, listOf(GovernanceVerifier.signWithDevice(revokeA2, f.b.deviceId, f.b::sign)))
        assertEquals(AuthorityVerdict.Allowed, GovernanceVerifier.verifyAction(e1, st))

        // Revoking B's only device with B's signature: A still has devices so admin device survives.
        val removeNonAdmin = f.record(GovernanceAction.REMOVE_MEMBER, targetMember = f.c.memberId)
        assertEquals(
            AuthorityVerdict.Allowed,
            GovernanceVerifier.verifyAction(
                GovernanceEnvelope(removeNonAdmin, listOf(GovernanceVerifier.signWithDevice(removeNonAdmin, f.a.deviceId, f.a::sign))),
                st,
            ),
        )

        // Self-leave: owner signs; only removes own member/device.
        val selfDev = f.record(GovernanceAction.SELF_LEAVE_DEVICE, targetMember = f.c.memberId, targetDevice = f.cDev2Id, actor = f.cDev2Id)
        val selfSig = Pair(f.cDev2Id, com.svaka.messenger.crypto.P256.signRaw(f.c2.kp.private, selfDev.signingBytes()))
        assertEquals(AuthorityVerdict.Allowed, GovernanceVerifier.verifyAction(GovernanceEnvelope(selfDev, listOf(selfSig)), st))

        // Self-leave member by another member's device fails.
        val badSelf = GovernanceEnvelope(selfDev, listOf(GovernanceVerifier.signWithDevice(selfDev, f.c.deviceId, f.c::sign)))
        assertTrue(GovernanceVerifier.verifyAction(badSelf, st) is AuthorityVerdict.Denied)
    }

    @Test
    fun single_founder_last_admin_and_last_admin_device_cannot_be_removed() {
        val solo = Party("SoloFounder")
        val soloMemberId = solo.memberId
        val founders = listOf(Founder(solo.deviceId, soloMemberId, solo.pub, "Solo"))
        val g = FamilyGenesis.sign(
            GenesisBody(
                ByteArray(16) {
                    1
                },
                1, 1, "SoloFam", founders, FamilyPolicy(1, 1, listOf(solo.deviceId)), null
            )
        ) { _, m -> solo.sign(m) }
        val st = RosterStateView(
            listOf(RosterMemberView(soloMemberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE)),
            listOf(RosterDeviceView(solo.deviceId, soloMemberId, solo.pub, DeviceStatus.ACTIVE)),
            g.policy,
            g.familyGenesisHash(),
        )
        val removeSelf =
            GovernanceRecord(GovernanceAction.REMOVE_MEMBER, g.familyGenesisHash(), solo.deviceId, soloMemberId, null, null, 0, 5, ByteArray(16))
        val env = GovernanceEnvelope(removeSelf, listOf(GovernanceVerifier.signWithDevice(removeSelf, solo.deviceId, solo::sign)))
        assertTrue(GovernanceVerifier.verifyAction(env, st) is AuthorityVerdict.Denied)

        val revokeSelf =
            GovernanceRecord(GovernanceAction.REVOKE_DEVICE, g.familyGenesisHash(), solo.deviceId, soloMemberId, solo.deviceId, null, 0, 5, ByteArray(16))
        val renv = GovernanceEnvelope(revokeSelf, listOf(GovernanceVerifier.signWithDevice(revokeSelf, solo.deviceId, solo::sign)))
        assertTrue(GovernanceVerifier.verifyAction(renv, st) is AuthorityVerdict.Denied)
    }

    @Test
    fun role_delegation_chain_acyclic_and_anchored_to_genesis() {
        val f = Fixture()
        val st = f.state()
        val root = RoleDelegation.create(
            ByteArray(16) { 1 }, f.a.deviceId, f.a.memberId, f.c.memberId, MemberRole.CO_ADMIN,
            f.genesis.familyGenesisHash(), null, 1000, ByteArray(16) { 2 },
        ) { f.a.sign(it) }
        assertTrue(DelegationChainVerifier.verify(root, f.genesis, st) { null })

        val child = RoleDelegation.create(
            ByteArray(16) { 3 }, f.c.deviceId, f.c.memberId, f.b.memberId, MemberRole.MEMBER,
            f.genesis.familyGenesisHash(), root.delegationId, 1500, ByteArray(16) { 4 },
        ) { f.c.sign(it) }
        assertTrue(DelegationChainVerifier.verify(child, f.genesis, st) { id -> if (id.contentEquals(root.delegationId)) root else null })

        // Cycle: root2 parent = child, child parent = root2 -> rejected (cycle + root not founder).
        val cyclicRoot =
            RoleDelegation(root.delegationId, root.issuerDeviceId, root.issuerMemberId, root.subjectMemberId, root.role, root.familyGenesisHash, child.delegationId, root.issuedAtMs, root.nonce, root.signature)
        assertFalse(
            DelegationChainVerifier.verify(cyclicRoot, f.genesis, st) { id ->
                if (id.contentEquals(child.delegationId)) child else cyclicRoot
            }
        )
        assertEquals(MemberRole.CO_ADMIN, RoleDelegation.decode(root.encode()).role)
    }

    @Test
    fun safety_numbers_and_audit_log_behavior() {
        val f = Fixture()
        val pubs = listOf(f.c.pub, f.cDev2Pub)
        val n1 = SafetyNumbers.memberSafetyNumber(f.c.memberId, pubs)
        val n2 = SafetyNumbers.memberSafetyNumber(f.c.memberId, pubs.reversed())
        assertTrue(n1.contentEquals(n2))
        val single = SafetyNumbers.memberSafetyNumber(f.c.memberId, listOf(f.c.pub))
        assertFalse(n1.contentEquals(single))
        val qr = SafetyNumbers.toSafetyQrPayload(f.c.memberId, n1)
        val parsed = SafetyNumbers.parseSafetyQrPayload(qr)!!
        assertTrue(parsed.first.contentEquals(f.c.memberId) && parsed.second.contentEquals(n1))

        assertEquals(SafetyBannerState.UNVERIFIED_NEW_KEYS, SafetyBannerPolicy.evaluate(f.c.memberId, pubs, emptyList()))
        val verifiedRow = SafetyBannerPolicy.markVerified(f.c.memberId, pubs, 500)
        assertEquals(SafetyBannerState.VERIFIED, SafetyBannerPolicy.evaluate(f.c.memberId, pubs, listOf(verifiedRow.pubkeysSetHash)))
        // Adding device changes set hash -> KEY_CHANGED persistent banner.
        assertEquals(SafetyBannerState.KEY_CHANGED, SafetyBannerPolicy.evaluate(f.c.memberId, pubs + f.a.pub, listOf(verifiedRow.pubkeysSetHash)))

        val audit = SecurityAuditRecord.create(
            ByteArray(16) { 5 }, 1000, SecurityEventType.ADMIN_RECOVERY_SUCCESSION, f.a.deviceId, f.b.memberId, byteArrayOf(1, 2),
        ) { f.a.sign(it) }
        assertTrue(audit.verifySignatureWith(f.a.pub))
        assertNull(audit.toEntity().acknowledgedAtMs)
        assertTrue(SecurityAuditRecord.decode(audit.encode()).encode().contentEquals(audit.encode()))
        val benign = SecurityAuditRecord.create(
            ByteArray(16) { 6 }, 1001, SecurityEventType.DEVICE_ADDED, f.a.deviceId, f.b.memberId,
        ) { f.a.sign(it) }
        assertEquals(1001L, benign.toEntity().acknowledgedAtMs)
    }

    private fun fastWrapper(): RecoveryPassphraseWrapper = RecoveryPassphraseWrapper(
        kdf = { pass, salt, prm, out ->
            val md = MessageDigest.getInstance("SHA-256")
            var block = byteArrayOf()
            val buf = ArrayList<Byte>()
            var counter = 1
            while (buf.size < out) {
                md.update(prm.memoryKiB.toByte())
                md.update(prm.iterations.toByte())
                md.update(salt)
                md.update(pass)
                md.update(counter.toByte())
                block = md.digest()
                buf.addAll(block.toList())
                counter++
            }
            ByteArray(out) { buf[it] }
        },
        params = Argon2Params(16 * 1024, 3, 1),
    )

    @Test
    fun recovery_kit_export_import_succession_end_to_end() {
        val f = Fixture()
        val manager = RecoveryKitManager(wrapper = fastWrapper())
        val pass = "offline recovery passphrase".toByteArray()
        val exported = manager.export(f.genesis, f.recoveryMaterial, pass, 1234)
        assertEquals("SVKRECK1", String(exported.kitBytes, 0, 8, Charsets.US_ASCII))
        val opened = manager.import(f.genesis, exported.kitBytes, pass)
        assertTrue(opened.recoveryPubSec1.contentEquals(f.recoveryMaterial.publicSec1))

        // Wrong passphrase fails closed.
        try {
            manager.import(f.genesis, exported.kitBytes, "wrong passphrase".toByteArray())
            throw AssertionError("wrong passphrase accepted")
        } catch (_: Exception) {
        }

        // Succession on behalf of C's new replacement device.
        val replacement = Party("ReplacementC")
        val bundle = manager.issueSuccession(f.genesis, opened, f.c.memberId, replacement.deviceId, 2000)
        val state = f.state()
        assertEquals(AuthorityVerdict.Allowed, GovernanceVerifier.verifyAction(bundle.envelope, state))
        val (verdict, holder) = manager.verifyIncomingSuccession(bundle.envelope, bundle.auditEvent, state)
        assertEquals(AuthorityVerdict.Allowed, verdict)
        assertNotNull(holder)
        assertNull(holder!!.entity.acknowledgedAtMs)
        assertEquals(SecurityEventType.ADMIN_RECOVERY_SUCCESSION.wire, holder.entity.eventType)

        // Receiver without matching recovery anchor in state rejects.
        val noAnchorState = RosterStateView(stateMembers(f), f.defaultDevices(), f.policy, f.genesis.familyGenesisHash(), null)
        assertTrue(GovernanceVerifier.verifyAction(bundle.envelope, noAnchorState) is AuthorityVerdict.Denied)

        // Tampered kit bytes fail authentication.
        val tampered = exported.kitBytes.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        try {
            manager.import(f.genesis, tampered, pass)
            throw AssertionError("tampered kit accepted")
        } catch (_: Exception) {
        }
        // Recovery code string roundtrip.
        assertTrue(manager.decodeRecoveryCode(exported.recoveryCode).contentEquals(exported.kitBytes))
        opened.close()
    }

    private fun stateMembers(f: Fixture) = listOf(
        RosterMemberView(f.a.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
        RosterMemberView(f.b.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
        RosterMemberView(f.c.memberId, MemberRole.MEMBER, MemberStatus.ACTIVE),
    )

    @Test
    fun signed_keypackage_and_pool_policy_and_transactional_pop() {
        val f = Fixture()
        val kp = SignedKeyPackage.create(byteArrayOf(1, 2, 3, 4), f.c.pub, f.c.memberId) { f.c.sign(it) }
        assertTrue(kp.verifySignature())
        val decoded = SignedKeyPackage.decodeAndVerify(kp.encode())
        assertTrue(decoded.keyPackageHash().contentEquals(kp.keyPackageHash()))
        assertTrue(kp.verifyFor(f.c.memberId, f.c.deviceId))
        assertFalse(kp.verifyFor(f.b.memberId))
        assertEquals(1001, ErrorCode.WIRE_MALFORMED.numeric)

        assertEquals(40, KeyPackagePoolPolicy.DEFAULT_TARGET_BATCH)
        assertTrue(KeyPackagePoolPolicy.needsReplenish(9, true))
        assertFalse(KeyPackagePoolPolicy.needsReplenish(10, true))
        assertEquals(31, KeyPackagePoolPolicy.replenishCount(9, 40))
        var fakeNow = 1_000_000L
        val limiter = LastResortRateLimiter(maxPerWindow = 2, windowMs = 60_000, monotonicMs = { fakeNow })
        assertTrue(limiter.tryAcquire(f.c.deviceId))
        assertTrue(limiter.tryAcquire(f.c.deviceId))
        assertFalse(limiter.tryAcquire(f.c.deviceId))
        assertTrue(limiter.shouldRotate(lastResortConsumed = true))
        fakeNow += 61_000
        assertTrue(limiter.tryAcquire(f.c.deviceId))

        // Transactional pop with rollback on policy failure (fake in-memory DAO + txRunner).
        val backing = PoolBacking(listOf(kpWrapper(f.c, 1, nowSecExpiry = 5000), kpWrapper(f.c, 2, nowSecExpiry = 5000)))
        val allocator = KeyPackagePoolAllocator(backing.dao(), backing)
        try {
            allocator.popAndRunSync(f.c.deviceId, 100) { row ->
                assertNotNull(row)
                throw IllegalStateException("policy reject")
            }
            throw AssertionError("expected policy reject")
        } catch (_: IllegalStateException) {
        }
        // Pool row restored and issued log rolled back after exception.
        assertEquals(2, backing.available.size)
        assertEquals(0, backing.issued.size)
        val popped = allocator.popOneAvailableKeyPackageSync(f.c.deviceId, 100)
        assertNotNull(popped)
        assertEquals(1, backing.available.size)
        assertEquals(1, backing.issued.size)
    }

    private fun kpWrapper(owner: Party, n: Int, nowSecExpiry: Long) = AvailableKeyPackageEntity(
        keyPackageHash = ByteArray(32) { (it + n * 31).toByte() },
        targetDeviceId = owner.deviceId,
        memberId = owner.memberId,
        wrapperBytes = byteArrayOf(n.toByte()),
        expiresAtSec = nowSecExpiry,
        batchId = ByteArray(16) { n.toByte() },
    )

    private class PoolBacking(initial: List<AvailableKeyPackageEntity>) : TransactionRunner {
        var available = initial.toMutableList()
        var issued = mutableListOf<IssuedKeyPackageLogEntity>()

        override fun <R> run(block: () -> R): R {
            val snapshotAvail = available.map { it }.toMutableList()
            val snapshotIssued = issued.map { it }.toMutableList()
            return try {
                block()
            } catch (t: Throwable) {
                available = snapshotAvail
                issued = snapshotIssued
                throw t
            }
        }

        fun dao(): KeyPackageDao = Proxy.newProxyInstance(
            KeyPackageDao::class.java.classLoader,
            arrayOf(KeyPackageDao::class.java),
        ) { _, method, args ->
            val a = args ?: emptyArray()
            when (method.name) {
                "deleteExpiredForTargetSync" -> {
                    val dev = a[0] as ByteArray
                    val now = a[1] as Long
                    val before = available.size
                    available.removeAll { it.targetDeviceId.contentEquals(dev) && it.expiresAtSec <= now }
                    before - available.size
                }
                "findOldestAvailableSync" -> {
                    val dev = a[0] as ByteArray
                    val now = a[1] as Long
                    available.filter { it.targetDeviceId.contentEquals(dev) && it.expiresAtSec > now }
                        .minByOrNull { it.expiresAtSec }
                }
                "deleteByHashSync" -> {
                    val hash = a[0] as ByteArray
                    val before = available.size
                    available.removeAll { it.keyPackageHash.contentEquals(hash) }
                    if (before - available.size > 0) 1 else 0
                }
                "logIssued" -> {
                    val row = a[0] as IssuedKeyPackageLogEntity
                    if (issued.any { it.keyPackageHash.contentEquals(row.keyPackageHash) }) {
                        -1L
                    } else {
                        issued.add(row)
                        1L
                    }
                }
                else -> defaultValue(method.returnType)
            }
        } as KeyPackageDao

        private fun defaultValue(type: Class<*>): Any? = when (type) {
            Integer.TYPE -> 0
            java.lang.Long.TYPE -> 0L
            java.lang.Boolean.TYPE -> false
            else -> null
        }
    }
}
