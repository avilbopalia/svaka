package com.svaka.messenger.messaging

import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.OutboxEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.testutil.FakeMlsEngine
import com.svaka.messenger.testutil.TestHelpers
import com.svaka.messenger.transport.DeviceDescriptor
import com.svaka.messenger.transport.LanTlsTransport
import com.svaka.messenger.transport.RelayEnvelope
import com.svaka.messenger.transport.SelfSignedTlsCertificate
import com.svaka.messenger.transport.SyncFrames
import com.svaka.messenger.transport.VerifiedPeerFrame
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class LanSyncServiceTest {
    private lateinit var dbA: SvakaDatabase
    private lateinit var transportA: LanTlsTransport
    private lateinit var transportB: LanTlsTransport

    @Before
    fun setUp() {
        dbA = TestHelpers.createInMemoryDb(RuntimeEnvironment.getApplication())
    }

    @After
    fun tearDown() {
        runCatching { transportA.closeAllBlocking() }
        runCatching { transportB.closeAllBlocking() }
        dbA.close()
    }

    @Test
    fun pushOutboxToExchangesSyncHelloAndDrainsOutboxOverLoopbackTlsWithoutCrossPeerMisrouting() = runTest {
        val kpA = P256.generateKeyPair()
        val kpB = P256.generateKeyPair()
        val devA = P256.deviceId(P256.encode(kpA.public).uncompressed)
        val devB = P256.deviceId(P256.encode(kpB.public).uncompressed)
        val memberA = TestHelpers.deterministicBytes(16, 0x10)
        val edA = Ed25519Transport.generate()
        val edB = Ed25519Transport.generate()

        val roster = RosterStateView(
            members = listOf(RosterMemberView(memberA, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE)),
            devices = listOf(
                RosterDeviceView(devA, memberA, P256.encode(kpA.public).uncompressed, DeviceStatus.ACTIVE),
                RosterDeviceView(devB, memberA, P256.encode(kpB.public).uncompressed, DeviceStatus.ACTIVE),
            ),
            policy = FamilyPolicy(1, 1, listOf(devA)),
            genesisHash = TestHelpers.deterministicBytes(32, 0x20),
        )

        val tlsKpA = P256.generateKeyPair()
        val tlsCertA = SelfSignedTlsCertificate.create(tlsKpA, "peerA")
        val tlsKpB = P256.generateKeyPair()
        val tlsCertB = SelfSignedTlsCertificate.create(tlsKpB, "peerB")
        val spkiB = MessageDigest.getInstance("SHA-256").digest(tlsCertB.publicKey.encoded)

        val pubMap: (ByteArray) -> ByteArray? = { id ->
            when {
                id.contentEquals(devA) -> edA.publicKey
                id.contentEquals(devB) -> edB.publicKey
                else -> null
            }
        }

        transportA = LanTlsTransport(devA, tlsKpA, tlsCertA, edA.privateSeed, pubMap, bindHost = "127.0.0.1")
        transportB = LanTlsTransport(devB, tlsKpB, tlsCertB, edB.privateSeed, pubMap, bindHost = "127.0.0.1")

        val receivedOnB = CopyOnWriteArrayList<VerifiedPeerFrame>()
        val portB = transportB.startServerBlocking(onFrame = { frame -> receivedOnB += frame })

        val engine: MlsEngine = FakeMlsEngine()
        val convId = TestHelpers.deterministicBytes(16, 0x30)
        val groupId = TestHelpers.deterministicBytes(32, 0x40)
        dbA.mlsDao().insertConversation(ConversationEntity(convId, ConversationType.FAMILY.wire, familyGroup = 1, groupDescriptor = byteArrayOf(1)))
        val relayBytes = RelayEnvelope.createWithSigner(
            groupTag = ByteArray(16) { 0x55 },
            originDeviceId = devA,
            originSeq = 1L,
            expiryUnixSec = 2_000_000_000L,
            mlsCiphertextBytes = byteArrayOf(1, 2, 3, 4),
        ) { Ed25519Transport.sign(edA.privateSeed, it) }.encode()
        dbA.mlsDao().insertOutboxIfAbsent(
            OutboxEntity(
                outboxId = TestHelpers.deterministicBytes(16, 0x60),
                targetDeliveryKey = TestHelpers.deterministicBytes(16, 0x61),
                targetGroupId = groupId,
                targetKind = OutboxTargetKind.RELAY_GROUP_FANOUT,
                targetDeviceId = null,
                outerEnvelopeBytes = relayBytes,
                createdAtMs = System.currentTimeMillis(),
            ),
        )

        val managerA = LiveMlsSessionManager(
            databaseProvider = { dbA },
            engineProvider = { engine },
            handleFactory = { MlsClientHandle(1L) },
            localDeviceIdProvider = { devA },
            localMemberIdProvider = { memberA },
            signLocalDevice = { P256.signRaw(kpA.private, it) },
            signTransport = { Ed25519Transport.sign(edA.privateSeed, it) },
            rosterViewProvider = { roster },
        )

        val lanSync = LanSyncService(managerA, transportA)
        val peerB = DeviceDescriptor(devB, "127.0.0.1", portB, spkiB, edB.publicKey)
        val sentCount = lanSync.pushOutboxTo(peerB, timeoutMs = 20_000L)
        assertEquals("expected one outbox row to be drained", 1, sentCount)

        // Wait briefly for server reader thread on transportB to observe both SyncHello and relay frame.
        val deadline = System.currentTimeMillis() + 5_000L
        while (receivedOnB.size < 2 && System.currentTimeMillis() < deadline) {
            Thread.sleep(20)
        }
        assertEquals("expected SyncHello and relay frames on peer B", 2, receivedOnB.size)
        assertEquals("first frame must be SyncHello", SyncFrames.KIND_HELLO, SyncFrames.parse(receivedOnB[0].payload)?.kind)
        assertEquals("second frame must be the relay envelope", SyncFrames.KIND_RELAY, SyncFrames.parse(receivedOnB[1].payload)?.kind)

        // Verify handleInboundFrame never misroutes a KIND_HELLO reply to an unrelated peer session.
        val method = LanSyncService::class.java.getDeclaredMethod("handleInboundFrame", VerifiedPeerFrame::class.java)
        method.isAccessible = true
        val strangerDevId = TestHelpers.deterministicBytes(32, 0xfe)
        val helloBytes = SyncFrames.helloFrame(managerA.buildSyncHello().encode())
        method.invoke(lanSync, VerifiedPeerFrame(strangerDevId, helloBytes))
        assertTrue("client sessions must be closed after push, was ${transportA.activeSessionCount()}", transportA.activeSessionCount() == 0)
    }
}
