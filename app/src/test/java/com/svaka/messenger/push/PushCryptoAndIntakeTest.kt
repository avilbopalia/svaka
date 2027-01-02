package com.svaka.messenger.push

import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.security.lock.StagingAppendResult
import com.svaka.messenger.security.lock.StrictStagingStore
import com.svaka.messenger.testutil.TestHelpers
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.RandomAccessFile
import javax.crypto.AEADBadTagException

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class PushCryptoAndIntakeTest {
    @get:Rule
    val tempDir = TemporaryFolder()

    private lateinit var db: SvakaDatabase

    @Before
    fun setUp() {
        db = TestHelpers.createInMemoryDb(RuntimeEnvironment.getApplication())
    }

    @After
    fun tearDown() {
        db.close()
    }

    @Test
    fun pushCryptoRfc8291RoundTripAndTamperRejection() {
        val ua = PushCrypto.EphemeralKeyPair.generate()
        val auth = TestHelpers.deterministicBytes(16, 0x11)
        val salt = PushCrypto.generateSalt()
        val pt = "wake-payload-bytes".toByteArray(Charsets.UTF_8)

        val body = PushCrypto.encryptWithFreshEphemeral(ua.publicPoint, auth, salt, pt)
        assertEquals(PushCrypto.BODY_LENGTH, body.size)
        assertArrayEquals(pt, PushCrypto.decrypt(body, ua.privateScalar, ua.publicPoint, auth))

        val tampered = body.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        assertThrows(AEADBadTagException::class.java) {
            PushCrypto.decrypt(tampered, ua.privateScalar, ua.publicPoint, auth)
        }
        val wrongUa = PushCrypto.EphemeralKeyPair.generate()
        assertThrows(AEADBadTagException::class.java) {
            PushCrypto.decrypt(body, wrongUa.privateScalar, wrongUa.publicPoint, auth)
        }
    }

    @Test
    fun pushIntakeHandlesStrictStagingDrainReplayAndRateLimit() {
        val originDevId = TestHelpers.deterministicBytes(32, 0x22)
        val transport = Ed25519Transport.generate()
        val keyStore = InMemoryPushKeyStore()
        val ua = PushCrypto.EphemeralKeyPair.generate()
        val auth = TestHelpers.deterministicBytes(16, 0x33)
        keyStore.save("inst-1", PushSubscriptionSecrets(ua.privateScalar.copyOf(), auth.copyOf(), "https://push.example/1"))

        val stagingDir = tempDir.newFolder("staging")
        val staging = StrictStagingStore(
            directory = stagingDir,
            maxBytes = 32 * 1024L,
            minFreeBytes = 1024L,
            freeSpace = { 100L * 1024 * 1024 },
        )

        var nowSec = 1_700_000_100L
        var strictLocked = true
        val coordinator = PushIntakeCoordinator(
            store = keyStore,
            database = db,
            isActiveRosterDevice = { it.contentEquals(originDevId) },
            originTransportPubKey = { if (it.contentEquals(originDevId)) transport.publicKey else null },
            wallNowSec = { nowSec },
            rateLimiter = PushWakeRateLimiter(maxWakesPerWindow = 5, windowMs = 60_000L, monotonicMs = { nowSec * 1000L }),
            stagingStore = staging,
            isStrictLocked = { strictLocked },
        )

        val callSessionId = TestHelpers.deterministicBytes(16, 0x44)
        val ticket = PushTicketCodec.createSigned(
            ticketId = TestHelpers.deterministicBytes(16, 0x55),
            kind = PushTicket.Kind.CALL_INVITE,
            originDeviceId = originDevId,
            callSessionId = callSessionId,
            createdAtUnixSec = nowSec - 10L,
            endpointHints = byteArrayOf(1, 2, 3),
            privateSeed32 = transport.privateSeed,
        )
        val encryptedPush = PushCrypto.encryptWithFreshEphemeral(ua.publicPoint, auth, PushCrypto.generateSalt(), ticket.encode())

        // While Strict-locked, push is staged to disk without opening/querying Room
        val stagedRes = coordinator.handlePush("inst-1", encryptedPush, connectorDecrypted = false)
        assertTrue(stagedRes is PushWakeResult.Staged)
        assertEquals(StagingAppendResult.ACCEPTED, (stagedRes as PushWakeResult.Staged).appendResult)
        assertEquals(0, db.inviteDao().seenTicketCount(ticket.ticketId))

        // Unlock -> drain StrictStagingStore into PushIntakeCoordinator
        strictLocked = false
        val drainedResults = ArrayList<PushWakeResult>()
        val summary = staging.importAndDelete { frame ->
            val decoded = PushIntakeCoordinator.decodeStagedPush(frame)!!
            drainedResults += coordinator.handlePush(decoded.instance, decoded.content, decoded.connectorDecrypted)
            true
        }
        assertEquals(1, summary.framesImported)
        assertEquals(1, summary.segmentsDeleted)
        assertTrue(drainedResults.single() is PushWakeResult.CallRingWake)
        assertEquals(1, db.inviteDao().seenTicketCount(ticket.ticketId))

        // Replaying the exact same ticket must be rejected
        val replayRes = coordinator.handlePush("inst-1", encryptedPush, connectorDecrypted = false)
        assertTrue(replayRes is PushWakeResult.Dropped)
        assertEquals(DropReason.REJECTED_TICKET, (replayRes as PushWakeResult.Dropped).reason)
        assertEquals(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED, replayRes.code)

        // Expired CALL_INVITE (> 45s) rejected
        val staleTicket = PushTicketCodec.createSigned(
            ticketId = TestHelpers.deterministicBytes(16, 0x56),
            kind = PushTicket.Kind.CALL_INVITE,
            originDeviceId = originDevId,
            callSessionId = callSessionId,
            createdAtUnixSec = nowSec - 46L,
            endpointHints = ByteArray(0),
            privateSeed32 = transport.privateSeed,
        )
        val staleEncrypted = PushCrypto.encryptWithFreshEphemeral(ua.publicPoint, auth, PushCrypto.generateSalt(), staleTicket.encode())
        val staleRes = coordinator.handlePush("inst-1", staleEncrypted, connectorDecrypted = false)
        assertEquals(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED, (staleRes as PushWakeResult.Dropped).code)

        // Rate limiter trips after 5 acquires in window
        val validWake = PushTicketCodec.createSigned(
            ticketId = TestHelpers.deterministicBytes(16, 0x57),
            kind = PushTicket.Kind.CHAT_WAKE,
            originDeviceId = originDevId,
            callSessionId = null,
            createdAtUnixSec = nowSec,
            endpointHints = ByteArray(0),
            privateSeed32 = transport.privateSeed,
        )
        val wakeEnc = PushCrypto.encryptWithFreshEphemeral(ua.publicPoint, auth, PushCrypto.generateSalt(), validWake.encode())
        assertTrue(coordinator.handlePush("inst-1", wakeEnc, false) is PushWakeResult.SyncWake)
        assertTrue(coordinator.handlePush("inst-1", wakeEnc, false) is PushWakeResult.Dropped)
        val rateLimited = coordinator.handlePush("inst-1", wakeEnc, false) as PushWakeResult.Dropped
        assertEquals(DropReason.RATE_LIMITED, rateLimited.reason)

        // Verify StrictStagingStore recovers clean frames when tail is corrupted/truncated
        assertEquals(StagingAppendResult.ACCEPTED, staging.append(byteArrayOf(9, 8, 7, 6)))
        val segFile = staging.segments().single()
        RandomAccessFile(segFile, "rw").use { raf ->
            raf.seek(raf.length())
            raf.write(byteArrayOf(0x01, 0x02, 0x03)) // truncated partial frame tail
        }
        val readRes = staging.readCompleteFrames(segFile)
        assertTrue(readRes.truncatedTail)
        assertEquals(1, readRes.frames.size)
        assertArrayEquals(byteArrayOf(9, 8, 7, 6), readRes.frames.single())

        // Low disk rejects append
        val lowDisk = StrictStagingStore(
            directory = tempDir.newFolder("lowdisk"),
            maxBytes = 1024L,
            minFreeBytes = 10_000L,
            freeSpace = { 5_000L },
        )
        assertEquals(StagingAppendResult.REJECTED_LOW_DISK, lowDisk.append(byteArrayOf(1, 2, 3)))
        assertFalse(lowDisk.shouldBackpressure().not())
    }
}
