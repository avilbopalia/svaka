package com.svaka.messenger.enrollment

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.InviteNonceEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.roster.EnrollmentCommitInput
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.FamilyGenesis
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.Founder
import com.svaka.messenger.roster.GenesisBody
import com.svaka.messenger.roster.InitialFounderDevice
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.RosterRepository
import com.svaka.messenger.roster.SecurityAuditRecord
import com.svaka.messenger.roster.SecurityEventType
import com.svaka.messenger.transport.SelfSignedTlsCertificate
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class EnrollmentSessionBridgeTest {
    private lateinit var db: SvakaDatabase
    private lateinit var repo: RosterRepository
    private lateinit var genesis: FamilyGenesis
    private val wordList by lazy {
        val f = listOf(File("src/main/assets/security/SasWordListV1.txt"), File("app/src/main/assets/security/SasWordListV1.txt")).first { it.exists() }
        SasDerivation.parseWordList(f.readText().split('\n'))
    }
    private val adminKp = P256.generateKeyPair()
    private val adminPub = P256.encode(adminKp.public).uncompressed
    private val adminDevId = P256.deviceId(adminPub)
    private val adminMemberId = ByteArray(16) { 0x1a }
    private val tlsKp = P256.generateKeyPair()
    private val tlsCert = SelfSignedTlsCertificate.create(tlsKp, "bridge-test", validityDays = 1)

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        repo = RosterRepository(db)
        genesis = FamilyGenesis.sign(
            GenesisBody(
                ByteArray(16) { 4 }, 5_000, 1, "BridgeFam",
                listOf(Founder(adminDevId, adminMemberId, adminPub, "Admin")),
                FamilyPolicy(1, 1, listOf(adminDevId)), null,
            ),
        ) { _, m -> P256.signRaw(adminKp.private, m) }
        repo.initializeGenesis(
            genesis,
            mapOf(RosterRepository.keyOf(adminDevId) to InitialFounderDevice(ByteArray(32) { 1 }, byteArrayOf(1), 1, 0, 5_000, byteArrayOf(1))),
            5_000,
            SecurityAuditRecord.create(ByteArray(16) { 8 }, 5_000, SecurityEventType.DEVICE_ADDED, adminDevId, adminMemberId) { P256.signRaw(adminKp.private, it) },
        )
    }

    @After
    fun tearDown() = db.close()

    private fun setupPair(): Triple<BootstrapServerSession, QrInvite, Pair<BootstrapClient, String>> {
        val inv = QrInvite.create(
            mode = InviteMode.NEW_MEMBER, familyGenesisHash = genesis.familyGenesisHash(),
            inviteId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
            inviteSecret = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) },
            targetMemberId = null, role = MemberRole.MEMBER, adminDeviceId = adminDevId,
            adminPublicKeySec1 = P256.encode(adminKp.public).compressed,
            bootstrapTlsPubKeySec1 = P256.encode(tlsKp.public).compressed,
            bootstrapHostHint = "127.0.0.1", bootstrapPort = 38556,
            issuedAtUnixSec = 10_000, expiryUnixSec = 10_300,
        ) { P256.signRaw(adminKp.private, it) }
        db.inviteDao().insertInvite(
            InviteNonceEntity(inv.inviteId, InviteState.ACTIVE.wire, inv.mode.wire, null, inv.role.wire, inv.expiryUnixSec, inv.inviteSecret, ByteArray(16), null, 10_000),
        )
        val server = BootstrapServerSession(
            qrInvite = inv, exactQrBytes = inv.encode(), tlsKeyPair = tlsKp, tlsCert = tlsCert, wordList = wordList,
            nowUnixSec = { 10_100L },
            isInviteActive = { id -> db.inviteDao().invite(id)?.state == InviteState.ACTIVE.wire },
            bindJoinerKey = { id, pub -> db.inviteDao().bindInviteJoiner(id, pub) == 1 },
            verifyAttestation = { _, _, _ -> 2 },
            onNonceBurned = { id, st, _ -> db.inviteDao().transitionInvite(id, st.wire, System.currentTimeMillis()) },
            commitEnrollment = { sess ->
                runCatching {
                    val h = sess.hello
                    val devId = P256.deviceId(h.joinerKeystorePubSec1)
                    val mid = ByteArray(16) { 0x77 }
                    repo.commitVerifiedEnrollment(
                        EnrollmentCommitInput(
                            inviteId = inv.inviteId, member = MemberEntity(mid, 1, 1, "Bridge Joiner", null, byteArrayOf(1)),
                            device = DeviceEntity(devId, mid, h.joinerKeystorePubSec1, ByteArray(32) { 2 }, byteArrayOf(3), sess.attestationSecurityLevel, 0, 11_000, 11_000, 1),
                            pushTarget = null,
                            auditEvent = SecurityAuditRecord.create(ByteArray(16) { 0x33 }, 11_000, SecurityEventType.DEVICE_ADDED, adminDevId, devId) { m -> P256.signRaw(adminKp.private, m) },
                        ),
                        nowUnixSec = 10_100L, nowMs = 11_000L,
                    )
                }
            },
            bindHost = "127.0.0.1",
        )
        val port = server.startListening(0)
        val jKp = P256.generateKeyPair()
        val client = BootstrapClient(
            exactQrBytes = inv.encode(), joinerKeystorePubSec1 = P256.encode(jKp.public).uncompressed,
            mlsIdentityPub = byteArrayOf(5, 6, 7), attestationChainDer = listOf(ByteArray(40) { 1 }),
            pushTupleBytes = JoinerNetworkTuple(ByteArray(32) { 9 }, "", ByteArray(65) { 4 }, ByteArray(16) { 5 }, "Bridge Joiner").encode(),
            wordList = wordList, signPoPDigest = { d -> P256.signDigestRaw(jKp.private, d) }, nowUnixSec = { 10_100L },
        )
        return Triple(server, inv, Pair(client, "127.0.0.1:$port"))
    }

    @Test(timeout = 30_000)
    fun two_independent_bridges_derive_words_and_commit_on_two_sided_match() = runBlocking {
        val (server, inv, clientPair) = setupPair()
        val adminBridge = EnrollmentSessionBridge()
        val joinerBridge = EnrollmentSessionBridge()
        try {
            adminBridge.attachAdmin(server)
            joinerBridge.startJoiner(clientPair.first, "127.0.0.1", portOfPair(clientPair))

            coroutineScope {
                val aWords = async { withTimeout(8_000) { adminBridge.sasWords.filter { it.size == 6 }.first() } }.await()
                val jWords = withTimeout(8_000) { joinerBridge.sasWords.filter { it.size == 6 }.first() }
                assertEquals(aWords, jWords)

                val adminOut = async { withTimeout(10_000) { adminBridge.completion.first() } }
                val joinerOut = async { withTimeout(10_000) { joinerBridge.completion.first() } }
                // Joiner taps match then admin taps match (server waits if needed).
                joinerBridge.confirmMatch()
                adminBridge.confirmMatch()

                val ao = adminOut.await()
                val jo = joinerOut.await()
                assertTrue("admin=$ao", ao is SasCompletionOutcome.Committed)
                assertTrue("joiner=$jo", jo is SasCompletionOutcome.Committed)
            }
            assertEquals(InviteState.CONSUMED.wire, db.inviteDao().invite(inv.inviteId)!!.state)
            assertEquals(2, db.rosterDao().members().size)
        } finally {
            adminBridge.close()
            joinerBridge.close()
            server.stopListening()
        }
    }

    @Test(timeout = 30_000)
    fun joiner_one_sided_cancel_burns_server_nonce_via_eof_and_zero_roster_rows() = runBlocking {
        val (server, inv, clientPair) = setupPair()
        val adminBridge = EnrollmentSessionBridge()
        val joinerBridge = EnrollmentSessionBridge()
        try {
            adminBridge.attachAdmin(server)
            joinerBridge.startJoiner(clientPair.first, "127.0.0.1", portOfPair(clientPair))
            withTimeout(8_000) {
                adminBridge.sasWords.filter { it.size == 6 }.first()
                joinerBridge.sasWords.filter { it.size == 6 }.first()
            }

            coroutineScope {
                val adminOut = async { withTimeout(10_000) { adminBridge.completion.first() } }
                // Joiner cancels (Back press) — closes socket immediately without waiting.
                joinerBridge.cancelAndBurnLocally()
                val jOut = withTimeout(5_000) { joinerBridge.completion.first() }
                assertTrue(jOut is SasCompletionOutcome.Burned)
                // Admin starts confirm (or is waiting) — sees peer EOF and burns server nonce in DB.
                adminBridge.confirmMatch()
                val ao = adminOut.await()
                assertTrue("admin outcome expected Burned got $ao", ao is SasCompletionOutcome.Burned && (ao as SasCompletionOutcome.Burned).code == ErrorCode.SAS_MISMATCH_OR_CANCELLED)
            }
            assertEquals(InviteState.BURNED.wire, db.inviteDao().invite(inv.inviteId)!!.state)
            assertEquals(1, db.rosterDao().members().size)
        } finally {
            adminBridge.close()
            joinerBridge.close()
            server.stopListening()
        }
    }

    private fun portOfPair(p: Pair<BootstrapClient, String>): Int = p.second.substringAfter(':').toInt()
}
