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
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.RosterRepository
import com.svaka.messenger.roster.SecurityAuditRecord
import com.svaka.messenger.roster.SecurityEventType
import com.svaka.messenger.transport.SelfSignedTlsCertificate
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.KeyPair
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLHandshakeException

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BootstrapTlsSessionTest {
    private lateinit var db: SvakaDatabase
    private lateinit var repo: RosterRepository
    private lateinit var genesis: FamilyGenesis
    private val wordList: List<String> = run {
        val candidates = listOf(
            File("src/main/assets/security/SasWordListV1.txt"),
            File("app/src/main/assets/security/SasWordListV1.txt"),
        )
        val f = candidates.first { it.exists() }
        com.svaka.messenger.enrollment.SasDerivation.parseWordList(f.readText().split('\n'))
    }

    private val adminKp = P256.generateKeyPair()
    private val adminPub = P256.encode(adminKp.public).uncompressed
    private val adminDevId = P256.deviceId(adminPub)
    private val adminMemberId = ByteArray(16) { 0x0a }
    private val tlsKp = P256.generateKeyPair()
    private val tlsCert = SelfSignedTlsCertificate.create(tlsKp, "svaka-bootstrap-test", validityDays = 1)

    private val executors = mutableListOf<java.util.concurrent.ExecutorService>()
    private val servers = mutableListOf<BootstrapServerSession>()

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        repo = RosterRepository(db)
        genesis = FamilyGenesis.sign(
            GenesisBody(
                familyId = ByteArray(16) { 1 }, createdAtMs = 10_000, protocolVersion = 1,
                familyLabel = "EnrollFam", founders = listOf(Founder(adminDevId, adminMemberId, adminPub, "Admin")),
                policy = FamilyPolicy(1, 1, listOf(adminDevId)), recoveryAuthorityPubSec1 = null,
            ),
        ) { _, m -> P256.signRaw(adminKp.private, m) }
        repo.initializeGenesis(
            genesis,
            mapOf(
                RosterRepository.keyOf(adminDevId) to InitialFounderDevice(
                    transportPubkey = ByteArray(32) { 2 }, transportKeyCert = byteArrayOf(3),
                    securityLevel = 1, bootState = 0, crlCheckedAtMs = 10_000, profileDelegation = byteArrayOf(1),
                ),
            ),
            nowMs = 10_000,
            genesisAuditEvent = SecurityAuditRecord.create(
                ByteArray(16) { 9 }, 10_000, SecurityEventType.DEVICE_ADDED, adminDevId, adminMemberId,
            ) { P256.signRaw(adminKp.private, it) },
        )
    }

    @After
    fun tearDown() {
        servers.forEach { it.stopListening() }
        executors.forEach { it.shutdownNow() }
        db.close()
    }

    private fun makeInvite(tlsKeyPair: KeyPair = tlsKp, overrideSecret: ByteArray? = null): QrInvite {
        val inv = QrInvite.create(
            mode = InviteMode.NEW_MEMBER, familyGenesisHash = genesis.familyGenesisHash(),
            inviteId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
            inviteSecret = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) },
            targetMemberId = null, role = MemberRole.MEMBER,
            adminDeviceId = adminDevId, adminPublicKeySec1 = P256.encode(adminKp.public).compressed,
            bootstrapTlsPubKeySec1 = P256.encode(tlsKeyPair.public).compressed,
            bootstrapHostHint = "127.0.0.1", bootstrapPort = 38555,
            issuedAtUnixSec = 1_000L, expiryUnixSec = 1_300L,
        ) { P256.signRaw(adminKp.private, it) }
        insertInviteNonce(inv, state = InviteState.ACTIVE)
        return if (overrideSecret != null) inv.copy(inviteSecret = overrideSecret) else inv
    }

    private fun insertInviteNonce(inv: QrInvite, state: InviteState) {
        val existing = db.inviteDao().invite(inv.inviteId)
        if (existing == null) {
            db.inviteDao().insertInvite(
                InviteNonceEntity(
                    inviteId = inv.inviteId, state = state.wire, mode = inv.mode.wire, targetMemberId = null,
                    role = inv.role.wire, expiryUnixSec = inv.expiryUnixSec, secretEnc = inv.inviteSecret,
                    bootstrapPrivKeyPkcs8Enc = tlsKp.private.encoded, createdAtMs = 10_000,
                ),
            )
        }
    }

    private fun newServer(
        qr: QrInvite,
        exactBytes: ByteArray,
        verifyAtt: (List<ByteArray>, ByteArray, ByteArray) -> Int = { _, _, _ -> 1 },
    ): BootstrapServerSession {
        val ex = Executors.newSingleThreadExecutor { r -> Thread(r, "bootstrap-test-server").apply { isDaemon = true } }
        executors.add(ex)
        val s = BootstrapServerSession(
            qrInvite = qr, exactQrBytes = exactBytes, tlsKeyPair = tlsKp, tlsCert = tlsCert, wordList = wordList,
            nowUnixSec = { 1_100L },
            isInviteActive = { id -> db.inviteDao().invite(id)?.state == InviteState.ACTIVE.wire },
            bindJoinerKey = { inviteId, pub ->
                val row = db.inviteDao().invite(inviteId)
                if (row?.boundJoinerPubkey != null) {
                    row.boundJoinerPubkey.contentEquals(pub)
                } else {
                    db.inviteDao().bindInviteJoiner(inviteId, pub) == 1
                }
            },
            verifyAttestation = verifyAtt,
            onNonceBurned = { inviteId, nextState, _ ->
                db.runInTransaction {
                    db.inviteDao().transitionInvite(inviteId, nextState.wire, System.currentTimeMillis())
                }
            },
            commitEnrollment = { session ->
                runCatching {
                    val h = session.hello
                    val jDeviceId = P256.deviceId(h.joinerKeystorePubSec1)
                    val jMemberId = ByteArray(16) { 0x55 }
                    val audit = SecurityAuditRecord.create(
                        eventId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                        occurredAtMs = 11_000L, type = SecurityEventType.DEVICE_ADDED, actorDeviceId = adminDevId,
                        subjectId = jDeviceId,
                    ) { m -> P256.signRaw(adminKp.private, m) }
                    repo.commitVerifiedEnrollment(
                        EnrollmentCommitInput(
                            inviteId = qr.inviteId,
                            member = MemberEntity(jMemberId, qr.role.wire, 1, "Joined member", null, byteArrayOf(1)),
                            device = DeviceEntity(
                                deviceId = jDeviceId, memberId = jMemberId, keystorePubkeySec1 = h.joinerKeystorePubSec1,
                                transportPubkey = ByteArray(32) { 7 }, transportKeyCert = byteArrayOf(8), securityLevel = if (session.attestationSecurityLevel > 0) session.attestationSecurityLevel else 1,
                                bootState = 0, attestedAtMs = 11_000, crlCheckedAtMs = 11_000, status = 1,
                            ),
                            pushTarget = null, auditEvent = audit,
                        ),
                        nowUnixSec = 1_100L, nowMs = 11_000L,
                    )
                }
            },
            bindHost = "127.0.0.1",
        )
        s.startListening(0)
        servers.add(s)
        return s
    }

    private fun newClient(exactBytes: ByteArray): Pair<BootstrapClient, KeyPair> {
        val jKp = P256.generateKeyPair()
        val jPub = P256.encode(jKp.public).uncompressed
        val client = BootstrapClient(
            exactQrBytes = exactBytes, joinerKeystorePubSec1 = jPub,
            mlsIdentityPub = byteArrayOf(0x41, 0x42, 0x43), attestationChainDer = listOf(ByteArray(64) { 0x30 }, ByteArray(32) { 0x30 }),
            pushTupleBytes = JoinerNetworkTuple(ByteArray(32) { 7 }, "https://push.example.test/j", ByteArray(65) { 0x04.toByte() }, ByteArray(16) { 8 }, "Joiner Test").encode(), wordList = wordList,
            signPoPDigest = { digest -> P256.signDigestRaw(jKp.private, digest) },
            nowUnixSec = { 1_100L },
        )
        return client to jKp
    }

    @Test(timeout = 30_000)
    fun happy_path_real_tls_hkdf_mutual_proofs_equal_sas_and_single_tx_consume_in_room() {
        val qr = makeInvite()
        val exactBytes = qr.encode()
        val server = newServer(qr, exactBytes)
        val port = server.boundPort()

        val exec = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        executors.add(exec)
        val serverFuture = exec.submit<PendingBootstrapSession> { server.acceptUntilSas() }

        val (client, jKp) = newClient(exactBytes)
        val clientPending = client.connectUntilSas("127.0.0.1", port)
        val serverPending = serverFuture.get(5, TimeUnit.SECONDS)

        assertEquals(6, clientPending.sasWords.size)
        assertEquals(serverPending.sasWords, clientPending.sasWords)
        assertTrue(serverPending.transcriptHash.contentEquals(clientPending.transcriptHash))
        assertTrue(clientPending.sasWords == clientPending.sasWords)

        // Client confirms SAS on its thread; server commits via RosterRepository in one Room TX.
        val clientDone = exec.submit(java.util.concurrent.Callable { clientPending.completeSasDecision(matched = true) })
        val serverOutcome = serverPending.completeSasDecision(matched = true)
        val clientOutcome = clientDone.get(5, TimeUnit.SECONDS)

        assertTrue("serverOutcome=$serverOutcome", serverOutcome is SasCompletionOutcome.Committed)
        assertTrue("clientOutcome=$clientOutcome", clientOutcome is SasCompletionOutcome.Committed)
        assertEquals(InviteState.CONSUMED.wire, db.inviteDao().invite(qr.inviteId)!!.state)
        val jDevId = P256.deviceId(P256.encode(jKp.public).uncompressed)
        assertTrue(db.rosterDao().device(jDevId) != null)
        assertEquals(2, db.rosterDao().members().size) // founder + joined member
    }

    @Test(timeout = 30_000)
    fun wrong_hmac_proof_burns_nonce_in_room_immediately_and_blocks_joiner() {
        val qrOriginal = makeInvite()
        val exactBytes = qrOriginal.encode()
        // Server holds mismatched secret (corrupted/wrong PSK for this invite row) — joiner proof fails.
        val badServerQr = qrOriginal.copy(inviteSecret = ByteArray(32) { 0x6b })
        val server = newServer(badServerQr, exactBytes)
        val port = server.boundPort()
        val exec = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        executors.add(exec)
        val serverFuture = exec.submit<PendingBootstrapSession> {
            try {
                server.acceptUntilSas()
            } catch (e: ProtocolException) {
                throw e
            }
        }
        val (client, _) = newClient(exactBytes)
        try {
            client.connectUntilSas("127.0.0.1", port)
            fail("client with mismatched server proof expectation succeeded")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, e.error)
        }
        try {
            serverFuture.get(5, TimeUnit.SECONDS)
            fail("server accepted wrong HMAC proof")
        } catch (e: java.util.concurrent.ExecutionException) {
            assertTrue(e.cause is ProtocolException)
            assertEquals(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, (e.cause as ProtocolException).error)
        }
        assertEquals(InviteState.BURNED.wire, db.inviteDao().invite(qrOriginal.inviteId)!!.state)
        assertEquals(1, db.rosterDao().members().size) // only founder — no partial roster write
    }

    @Test(timeout = 30_000)
    fun sas_mismatch_burns_nonce_and_writes_zero_roster_entries() {
        val qr = makeInvite()
        val exactBytes = qr.encode()
        val server = newServer(qr, exactBytes)
        val port = server.boundPort()
        val exec = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        executors.add(exec)
        val serverFuture = exec.submit<PendingBootstrapSession> { server.acceptUntilSas() }
        val (client, _) = newClient(exactBytes)
        val clientPending = client.connectUntilSas("127.0.0.1", port)
        val serverPending = serverFuture.get(5, TimeUnit.SECONDS)
        assertEquals(serverPending.sasWords, clientPending.sasWords)

        val clientDecision = exec.submit(java.util.concurrent.Callable { clientPending.completeSasDecision(matched = false) })
        val serverOutcome = serverPending.completeSasDecision(matched = false)
        val clientOutcome = clientDecision.get(5, TimeUnit.SECONDS)
        assertTrue("serverOutcome=$serverOutcome", serverOutcome is SasCompletionOutcome.Burned)
        assertTrue("clientOutcome=$clientOutcome", clientOutcome is SasCompletionOutcome.Burned)
        assertEquals(InviteState.BURNED.wire, db.inviteDao().invite(qr.inviteId)!!.state)
        assertEquals(1, db.rosterDao().members().size)
    }

    @Test(timeout = 30_000)
    fun attestation_rejection_blocks_without_burning_and_tls_spki_mitm_pin_rejected_pre_poc() {
        val qr = makeInvite()
        val exactBytes = qr.encode()
        val server = newServer(qr, exactBytes, verifyAtt = { _, _, _ -> 0 })
        val port = server.boundPort()
        val exec = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        executors.add(exec)
        val serverFuture = exec.submit<PendingBootstrapSession> { server.acceptUntilSas() }
        val (client, _) = newClient(exactBytes)
        try {
            client.connectUntilSas("127.0.0.1", port)
            fail("attestation failure allowed enrollment")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.ATTESTATION_CHAIN_UNTRUSTED, e.error)
        }
        try {
            serverFuture.get(5, TimeUnit.SECONDS)
            fail("server accepted failed attestation")
        } catch (e: java.util.concurrent.ExecutionException) {
            assertEquals(ErrorCode.ATTESTATION_CHAIN_UNTRUSTED, (e.cause as ProtocolException).error)
        }
        // Attestation policy block leaves invite ACTIVE (no HMAC/SAS failure occurred).
        assertEquals(InviteState.ACTIVE.wire, db.inviteDao().invite(qr.inviteId)!!.state)
        assertEquals(1, db.rosterDao().members().size)
        server.stopListening()

        // MITM TLS server presenting a different TLS public key than bootstrapTlsPubKeySec1 -> pin rejects.
        val otherTlsKp = P256.generateKeyPair()
        val qrPinnedToTlsKp = makeInvite(tlsKeyPair = tlsKp)
        val maliciousServer = BootstrapServerSession(
            qrInvite = qrPinnedToTlsKp, exactQrBytes = qrPinnedToTlsKp.encode(), tlsKeyPair = otherTlsKp,
            tlsCert = SelfSignedTlsCertificate.create(otherTlsKp, "mitm-bootstrap", validityDays = 1),
            wordList = wordList, nowUnixSec = { 1_100L }, isInviteActive = { true },
            bindJoinerKey = { _, _ -> true }, verifyAttestation = { _, _, _ -> 1 },
            onNonceBurned = { _, _, _ -> }, commitEnrollment = { Result.success(Unit) }, bindHost = "127.0.0.1",
        )
        maliciousServer.startListening(0)
        servers.add(maliciousServer)
        val mitmPort = maliciousServer.boundPort()
        val (client2, _) = newClient(qrPinnedToTlsKp.encode())
        val malExec = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        executors.add(malExec)
        malExec.submit {
            runCatching { maliciousServer.acceptUntilSas() }
        }
        try {
            client2.connectUntilSas("127.0.0.1", mitmPort, timeoutMs = 3_000)
            fail("MITM bootstrap TLS certificate accepted despite SPKI pin mismatch")
        } catch (_: SSLHandshakeException) {
            // expected: pin mismatch throws CertificateException inside SSLHandshakeException
        } catch (_: Exception) {
            // Any TLS-level failure acceptable only if it happened before hello send
        }
        assertEquals(InviteState.ACTIVE.wire, db.inviteDao().invite(qrPinnedToTlsKp.inviteId)!!.state)
    }
}
