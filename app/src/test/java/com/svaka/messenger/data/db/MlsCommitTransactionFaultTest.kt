package com.svaka.messenger.data.db

import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.ArtifactKind
import com.svaka.messenger.nativebridge.DecodedAppMessage
import com.svaka.messenger.nativebridge.GroupMeta
import com.svaka.messenger.nativebridge.KeyPackageBatch
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.OutboundMlsArtifact
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.nativebridge.StagedTxToken
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.nio.ByteBuffer

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MlsCommitTransactionFaultTest {
    private lateinit var db: SvakaDatabase
    private lateinit var engine: FakeMlsEngine
    private lateinit var coordinator: MlsCommitTransaction
    private val handle = MlsClientHandle(1L)
    private val conversationId = ByteArray(16) { (it + 1).toByte() }
    private val groupId = ByteArray(32) { (it * 3 + 7).toByte() }

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(RuntimeEnvironment.getApplication())
        db.mlsDao().insertConversation(
            ConversationEntity(
                conversationId = conversationId,
                kind = 1,
                groupDescriptor = byteArrayOf(1, 2, 3),
            ),
        )
        engine = FakeMlsEngine()
        coordinator = MlsCommitTransaction(db, engine, handle, clock = { 1_700_000_000_000L })
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun seedGroup() {
        val create = engine.stageCreateGroup(handle, groupId, emptyList(), conversationId).getOrThrow()
        val committed = coordinator.commitStagedMls(create)
        assertEquals(1L, committed.meta.storageVersion)
        assertGroupAndDbAgree()
    }

    private fun assertGroupAndDbAgree() {
        val row = db.mlsDao().getGroupState(groupId)!!
        val state = engine.state()
        assertEquals("storage_version", state.version, row.storageVersion)
        assertEquals("epoch", state.epoch, row.epoch)
        assertEquals("commit_seq", state.commitSeq, row.lastCommitSeq)
        assertArrayEquals("commit_hash", state.commitHash, row.lastCommitHash)
        assertEquals("pending tokens", 0, engine.pendingCount())
    }

    @Test
    fun new_group_insert_and_duplicate_rejected_without_advancing_overlay() {
        seedGroup()
        val firstEngineState = engine.state()
        // A second process that did not see the committed row tries to join/create the same group.
        val secondEngine = FakeMlsEngine()
        val duplicate = secondEngine.stageCreateGroup(handle, groupId, emptyList(), conversationId).getOrThrow()
        val secondCoordinator = MlsCommitTransaction(db, secondEngine, handle, clock = { 1_700_000_000_000L })
        try {
            secondCoordinator.commitStagedMls(duplicate)
            fail("duplicate group insertion must fail")
        } catch (_: Exception) {
            // expected: primary key / unique constraint on group_states.group_id
        }
        assertEquals(0, secondEngine.pendingCount())
        assertArrayEquals(firstEngineState.commitHash, engine.state().commitHash)
        assertEquals(1L, db.mlsDao().getGroupState(groupId)!!.storageVersion)
        assertGroupAndDbAgree()
    }

    @Test
    fun ten_thousand_fault_cycles_never_diverge_db_and_engine() {
        seedGroup()
        var seq = 0
        val requiredFaultCycles = 10_000
        var completedFaultCycles = 0

        while (completedFaultCycles < requiredFaultCycles) {
            when (completedFaultCycles % 5) {
                0 -> {
                    // Forced SQL exception after all SQL mutations: Room rollback + abort staged token.
                    val before = engine.state()
                    val currentRow = db.mlsDao().getGroupState(groupId)!!
                    val hook =
                        object : CommitFaultHook {
                            override fun afterSqlMutationsBeforeCommit() {
                                throw SimulatedSqlFullException()
                            }
                        }
                    val failing = MlsCommitTransaction(db, engine, handle, clock = { 1_700_000_000_000L }, faultHook = hook)
                    val outcome =
                        if (seq % 2 == 0) {
                            engine.stageIncomingCommit(conversationId, "rollback-commit-$seq".toByteArray())
                        } else {
                            engine.stageOutgoingApplication(handle, groupId, "rollback-$seq".toByteArray(), conversationId).getOrThrow()
                        }
                    val wire = if (outcome.commitSeqIfCommit != null) "rollback-commit-$seq".toByteArray() else null
                    try {
                        failing.commitStagedMls(outcome, wire)
                        fail("expected SQL failure")
                    } catch (_: SimulatedSqlFullException) {
                    }
                    assertEquals("engine version after abort", before, engine.state())
                    val after = db.mlsDao().getGroupState(groupId)!!
                    assertEquals(currentRow.storageVersion, after.storageVersion)
                    assertArrayEquals(currentRow.statePayload, after.statePayload)
                    assertGroupAndDbAgree()
                }

                1 -> {
                    // Crash exactly after SQL commit and before native publish. Simulate restart by
                    // discarding the old engine (and its pending token) and rebuilding from SQL.
                    val hook =
                        object : CommitFaultHook {
                            override fun afterSqlCommitBeforeEngineCommit() {
                                throw SimulatedProcessCrashException()
                            }
                        }
                    val crashing = MlsCommitTransaction(db, engine, handle, clock = { 1_700_000_000_000L }, faultHook = hook)
                    val outcome =
                        if (completedFaultCycles % 2 == 1) {
                            engine.stageIncomingCommit(conversationId, "crash-commit-$seq".toByteArray())
                        } else {
                            engine.stageOutgoingApplication(handle, groupId, "crash-app-$seq".toByteArray(), conversationId).getOrThrow()
                        }
                    val wire = if (outcome.commitSeqIfCommit != null) "crash-commit-$seq".toByteArray() else null
                    try {
                        crashing.commitStagedMls(outcome, wire)
                        fail("expected simulated process death")
                    } catch (_: SimulatedProcessCrashException) {
                    }
                    // SQL must be durable. Restart rehydrates native state from the committed payload.
                    val row = db.mlsDao().getGroupState(groupId)!!
                    val restarted = FakeMlsEngine()
                    val restartedCoordinator = MlsCommitTransaction(db, restarted, handle, clock = { 1_700_000_000_000L })
                    val reloaded = restartedCoordinator.reloadGroup(groupId).getOrThrow()
                    assertEquals(row.storageVersion, reloaded.storageVersion)
                    assertEquals(row.epoch, reloaded.epoch.toLong())
                    engine = restarted
                    coordinator = restartedCoordinator
                    assertGroupAndDbAgree()
                }

                2 -> {
                    // Native publish fails after SQL committed: DB is authoritative and reload must repair.
                    val outcome =
                        if (completedFaultCycles % 2 == 0) {
                            engine.stageIncomingCommit(conversationId, "publish-fail-commit-$seq".toByteArray())
                        } else {
                            engine.stageOutgoingApplication(
                                handle,
                                groupId,
                                "publish-fail-app-$seq".toByteArray(),
                                conversationId,
                            ).getOrThrow()
                        }
                    val wire = if (outcome.commitSeqIfCommit != null) "publish-fail-commit-$seq".toByteArray() else null
                    engine.failNextCommit = true
                    val committed = coordinator.commitStagedMls(outcome, wire)
                    assertTrue("engine must be resynced from DB after publish failure", committed.engineResynced)
                    assertGroupAndDbAgree()
                }

                3 -> {
                    // Stale staged token: another commit commits first, then the old staged outcome loses CAS.
                    val stale = engine.stageOutgoingApplication(handle, groupId, "stale-$seq".toByteArray(), conversationId).getOrThrow()
                    val fresh =
                        if (completedFaultCycles % 2 == 0) {
                            engine.stageIncomingCommit(conversationId, "cas-commit-$seq".toByteArray())
                        } else {
                            engine.stageIncomingApplication(conversationId, "cas-app-$seq".toByteArray())
                        }
                    val wire = if (fresh.commitSeqIfCommit != null) "cas-commit-$seq".toByteArray() else null
                    coordinator.commitStagedMls(fresh, wire)
                    val before = engine.state()
                    val beforeRow = db.mlsDao().getGroupState(groupId)!!
                    try {
                        coordinator.commitStagedMls(stale)
                        fail("stale baseStorageVersion must raise CAS conflict")
                    } catch (_: CasConflictException) {
                    }
                    assertEquals(before, engine.state())
                    assertEquals(beforeRow.storageVersion, db.mlsDao().getGroupState(groupId)!!.storageVersion)
                    assertGroupAndDbAgree()
                }

                4 -> {
                    // Incoming commit with SQL exception: overlay ratchet advance must be rolled back completely.
                    val before = engine.state()
                    val hook =
                        object : CommitFaultHook {
                            override fun afterSqlMutationsBeforeCommit() {
                                throw SimulatedSqlFullException()
                            }
                        }
                    val failing = MlsCommitTransaction(db, engine, handle, clock = { 1_700_000_000_000L }, faultHook = hook)
                    val outcome = engine.stageIncomingCommit(conversationId, "rollback-incoming-commit-$seq".toByteArray())
                    try {
                        failing.commitStagedMls(outcome, "rollback-incoming-commit-$seq".toByteArray())
                        fail("expected SQL failure")
                    } catch (_: SimulatedSqlFullException) {
                    }
                    assertEquals(before, engine.state())
                    assertGroupAndDbAgree()
                }
            }

            completedFaultCycles++
            seq++
            if (completedFaultCycles % 2_000 == 0) {
                val commitRows = db.mlsDao().commitLog(groupId)
                var expectedSeq = 1L
                for (row in commitRows) {
                    assertEquals(expectedSeq, row.commitSeq)
                    expectedSeq++
                }
                assertTrue(commitRows.isNotEmpty())
                val rows = db.mlsDao().outboxRows()
                assertTrue(rows.isNotEmpty())
                val processed = db.mlsDao().processedHashes()
                assertEquals(processed.size, processed.map { it.cipherHash.toHex() }.toSet().size)
            }
        }

        // Final normal operations prove the surviving state is usable, not just numerically equal.
        val normalCommit = engine.stageIncomingCommit(conversationId, "final-commit".toByteArray())
        coordinator.commitStagedMls(normalCommit, "final-commit".toByteArray())
        val finalOut = engine.stageIncomingApplication(conversationId, "final".toByteArray())
        coordinator.commitStagedMls(finalOut)
        assertGroupAndDbAgree()
        assertEquals(requiredFaultCycles, completedFaultCycles)
    }

    private class SimulatedSqlFullException : RuntimeException("simulated SQLiteFullException")
}

/** In-memory model of the native staged overlay; state transitions mirror the Rust client. */
private class FakeMlsEngine : MlsEngine {
    data class State(
        val version: Long,
        val epoch: Long,
        val commitSeq: Long,
        val commitHash: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean =
            other is State && version == other.version &&
                epoch == other.epoch && commitSeq == other.commitSeq && commitHash.contentEquals(other.commitHash)

        override fun hashCode(): Int = ((version * 31 + epoch) * 31 + commitSeq).toInt() * 31 + commitHash.contentHashCode()
    }

    private data class Pending(
        val groupId: ByteArray,
        val outcome: StagedOutcome,
        val nextState: State,
    )

    private var version = 0L
    private var epoch = 0L
    private var commitSeq = 0L
    private var commitHash = ByteArray(32)
    private var nextToken = 1L
    private val pending = LinkedHashMap<Long, Pending>()
    var failNextCommit = false
    var forceNewGroupId: ByteArray? = null
    private val devices = listOf(ByteArray(32) { 1 }, ByteArray(32) { 2 })

    fun state(): State = State(version, epoch, commitSeq, commitHash.copyOf())

    fun pendingCount(): Int = pending.size

    private fun newToken(): Long {
        val t = nextToken
        nextToken++
        return t
    }

    private fun encode(s: State): ByteArray =
        ByteBuffer.allocate(4 + 8 + 8 + 8 + 32).put("SVK1".toByteArray()).putLong(s.version)
            .putLong(s.epoch).putLong(s.commitSeq).put(s.commitHash).array()

    private fun decode(payload: ByteArray): State {
        val b = ByteBuffer.wrap(payload)
        val magic = ByteArray(4).also { b.get(it) }
        require(magic.contentEquals("SVK1".toByteArray()))
        return State(b.long, b.long, b.long, ByteArray(32).also { b.get(it) })
    }

    private fun stage(
        next: State,
        build: (Long) -> StagedOutcome,
    ): StagedOutcome {
        val token = newToken()
        val outcome = build(token)
        pending[token] = Pending(outcome.groupId, outcome, next)
        return outcome
    }

    private fun baseOutcome(
        token: Long,
        newGroup: Boolean,
        baseVersion: Long,
        next: State,
        conversationId: ByteArray,
    ) = StagedOutcome(
        txToken = StagedTxToken(token),
        groupId = currentGroupId,
        conversationId = conversationId,
        newGroup = newGroup,
        baseStorageVersion = baseVersion,
        nextStorageVersion = next.version,
        nextEpoch = next.epoch.toULong(),
        commitSeqIfCommit = next.commitSeq.takeIf { it != commitSeq },
        commitHashIfCommit = next.commitHash.takeIf { next.commitSeq != commitSeq },
        beforeDeviceIds = devices,
        afterDeviceIds = devices,
        decodedAppMessages = emptyList(),
        outboundArtifacts = emptyList(),
        statePayloadBytes = encode(next),
        consumedKeyPackageHashes = emptyList(),
        localCommitPendingMerged = false,
        selfCommitCiphertextHash = null,
        selfCommitWireBytes = null,
    )

    private var currentGroupId: ByteArray = ByteArray(32)

    override fun createClient(
        deviceId: ByteArray,
        initialStateBlob: ByteArray?,
    ) = Result.success(MlsClientHandle(1L))

    override fun closeClient(handle: MlsClientHandle) = Unit

    override fun generateKeyPackages(
        handle: MlsClientHandle,
        count: Int,
    ): Result<KeyPackageBatch> = Result.failure(UnsupportedOperationException("not used in fault proof"))

    override fun stageCreateGroup(
        handle: MlsClientHandle,
        groupId: ByteArray,
        initialMembersSignedKeyPackages: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            require(version == 0L && pending.isEmpty()) { "group already exists" }
            currentGroupId = groupId.copyOf()
            val next = State(1L, 0L, 0L, ByteArray(32))
            stage(next) { token ->
                baseOutcome(token, true, 0L, next, conversationId).copy(
                    beforeDeviceIds = emptyList(),
                    afterDeviceIds = devices,
                    localCommitPendingMerged = true,
                )
            }
        }

    private fun commitBase(
        conversationId: ByteArray,
        newEpoch: Long,
        isCommit: Boolean,
        wire: ByteArray,
    ): StagedOutcome {
        val nextVersion = version + 1
        val nextSeq = if (isCommit) commitSeq + 1 else commitSeq
        val nextHash = if (isCommit) sha256(wire) else commitHash
        val next = State(nextVersion, newEpoch, nextSeq, nextHash)
        val base = baseOutcome(nextToken, false, version, next, conversationId)
        return stage(next) { token ->
            base.copy(
                txToken = StagedTxToken(token),
                commitSeqIfCommit = nextSeq.takeIf { isCommit },
                commitHashIfCommit = nextHash.takeIf { isCommit },
                selfCommitCiphertextHash = if (isCommit) sha256(wire) else null,
                selfCommitWireBytes = if (isCommit) wire else null,
            )
        }
    }

    override fun stageOutgoingApplication(
        handle: MlsClientHandle,
        groupId: ByteArray,
        plaintext: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            require(groupId.contentEquals(currentGroupId)) { "unknown group" }
            require(pending.values.none { it.nextState.version == version + 1 }) { "stale staged base" }
            val wire = ("out:" + plaintext.decodeToString()).toByteArray()
            val next = State(version + 1, epoch, commitSeq, commitHash.copyOf())
            val token = newToken()
            val outcome =
                baseOutcome(token, false, version, next, conversationId).copy(
                    outboundArtifacts = listOf(OutboundMlsArtifact(ArtifactKind.APPLICATION, wire, emptyList())),
                )
            pending[token] = Pending(currentGroupId, outcome, next)
            outcome
        }

    fun stageIncomingApplication(
        conversationId: ByteArray,
        plaintext: ByteArray,
    ): StagedOutcome {
        val wire = ("in:" + plaintext.decodeToString()).toByteArray()
        val next = State(version + 1, epoch, commitSeq, commitHash.copyOf())
        val token = newToken()
        val outcome =
            baseOutcome(token, false, version, next, conversationId).copy(
                decodedAppMessages =
                    listOf(
                        DecodedAppMessage(currentGroupId, 1u, devices[1], plaintext, sha256(wire)),
                    ),
            )
        pending[token] = Pending(currentGroupId, outcome, next)
        return outcome
    }

    fun stageIncomingCommit(
        conversationId: ByteArray,
        wire: ByteArray,
    ): StagedOutcome {
        val next = State(version + 1, epoch + 1, commitSeq + 1, sha256(wire))
        val token = newToken()
        val outcome =
            baseOutcome(token, false, version, next, conversationId).copy(
                commitSeqIfCommit = next.commitSeq,
                commitHashIfCommit = next.commitHash,
            )
        pending[token] = Pending(currentGroupId, outcome, next)
        return outcome
    }

    override fun stageProcessIncoming(
        handle: MlsClientHandle,
        groupId: ByteArray,
        mlsMessageBytes: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("use test helpers"))

    override fun stageJoinFromWelcome(
        handle: MlsClientHandle,
        welcomeMlsBytes: ByteArray,
        conversationId: ByteArray,
    ) = Result.failure<StagedOutcome>(UnsupportedOperationException("not used"))

    override fun stageAddMembers(
        handle: MlsClientHandle,
        groupId: ByteArray,
        signedKeyPackagesCanonical: List<ByteArray>,
        conversationId: ByteArray,
    ) = Result.failure<StagedOutcome>(UnsupportedOperationException("not used"))

    override fun stageRemoveDevices(
        handle: MlsClientHandle,
        groupId: ByteArray,
        targetDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ) = Result.failure<StagedOutcome>(UnsupportedOperationException("not used"))

    override fun stageSelfUpdate(
        handle: MlsClientHandle,
        groupId: ByteArray,
        conversationId: ByteArray,
    ) = Result.failure<StagedOutcome>(UnsupportedOperationException("not used"))

    override fun commitStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    ): Result<GroupMeta> {
        val p =
            pending.remove(txToken.token)
                ?: return Result.failure(IllegalArgumentException("staged token not found"))
        if (failNextCommit) {
            failNextCommit = false
            return Result.failure(IllegalStateException("injected native publish failure"))
        }
        version = p.nextState.version
        epoch = p.nextState.epoch
        commitSeq = p.nextState.commitSeq
        commitHash = p.nextState.commitHash.copyOf()
        return Result.success(meta())
    }

    override fun abortStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    ) {
        pending.remove(txToken.token)
    }

    override fun reloadGroupFromStorage(
        handle: MlsClientHandle,
        groupId: ByteArray,
        storageVersion: Long,
        statePayload: ByteArray,
    ): Result<GroupMeta> =
        runCatching {
            val s = decode(statePayload)
            require(s.version == storageVersion) { "payload version mismatch" }
            currentGroupId = groupId.copyOf()
            version = s.version
            epoch = s.epoch
            commitSeq = s.commitSeq
            commitHash = s.commitHash.copyOf()
            pending.clear()
            meta()
        }

    private fun meta() =
        GroupMeta(
            groupId = currentGroupId.copyOf(),
            epoch = epoch.toULong(),
            storageVersion = version,
            lastCommitSeq = commitSeq,
            lastCommitHash = commitHash.copyOf(),
            leafDeviceIds = devices.map { it.copyOf() },
        )

    override fun inspectTreeDeviceIds(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ): Result<List<ByteArray>> = Result.success(devices.map { it.copyOf() })

    override fun currentGroupAuthenticator(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ): Result<ByteArray> = Result.success(ByteArray(32))

    override fun exportState(handle: MlsClientHandle): Result<ByteArray> = Result.success(ByteArray(0))
}
