package com.svaka.messenger.data.db

import com.svaka.messenger.nativebridge.ArtifactKind
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.OutboundMlsArtifact
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.nativebridge.StagedTxToken
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.testutil.FakeMlsEngine
import com.svaka.messenger.testutil.TestHelpers
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MlsCommitTransactionFaultTest {
    private lateinit var db: SvakaDatabase
    private lateinit var engine: FakeMlsEngine
    private val handle = MlsClientHandle(1L)
    private val convId = TestHelpers.deterministicBytes(16, 0x01)
    private val groupId = TestHelpers.deterministicBytes(32, 0x02)

    @Before
    fun setUp() {
        db = TestHelpers.createInMemoryDb(RuntimeEnvironment.getApplication())
        engine = FakeMlsEngine()
        db.mlsDao().insertConversation(
            ConversationEntity(
                conversationId = convId,
                kind = ConversationType.FAMILY.wire,
                familyGroup = 1,
                groupDescriptor = byteArrayOf(0x01),
            ),
        )
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun outcome(
        token: Long,
        newGroup: Boolean,
        baseVer: Long,
        nextVer: Long,
        epoch: ULong,
        commitSeq: Long?,
    ): StagedOutcome {
        val commitHash = commitSeq?.let { TestHelpers.deterministicBytes(32, it.toInt() + 10) }
        return StagedOutcome(
            txToken = StagedTxToken(token),
            groupId = groupId,
            conversationId = convId,
            newGroup = newGroup,
            baseStorageVersion = baseVer,
            nextStorageVersion = nextVer,
            nextEpoch = epoch,
            commitSeqIfCommit = commitSeq,
            commitHashIfCommit = commitHash,
            beforeDeviceIds = emptyList(),
            afterDeviceIds = emptyList(),
            decodedAppMessages = emptyList(),
            outboundArtifacts = listOf(
                OutboundMlsArtifact(ArtifactKind.COMMIT, byteArrayOf(1, 2, 3, token.toByte()), emptyList()),
            ),
            statePayloadBytes = "SVK1".toByteArray() + byteArrayOf(nextVer.toByte()),
            consumedKeyPackageHashes = emptyList(),
            localCommitPendingMerged = false,
            selfCommitCiphertextHash = commitHash,
            selfCommitWireBytes = commitSeq?.let { byteArrayOf(0xaa.toByte(), it.toByte()) },
        )
    }

    @Test
    fun sqlRollbackBeforeCommitAbortsStagedAndLeavesDbUnchanged() {
        val faultTx = MlsCommitTransaction(
            database = db,
            engine = engine,
            handle = handle,
            faultHook = object : CommitFaultHook {
                override fun afterSqlMutationsBeforeCommit() {
                    throw SimulatedProcessCrashException()
                }
            },
        )
        assertThrows(SimulatedProcessCrashException::class.java) {
            faultTx.commitStagedMls(outcome(token = 42L, newGroup = true, baseVer = 0L, nextVer = 1L, epoch = 1uL, commitSeq = 1L))
        }
        assertEquals(listOf(42L), engine.abortedTokens)
        assertTrue(engine.committedTokens.isEmpty())
        assertNull(db.mlsDao().getGroupState(groupId))
        assertTrue(db.mlsDao().outboxRows().isEmpty())
    }

    @Test
    fun engineCommitFailureAfterSqlCommitTriggersReloadFromAuthoritativeDbWithoutAbort() {
        engine.commitResultOverride = { Result.failure(IllegalStateException("native crash")) }
        val tx = MlsCommitTransaction(database = db, engine = engine, handle = handle)

        val committed = tx.commitStagedMls(
            outcome(token = 77L, newGroup = true, baseVer = 0L, nextVer = 1L, epoch = 1uL, commitSeq = 1L),
        )
        assertTrue(committed.engineResynced)
        assertEquals(1L, committed.meta.storageVersion)
        assertTrue(engine.abortedTokens.isEmpty())
        assertEquals(1, engine.reloadedGroups.size)
        assertEquals(1L, db.mlsDao().getGroupState(groupId)?.storageVersion)
        assertEquals(1, db.mlsDao().commitLog(groupId).size)
        assertEquals(1, db.mlsDao().outboxRows().size)
    }

    @Test
    fun casVersionSkewAndBackwardsEpochRollbackAndAbortStaged() {
        val tx = MlsCommitTransaction(database = db, engine = engine, handle = handle)
        val initial = tx.commitStagedMls(
            outcome(token = 1L, newGroup = true, baseVer = 0L, nextVer = 1L, epoch = 2uL, commitSeq = 1L),
        )
        assertFalse(initial.engineResynced)
        assertNotNull(db.mlsDao().getGroupState(groupId))

        // Advance DB to storageVersion = 2
        tx.commitStagedMls(
            outcome(token = 2L, newGroup = false, baseVer = 1L, nextVer = 2L, epoch = 2uL, commitSeq = 2L),
        )

        // Stale baseStorageVersion = 1 when DB is at 2 -> CasConflictException + abortStaged
        assertThrows(CasConflictException::class.java) {
            tx.commitStagedMls(
                outcome(token = 3L, newGroup = false, baseVer = 1L, nextVer = 2L, epoch = 3uL, commitSeq = 3L),
            )
        }
        assertEquals(listOf(3L), engine.abortedTokens)
        assertEquals(2L, db.mlsDao().getGroupState(groupId)?.storageVersion)

        // Backwards epoch (1 < 2) rejected + abortStaged
        assertThrows(IllegalArgumentException::class.java) {
            tx.commitStagedMls(
                outcome(token = 4L, newGroup = false, baseVer = 2L, nextVer = 3L, epoch = 1uL, commitSeq = 3L),
            )
        }
        assertEquals(listOf(3L, 4L), engine.abortedTokens)
        assertEquals(2L, db.mlsDao().getGroupState(groupId)?.epoch)
    }
}
