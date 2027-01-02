@file:OptIn(ExperimentalCoroutinesApi::class)

package com.svaka.messenger.ui.viewmodel

import com.svaka.messenger.data.db.MessagingDao
import com.svaka.messenger.testutil.MainDispatcherRule
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import java.lang.reflect.Proxy

class ConversationDeleteUndoTest {
    @get:Rule
    val mainRule = MainDispatcherRule()

    /** The undo path never touches the DAO; a proxy keeps this test free of Room/Robolectric. */
    private val noDbDao: MessagingDao = Proxy.newProxyInstance(
        MessagingDao::class.java.classLoader,
        arrayOf(MessagingDao::class.java),
    ) { _, method, _ ->
        when (method.name) {
            "toString" -> "FakeMessagingDao"
            "hashCode" -> 0
            "equals" -> false
            else -> when (method.returnType) {
                Int::class.javaPrimitiveType, java.lang.Integer::class.java -> 0
                Long::class.javaPrimitiveType, java.lang.Long::class.java -> 0L
                Boolean::class.javaPrimitiveType, java.lang.Boolean::class.java -> false
                else -> null
            }
        }
    } as MessagingDao

    private class RecordingBackend(
        private val deletedForMe: MutableList<String>,
        private val deletedForEveryone: MutableList<String>,
    ) : ConversationBackend {
        override suspend fun sendText(conversationId: ByteArray, text: String) = Result.success(Unit)

        override suspend fun syncNow(conversationId: ByteArray) = Result.success(Unit)

        override suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String): Result<Unit> {
            deletedForMe.add(msgIdHex)
            return Result.success(Unit)
        }

        override suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String): Result<Unit> {
            deletedForEveryone.add(msgIdHex)
            return Result.success(Unit)
        }

        override suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean) = Result.success(Unit)

        override suspend fun acknowledgeSafety(conversationId: ByteArray) = Result.success(Unit)
    }

    private fun viewModel(
        deletedForMe: MutableList<String> = ArrayList(),
        deletedForEveryone: MutableList<String> = ArrayList(),
    ) = ConversationViewModel(
        conversationId = ByteArray(16) { 0x22 },
        conversationTitle = "Chat",
        messagingDao = noDbDao,
        backend = RecordingBackend(deletedForMe, deletedForEveryone),
        senderLabel = { "Alice" },
        undoWindowMs = 60_000L,
        ioDispatcher = mainRule.dispatcher,
    )

    @Test
    fun deleteForMeShows60sUndoCountdownThenDeletes() = runTest(mainRule.dispatcher) {
        val deleted = ArrayList<String>()
        val vm = viewModel(deletedForMe = deleted)
        val id = "00112233445566778899aabbccddeeff"

        vm.onAction(ConversationUiAction.DeleteForMe(id))
        assertEquals(60, vm.uiState.value.pendingDeletions[id]?.remainingSec)
        assertEquals(false, vm.uiState.value.pendingDeletions[id]?.forEveryone)
        assertTrue(deleted.isEmpty())

        advanceTimeBy(1_000L)
        runCurrent()
        assertEquals(59, vm.uiState.value.pendingDeletions[id]?.remainingSec)
        assertTrue(deleted.isEmpty())

        advanceTimeBy(59_000L)
        advanceUntilIdle()
        assertNull(vm.uiState.value.pendingDeletions[id])
        assertEquals(listOf(id), deleted)
    }

    @Test
    fun deleteForEveryoneShowsCountdownAndDeletesOnlyAfterWindow() = runTest(mainRule.dispatcher) {
        val deleted = ArrayList<String>()
        val vm = viewModel(deletedForEveryone = deleted)
        val id = "ffeeddccbbaa99887766554433221100"

        vm.onAction(ConversationUiAction.DeleteForEveryone(id))
        assertEquals(true, vm.uiState.value.pendingDeletions[id]?.forEveryone)
        assertEquals(60, vm.uiState.value.pendingDeletions[id]?.remainingSec)

        advanceTimeBy(30_000L)
        runCurrent()
        assertEquals(30, vm.uiState.value.pendingDeletions[id]?.remainingSec)
        assertTrue(deleted.isEmpty())

        advanceTimeBy(30_000L)
        advanceUntilIdle()
        assertNull(vm.uiState.value.pendingDeletions[id])
        assertEquals(listOf(id), deleted)
    }

    @Test
    fun undoDeleteCancelsPendingDeletionWithoutCallingBackend() = runTest(mainRule.dispatcher) {
        val deletedForMe = ArrayList<String>()
        val deletedForEveryone = ArrayList<String>()
        val vm = viewModel(deletedForMe, deletedForEveryone)
        val id = "0123456789abcdef0123456789abcdef"

        vm.onAction(ConversationUiAction.DeleteForMe(id))
        advanceTimeBy(10_000L)
        runCurrent()
        assertEquals(50, vm.uiState.value.pendingDeletions[id]?.remainingSec)

        vm.onAction(ConversationUiAction.UndoDelete(id))
        assertNull(vm.uiState.value.pendingDeletions[id])

        advanceTimeBy(120_000L)
        advanceUntilIdle()
        assertTrue(deletedForMe.isEmpty())
        assertTrue(deletedForEveryone.isEmpty())
    }
}
