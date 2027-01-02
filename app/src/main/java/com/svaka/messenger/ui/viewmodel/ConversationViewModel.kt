package com.svaka.messenger.ui.viewmodel

import android.os.Handler
import android.os.Looper
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.paging.PagingConfig
import androidx.paging.PagingData
import androidx.paging.PagingSource
import androidx.paging.PagingState
import androidx.paging.cachedIn
import androidx.room.InvalidationTracker
import com.svaka.messenger.data.db.MessageEntity
import com.svaka.messenger.data.db.MessagingDao
import com.svaka.messenger.messaging.DeliveryState
import com.svaka.messenger.messaging.FileMetaPayload
import com.svaka.messenger.messaging.VoiceNoteMetaPayload
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class UiMessageRow(
    val msgIdHex: String,
    val senderName: String,
    val text: String?,
    val kind: Int,
    val lamport: Long,
    val isOutgoing: Boolean,
    val deliveryLabel: String,
    val deleted: Boolean,
    val expiresAtMs: Long?,
    /** Decoded FILE_META/VOICE_NOTE_META payload fields (null for plain text rows). */
    val blobId: String? = null,
    val attachmentName: String? = null,
    val attachmentMime: String? = null,
    val voiceDurationMs: Long? = null,
    /** Local receive/send timestamp shown inline beneath the bubble body. */
    val timestampMs: Long = 0L,
    /** Active Vault scope (1 Family, 2 Personal) holding this attachment, or null if not saved. */
    val savedVaultScope: Int? = null,
)

/** A deletion scheduled with the 60 s undo window; shown as a countdown inside the bubble. */
data class PendingDeletionUi(
    val forEveryone: Boolean,
    val remainingSec: Int,
)

/** Exact scalar UI state contract (§8.9). Paging stream is exposed separately on [ConversationViewModel.pagingItems]. */
data class ConversationUiState(
    val title: String = "",
    val isConnected: Boolean = false,
    val connectionLabel: String = "",
    val showKeyChangeBanner: Boolean = false,
    val readReceiptsEnabled: Boolean = false,
    val disappearingSec: Long = 0,
    val composerText: String = "",
    val isSyncInProgress: Boolean = false,
    val syncErrorMessage: String? = null,
    /** msgIdHex -> pending deletion countdown; empty when nothing is awaiting undo expiry. */
    val pendingDeletions: Map<String, PendingDeletionUi> = emptyMap(),
    /** MLS conversation kind (1 Family, 2 Direct, 3 Self-sync) loaded from the DB. */
    val conversationKind: Int? = null,
)

sealed interface ConversationUiAction {
    data class UpdateComposer(val text: String) : ConversationUiAction

    data object SendText : ConversationUiAction

    data class ReplyTo(val msgIdHex: String) : ConversationUiAction

    data class DeleteForMe(val msgIdHex: String) : ConversationUiAction

    data class DeleteForEveryone(val msgIdHex: String) : ConversationUiAction

    data class UndoDelete(val msgIdHex: String) : ConversationUiAction

    data object SyncNow : ConversationUiAction

    data class ToggleReadReceipts(val enabled: Boolean) : ConversationUiAction

    data class AcknowledgeSafetyBanner(val token: String) : ConversationUiAction
}

/** Backend callbacks supplied by AppGraph — UI never talks to MLS bridge directly. */
interface ConversationBackend {
    suspend fun sendText(conversationId: ByteArray, text: String): Result<Unit>

    suspend fun syncNow(conversationId: ByteArray): Result<Unit>

    suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String): Result<Unit>

    suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String): Result<Unit>

    suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean): Result<Unit>

    suspend fun acknowledgeSafety(conversationId: ByteArray): Result<Unit>
}

// AppEnvelopeKind wire values for attachment meta rows (FILE_META=2, VOICE_NOTE_META=4).
private fun attachmentBlobId(row: MessageEntity): String? = when (row.kind) {
    2 -> runCatching { row.payloadCbor?.let { FileMetaPayload.decode(it).blobId } }.getOrNull()
    4 -> runCatching { row.payloadCbor?.let { VoiceNoteMetaPayload.decode(it).blobId } }.getOrNull()
    else -> null
}

private fun attachmentName(row: MessageEntity): String? = when (row.kind) {
    2 -> runCatching { row.payloadCbor?.let { FileMetaPayload.decode(it).filename } }.getOrNull()
    4 -> "Voice note"
    else -> null
}

private fun attachmentMime(row: MessageEntity): String? = when (row.kind) {
    2 -> runCatching { row.payloadCbor?.let { FileMetaPayload.decode(it).mimeType } }.getOrNull()
    4 -> runCatching { row.payloadCbor?.let { VoiceNoteMetaPayload.decode(it).mimeType } }.getOrNull()
    else -> null
}

private fun attachmentVoiceDurationMs(row: MessageEntity): Long? = if (row.kind == 4) {
    runCatching { row.payloadCbor?.let { VoiceNoteMetaPayload.decode(it).durationMs } }.getOrNull()
} else {
    null
}

class RoomConversationPagingSource(
    private val dao: MessagingDao,
    private val conversationId: ByteArray,
    private val senderLabel: (ByteArray) -> String,
    invalidationTracker: InvalidationTracker? = null,
    private val savedVaultScopeForBlob: (String) -> Int? = { null },
) : PagingSource<Int, UiMessageRow>() {
    init {
        if (invalidationTracker != null) {
            // A plain DAO list query does not invalidate a hand-written PagingSource, so
            // observe the messages table (sends/receipts/deletes) and vault_manifests (save /
            // delete marker in bubbles) and refresh when either changes.
            val mainHandler = Handler(Looper.getMainLooper())
            val observer = object : InvalidationTracker.Observer("messages", "vault_manifests") {
                override fun onInvalidated(tables: Set<String>) {
                    mainHandler.post { invalidate() }
                }
            }
            invalidationTracker.addObserver(observer)
            registerInvalidatedCallback { invalidationTracker.removeObserver(observer) }
        }
    }

    override fun getRefreshKey(state: PagingState<Int, UiMessageRow>): Int? = null

    override suspend fun load(params: LoadParams<Int>): LoadResult<Int, UiMessageRow> = try {
        val offset = params.key ?: 0
        val limit = params.loadSize.coerceIn(1, 200)
        val mapped = withContext(Dispatchers.IO) {
            val rows = dao.messagesPageVisible(conversationId, limit, offset)
            rows.map { row ->
                val blobId = attachmentBlobId(row)
                UiMessageRow(
                    msgIdHex = row.msgId.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                    senderName = senderLabel(row.senderDeviceId),
                    text = row.textBody,
                    kind = row.kind,
                    lamport = row.lamport,
                    isOutgoing = row.isOutgoing == 1,
                    deliveryLabel = when (DeliveryState.fromWire(row.deliveryState)) {
                        DeliveryState.QUEUED_LOCAL -> "Queued"
                        DeliveryState.CACHED_RELAY -> "Waiting via peer"
                        DeliveryState.DELIVERED -> "Delivered"
                        DeliveryState.SEEN -> "Seen"
                        DeliveryState.EXPIRED_UNDELIVERED -> "Delivery expired"
                        else -> ""
                    },
                    deleted = row.deletedMarker != 0,
                    expiresAtMs = row.expiresAtMs,
                    blobId = blobId,
                    attachmentName = attachmentName(row),
                    attachmentMime = attachmentMime(row),
                    voiceDurationMs = attachmentVoiceDurationMs(row),
                    timestampMs = row.localReceivedAtMs,
                    savedVaultScope = blobId?.let(savedVaultScopeForBlob),
                )
            }
        }
        LoadResult.Page(
            data = mapped,
            prevKey = if (offset == 0) null else maxOf(0, offset - limit),
            nextKey = if (mapped.size < limit) null else offset + mapped.size,
        )
    } catch (e: Exception) {
        LoadResult.Error(e)
    }
}

/**
 * Chat conversation ViewModel following §8.9 contract: `uiState: StateFlow` holds only scalars,
 * while `pagingItems: Flow<PagingData<UiMessageRow>>` is a single cached Pager flow created once.
 * Typing (`UpdateComposer`) therefore never invalidates the DB Paging stream.
 */
class ConversationViewModel(
    private val conversationId: ByteArray,
    private val conversationTitle: String,
    private val messagingDao: MessagingDao,
    private val backend: ConversationBackend,
    private val senderLabel: (ByteArray) -> String = { it.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }.take(8) },
    private val readReceiptsInitially: Boolean = false,
    private val disappearingInitiallySec: Long = 0L,
    private val invalidationTracker: InvalidationTracker? = null,
    /** Undo window before a scheduled delete executes (60 s per FF-09 UX). */
    private val undoWindowMs: Long = 60_000L,
    /** Resolves which Vault scope holds an attachment blob (null when not saved). */
    private val savedVaultScopeForBlob: (String) -> Int? = { null },
    private val pagingSourceFactory: () -> PagingSource<Int, UiMessageRow> = {
        RoomConversationPagingSource(messagingDao, conversationId, senderLabel, invalidationTracker, savedVaultScopeForBlob)
    },
    private val titleLoader: (suspend () -> String?)? = null,
    private val kindLoader: (suspend () -> Int?)? = null,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val pendingDeleteJobs = HashMap<String, Job>()
    private val _uiState = MutableStateFlow(
        ConversationUiState(
            title = conversationTitle,
            isConnected = false,
            connectionLabel = "Offline — queued on this device",
            readReceiptsEnabled = readReceiptsInitially,
            disappearingSec = disappearingInitiallySec,
        ),
    )
    val uiState: StateFlow<ConversationUiState> = _uiState.asStateFlow()

    init {
        if (titleLoader != null) {
            viewModelScope.launch(ioDispatcher) {
                val loaded = runCatching { titleLoader.invoke() }.getOrNull()
                if (!loaded.isNullOrBlank()) _uiState.update { it.copy(title = loaded) }
            }
        }
        if (kindLoader != null) {
            viewModelScope.launch(ioDispatcher) {
                val kind = runCatching { kindLoader.invoke() }.getOrNull()
                if (kind != null) _uiState.update { it.copy(conversationKind = kind) }
            }
        }
    }

    /** Single Pager instance cached in viewModelScope — typing never re-queries DB pages. */
    val pagingItems: Flow<PagingData<UiMessageRow>> = androidx.paging.Pager(
        config = PagingConfig(pageSize = 40, enablePlaceholders = false, initialLoadSize = 60),
        pagingSourceFactory = pagingSourceFactory,
    ).flow.cachedIn(viewModelScope)

    fun onAction(action: ConversationUiAction) {
        when (action) {
            is ConversationUiAction.UpdateComposer -> _uiState.update { it.copy(composerText = action.text) }

            ConversationUiAction.SendText -> {
                val text = _uiState.value.composerText.trim()
                if (text.isEmpty()) return
                _uiState.update { it.copy(composerText = "") }
                viewModelScope.launch(ioDispatcher) {
                    val r = backend.sendText(conversationId, text)
                    if (r.isFailure) _uiState.update { it.copy(syncErrorMessage = "Message kept in outbox: ${r.exceptionOrNull()?.message?.take(80)}") }
                }
            }

            is ConversationUiAction.ReplyTo -> Unit // reply draft indicator handled in composer screen state

            is ConversationUiAction.DeleteForMe -> scheduleDelete(action.msgIdHex, forEveryone = false)

            is ConversationUiAction.DeleteForEveryone -> scheduleDelete(action.msgIdHex, forEveryone = true)

            is ConversationUiAction.UndoDelete -> {
                pendingDeleteJobs.remove(action.msgIdHex)?.cancel()
                _uiState.update { it.copy(pendingDeletions = it.pendingDeletions - action.msgIdHex) }
            }

            ConversationUiAction.SyncNow -> viewModelScope.launch(ioDispatcher) {
                _uiState.update { it.copy(isSyncInProgress = true, syncErrorMessage = null) }
                val r = backend.syncNow(conversationId)
                _uiState.update {
                    it.copy(
                        isSyncInProgress = false,
                        syncErrorMessage = if (r.isFailure) "Sync failed — messages stay queued" else null,
                        connectionLabel = if (r.isSuccess) "Synced just now" else "Sync pending",
                        isConnected = r.isSuccess,
                    )
                }
            }

            is ConversationUiAction.ToggleReadReceipts -> viewModelScope.launch(ioDispatcher) {
                val r = backend.setReadReceipts(conversationId, action.enabled)
                if (r.isSuccess) _uiState.update { it.copy(readReceiptsEnabled = action.enabled) }
            }

            is ConversationUiAction.AcknowledgeSafetyBanner -> viewModelScope.launch(ioDispatcher) {
                val r = backend.acknowledgeSafety(conversationId)
                if (r.isSuccess) _uiState.update { it.copy(showKeyChangeBanner = false) }
            }
        }
    }

    fun setSafetyBanner(visible: Boolean) {
        _uiState.update { it.copy(showKeyChangeBanner = visible) }
    }

    /**
     * Starts the 60 s undo countdown for [msgIdHex]. The backend delete runs only when the
     * countdown reaches zero; [ConversationUiAction.UndoDelete] cancels it and leaves the row untouched.
     */
    private fun scheduleDelete(msgIdHex: String, forEveryone: Boolean) {
        pendingDeleteJobs.remove(msgIdHex)?.cancel()
        val totalSec = ((undoWindowMs + 999L) / 1000L).toInt().coerceAtLeast(1)
        _uiState.update {
            it.copy(pendingDeletions = it.pendingDeletions + (msgIdHex to PendingDeletionUi(forEveryone, totalSec)))
        }
        pendingDeleteJobs[msgIdHex] = viewModelScope.launch {
            var remaining = totalSec
            while (remaining > 0) {
                delay(1_000L)
                remaining -= 1
                if (remaining <= 0) {
                    pendingDeleteJobs.remove(msgIdHex)
                    _uiState.update { st -> st.copy(pendingDeletions = st.pendingDeletions - msgIdHex) }
                    val result = withContext(ioDispatcher) {
                        if (forEveryone) {
                            backend.deleteForEveryone(conversationId, msgIdHex)
                        } else {
                            backend.deleteForMe(conversationId, msgIdHex)
                        }
                    }
                    if (result.isFailure) {
                        _uiState.update {
                            it.copy(
                                syncErrorMessage = "Delete failed: ${result.exceptionOrNull()?.message?.take(80) ?: "unknown error"}",
                            )
                        }
                    }
                    return@launch
                }
                _uiState.update { st ->
                    st.copy(pendingDeletions = st.pendingDeletions + (msgIdHex to PendingDeletionUi(forEveryone, remaining)))
                }
            }
        }
    }

    /** Convenience non-Paging query for small previews and ViewModel tests. */
    suspend fun recentMessagesForTest(limit: Int = 50): List<MessageEntity> =
        withContext(ioDispatcher) { messagingDao.messagesPage(conversationId, limit, 0) }
}
