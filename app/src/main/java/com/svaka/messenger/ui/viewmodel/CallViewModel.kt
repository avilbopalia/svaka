package com.svaka.messenger.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.svaka.messenger.calls.CallController
import com.svaka.messenger.calls.CallState
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class CallPeerRef(val deviceIdHex: String, val label: String)

data class CallUiState(
    val callState: CallState = CallState.IDLE,
    val peers: List<CallPeerRef> = emptyList(),
    val muted: Boolean = false,
    val cameraOn: Boolean = true,
    val error: String? = null,
    val notConfigured: Boolean = false,
)

/** Thin UI adapter over [CallController]; all protocol/engine work stays in the controller. */
class CallViewModel(
    private val controller: CallController?,
    private val conversationId: ByteArray,
    private val peersProvider: () -> List<CallPeerRef>,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val _uiState = MutableStateFlow(
        CallUiState(
            peers = runCatching { peersProvider() }.getOrDefault(emptyList()),
            notConfigured = controller == null,
        ),
    )
    val uiState: StateFlow<CallUiState> = _uiState.asStateFlow()

    init {
        controller?.let { c ->
            viewModelScope.launch {
                c.machine.collect { machine ->
                    _uiState.update {
                        it.copy(
                            callState = machine.state,
                            muted = c.isMuted(),
                            cameraOn = c.isCameraEnabled(),
                            error = machine.endReason,
                        )
                    }
                }
            }
        }
    }

    fun startCall(peerDeviceIdHex: String, isVideo: Boolean) {
        val c = controller ?: return
        val peer = hexToBytes(peerDeviceIdHex) ?: return
        viewModelScope.launch(ioDispatcher) {
            runCatching { withContext(ioDispatcher) { c.startOutgoing(conversationId, peer, isVideo) } }
                .onFailure { _uiState.update { s -> s.copy(error = it.message?.take(100)) } }
        }
    }

    fun accept() {
        viewModelScope.launch(ioDispatcher) { controller?.acceptIncoming() }
    }

    fun decline() {
        viewModelScope.launch(ioDispatcher) { controller?.declineIncoming() }
    }

    fun hangup() {
        viewModelScope.launch(ioDispatcher) { controller?.hangup() }
    }

    fun toggleMute() {
        val next = !_uiState.value.muted
        viewModelScope.launch(ioDispatcher) { controller?.setMuted(next) }
    }

    fun toggleCamera() {
        val next = !_uiState.value.cameraOn
        viewModelScope.launch(ioDispatcher) { controller?.setCameraEnabled(next) }
    }

    fun refreshPeers() {
        _uiState.update { it.copy(peers = runCatching { peersProvider() }.getOrDefault(it.peers)) }
    }

    companion object {
        fun hexToBytes(s: String): ByteArray? {
            if (s.length % 2 != 0 || s.length > 128) return null
            return try {
                ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
            } catch (_: Exception) {
                null
            }
        }
    }
}
