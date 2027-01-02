package com.svaka.messenger.enrollment

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Bridges socket-based [BootstrapServerSession] / [BootstrapClient] handshakes to the Compose UI
 * via `StateFlow` SAS words/status and a `SharedFlow` of completion outcomes.
 *
 * - `sasWords` is a StateFlow so navigating from QR screen to SAS screen immediately sees words.
 * - Pre-SAS handshake failures update `statusText` only (they never falsely mark invite BURNED in
 *   UI when server policy intentionally keeps nonce ACTIVE, e.g. attestation rejection).
 * - Only explicit user decisions (`confirmMatch` / `cancelAndBurnLocally`) emit into [completion].
 */
class EnrollmentSessionBridge {
    private val job = SupervisorJob()
    private val scope = CoroutineScope(job + Dispatchers.IO)
    private val lock = Any()

    private val _sasWords = MutableStateFlow<List<String>>(emptyList())
    val sasWords: StateFlow<List<String>> = _sasWords.asStateFlow()

    private val _statusText = MutableStateFlow("Waiting for peer over local Wi-Fi / hotspot…")
    val statusText: StateFlow<String> = _statusText.asStateFlow()

    private val _completion = MutableSharedFlow<SasCompletionOutcome>(
        replay = 1,
        extraBufferCapacity = 4,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val completion: SharedFlow<SasCompletionOutcome> = _completion.asSharedFlow()

    private var pending: PendingBootstrapSession? = null
    private var adminServer: BootstrapServerSession? = null
    private var listenerJob: Job? = null
    private val decisionInFlight = AtomicBoolean(false)

    @Volatile
    var onJoinCommitted: ((com.svaka.messenger.roster.QrInvite) -> Unit)? = null

    fun hasPendingInvite(inviteId: ByteArray): Boolean = synchronized(lock) {
        pending?.qrInvite?.inviteId?.contentEquals(inviteId) == true
    }

    /** Attaches to an admin listener already bound on its port. */
    fun attachAdmin(server: BootstrapServerSession) {
        synchronized(lock) {
            adminServer = server
            listenerJob?.cancel()
            listenerJob = scope.launch {
                while (coroutineContext.isActive && adminServer != null) {
                    try {
                        val p = server.acceptUntilSas()
                        synchronized(lock) { pending = p }
                        _sasWords.value = p.sasWords
                        _statusText.value = "TLS + HMAC proofs verified. Compare 6 SAS words with joiner."
                        break
                    } catch (e: ProtocolException) {
                        _statusText.value = "${e.error.symbol}: ${e.message ?: "bootstrap rejected"}"
                        break
                    } catch (e: Exception) {
                        _statusText.value = "Bootstrap listener ended (${e.javaClass.simpleName}); retrying…"
                    }
                    kotlinx.coroutines.delay(250)
                }
            }
        }
    }

    /** Runs heavy joiner key/attestation prep on IO thread then starts client bootstrap. */
    fun startJoinerAsync(prepare: suspend () -> Triple<BootstrapClient, String, Int>) {
        synchronized(lock) {
            listenerJob?.cancel()
            listenerJob = scope.launch {
                try {
                    _statusText.value = "Generating hardware key + attestation on joiner…"
                    val (client, host, port) = prepare()
                    startJoiner(client, host, port)
                } catch (e: Exception) {
                    _statusText.value = "Joiner setup failed: ${e.message?.take(120) ?: e.javaClass.simpleName}"
                }
            }
        }
    }

    /** Joiner initiates TLS client bootstrap to QR host/port on IO dispatcher. */
    fun startJoiner(client: BootstrapClient, host: String, port: Int) {
        synchronized(lock) {
            listenerJob?.cancel()
            listenerJob = scope.launch {
                try {
                    _statusText.value = "Connecting to admin bootstrap over TLS 1.3…"
                    val p = client.connectUntilSas(host, port)
                    synchronized(lock) { pending = p }
                    _sasWords.value = p.sasWords
                    _statusText.value = "Pinned TLS + mutual PSK proofs OK. Compare 6 SAS words with admin."
                } catch (e: ProtocolException) {
                    _statusText.value = "${e.error.symbol}: ${e.message ?: "enrollment rejected"}"
                } catch (e: Exception) {
                    _statusText.value = "Bootstrap connect failed (${e.javaClass.simpleName}); check local Wi-Fi reachability"
                }
            }
        }
    }

    fun confirmMatch() {
        if (!decisionInFlight.compareAndSet(false, true)) return
        scope.launch {
            try {
                executeConfirmMatch(expectedInviteId = null)
            } finally {
                decisionInFlight.set(false)
            }
        }
    }

    suspend fun confirmMatchAndAwait(expectedInviteId: ByteArray? = null): SasCompletionOutcome {
        if (!decisionInFlight.compareAndSet(false, true)) {
            return SasCompletionOutcome.Rejected(ErrorCode.SAS_MISMATCH_OR_CANCELLED, com.svaka.messenger.roster.InviteState.ACTIVE, "SAS decision already in progress")
        }
        return kotlinx.coroutines.withContext(Dispatchers.IO) {
            try {
                executeConfirmMatch(expectedInviteId)
                    ?: SasCompletionOutcome.Rejected(ErrorCode.SAS_MISMATCH_OR_CANCELLED, com.svaka.messenger.roster.InviteState.ACTIVE, "No pending peer handshake")
            } finally {
                decisionInFlight.set(false)
            }
        }
    }

    private suspend fun executeConfirmMatch(expectedInviteId: ByteArray?): SasCompletionOutcome? {
        val p = synchronized(lock) { pending }
        if (p == null) {
            _statusText.value = "Still waiting for peer handshake before SAS decision"
            return null
        }
        if (expectedInviteId != null && !p.qrInvite.inviteId.contentEquals(expectedInviteId)) {
            return SasCompletionOutcome.Rejected(ErrorCode.INVITE_ALREADY_USED, com.svaka.messenger.roster.InviteState.BURNED, "Pending session invite mismatch")
        }
        _statusText.value = if (p.isServer) "Waiting for joiner SAS confirmation…" else "Sending SAS match — awaiting admin commit…"
        val outcome = p.completeSasDecision(matched = true)
        if (outcome is SasCompletionOutcome.Committed && !p.isServer) {
            runCatching { onJoinCommitted?.invoke(p.qrInvite) }
        }
        _completion.emit(outcome)
        _statusText.value = when (outcome) {
            is SasCompletionOutcome.Committed -> "Enrollment committed — member/device saved"
            is SasCompletionOutcome.Burned -> "Invite burned — request a fresh QR next time"
            is SasCompletionOutcome.Rejected -> "SAS completion rejected: ${outcome.detail}"
        }
        synchronized(lock) { pending = null }
        return outcome
    }

    /** Immediate one-sided burn and local socket close (Back / Mismatch / Cancel). */
    fun cancelAndBurnLocally() {
        val p: PendingBootstrapSession?
        synchronized(lock) {
            p = pending
            pending = null
        }
        scope.launch {
            val outcome = p?.cancelLocallyAndBurn() ?: SasCompletionOutcome.Burned(ErrorCode.SAS_MISMATCH_OR_CANCELLED)
            adminServer?.stopListening()
            _sasWords.value = emptyList()
            _statusText.value = "Cancelled — invite nonce burned locally"
            // Replay + DROP_OLDEST already makes this non-blocking in practice; tryEmit additionally
            // guarantees a one-sided cancel can never hang the caller on flow backpressure.
            if (!_completion.tryEmit(outcome)) {
                _completion.emit(outcome)
            }
        }
    }

    /** Clean shutdown of active sockets and bridge-owned coroutine scope. */
    fun close() {
        synchronized(lock) {
            runCatching { pending?.close() }
            pending = null
            runCatching { adminServer?.stopListening() }
        }
        scope.cancel()
    }
}
