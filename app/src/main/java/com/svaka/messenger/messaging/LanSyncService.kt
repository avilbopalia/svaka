package com.svaka.messenger.messaging

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.transport.DeviceDescriptor
import com.svaka.messenger.transport.LanTlsTransport
import com.svaka.messenger.transport.SyncFrames

/**
 * Outbound LAN sync over authenticated `LanTlsTransport` sessions: drains the MLS outbox
 * (signed `RelayEnvelope` rows persisted by `MlsCommitTransaction`) to one discovered peer.
 * Welcome rows targeted at the peer are re-framed as kind-2 frames carrying the signed
 * conversation descriptor so the joiner can `TX_JoinFromWelcome` on first sync.
 *
 * Inbound frames (server side) dispatch: kind-1 relay envelopes into
 * [LiveMlsSessionManager.ingestRelayEnvelope] (quota-bounded relay cache + group intake),
 * kind-2 Welcome deliveries into `joinGroupFromWelcome`.
 */
class LanSyncService(
    private val manager: LiveMlsSessionManager,
    private val transport: LanTlsTransport,
) {
    /** Starts the inbound sync server; returns the bound port. Intake runs on transport threads. */
    fun startServer(): Int = transport.startServerBlocking(onFrame = { frame ->
        val parsed = SyncFrames.parse(frame.payload) ?: return@startServerBlocking
        when (parsed.kind) {
            SyncFrames.KIND_RELAY -> runCatching { manager.ingestRelayEnvelope(parsed.payload) }
            SyncFrames.KIND_WELCOME -> {
                val descriptor = parsed.descriptorBytes
                if (descriptor != null) {
                    runCatching { manager.joinGroupFromWelcome(descriptor, parsed.payload) }
                }
            }
            else -> Unit
        }
    })

    /** Sync service type advertised via NSD for LAN peer discovery. */
    companion object {
        const val SYNC_SERVICE_TYPE = "_svaka-sync._tcp"
    }

    /**
     * Connects to [peer] (SPKI-pinned, mutually proof-authenticated by the transport) and
     * drains due outbox rows to it. Returns the number of rows handed to the peer session.
     */
    suspend fun pushOutboxTo(peer: DeviceDescriptor, timeoutMs: Long = 8_000L): Int {
        val session = transport.connectTo(peer, timeoutMs).getOrElse { return 0 }
        try {
            val report = manager.syncNow { row ->
                val frame = SyncFrames.outboundFor(row, peer.deviceId) { groupId ->
                    manager.descriptorBytesForGroup(groupId)
                }
                val sent = runCatching {
                    kotlinx.coroutines.runBlocking { session.sendFrame(frame) }
                }.getOrDefault(Result.failure(IllegalStateException("sync send failed")))
                if (sent.isSuccess) {
                    OutboxSendOutcome.RelayCacheConfirmed
                } else {
                    OutboxSendOutcome.Failed(ErrorCode.PEER_UNREACHABLE, retryable = true)
                }
            }
            return report.relayCached + report.targetAcked
        } finally {
            runCatching { kotlinx.coroutines.runBlocking { session.close() } }
        }
    }
}
