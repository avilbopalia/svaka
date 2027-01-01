package com.svaka.messenger.messaging

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.sync.SyncHello
import com.svaka.messenger.transport.DeviceDescriptor
import com.svaka.messenger.transport.LanPeerSession
import com.svaka.messenger.transport.LanTlsTransport
import com.svaka.messenger.transport.SyncFrames
import java.util.concurrent.ConcurrentHashMap

/**
 * Outbound LAN sync over authenticated `LanTlsTransport` sessions: exchanges a
 * `SyncHello` (sequence vectors + commit heads), answers with commit catch-up and missing
 * envelopes, then drains the MLS outbox (signed `RelayEnvelope` rows persisted by
 * `MlsCommitTransaction`). Welcome rows targeted at the peer are re-framed as kind-2 frames
 * carrying the signed conversation descriptor so the joiner can `TX_JoinFromWelcome`.
 */
class LanSyncService(
    private val manager: LiveMlsSessionManager,
    private val transport: LanTlsTransport,
) {
    private val sessionsByDevice = ConcurrentHashMap<String, LanPeerSession>()

    init {
        transport.addSessionListener { session ->
            runCatching { sessionsByDevice[hex(session.remoteDeviceId)] = session }
        }
    }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** Starts the inbound sync server; returns the bound port. Intake runs on transport threads. */
    fun startServer(): Int = transport.startServerBlocking(onFrame = { frame ->
        val parsed = SyncFrames.parse(frame.payload) ?: return@startServerBlocking
        when (parsed.kind) {
            SyncFrames.KIND_HELLO -> {
                val hello = runCatching { SyncHello.decode(parsed.payload) }.getOrNull()
                if (hello != null) {
                    val replies = runCatching { manager.handleSyncHello(frame.originDeviceId, hello) }.getOrDefault(emptyList())
                    val session = sessionsByDevice[hex(frame.originDeviceId)]
                        ?: sessionsByDevice.values.lastOrNull()
                    if (session != null) {
                        for ((kind, body) in replies) {
                            runCatching { session.sendFrameBlocking(byteArrayOf(kind) + body) }
                        }
                    }
                }
            }
            SyncFrames.KIND_COMMIT_CATCHUP -> runCatching {
                manager.applyCommitCatchUp(frame.originDeviceId, parsed.payload)
            }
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
     * Connects to [peer] (SPKI-pinned, mutually proof-authenticated by the transport), sends
     * our sync hello, then drains due outbox rows to it. Returns the number of rows handed
     * to the peer session.
     */
    suspend fun pushOutboxTo(peer: DeviceDescriptor, timeoutMs: Long = 8_000L): Int {
        val session = transport.connectTo(peer, timeoutMs).getOrElse { return 0 }
        try {
            // Before-encrypt catch-up exchange: announce our vectors + commit heads first.
            runCatching { session.sendFrame(SyncFrames.helloFrame(manager.buildSyncHello().encode())) }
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
