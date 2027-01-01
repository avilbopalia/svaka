package com.svaka.messenger.sync

import android.content.Context
import com.svaka.messenger.calls.SimpleSdpObserver
import com.svaka.messenger.ipc.ISyncNetCallback
import com.svaka.messenger.ipc.SyncNetProcessEngine
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.webrtc.DataChannel
import org.webrtc.IceCandidate
import org.webrtc.PeerConnection
import org.webrtc.PeerConnectionFactory
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap

/**
 * DataChannel sync engine inside transient `:syncnet` process. NEVER opens SQLCipher/Room DB and
 * NEVER writes storage. Main process pushes/pulls bounded frames and owns all transaction commits.
 */
class WebRtcSyncNetEngine(private val context: Context) : SyncNetProcessEngine {
    private var factory: PeerConnectionFactory? = null
    private var callback: ISyncNetCallback? = null
    private val pcs = ConcurrentHashMap<String, PeerConnection>()
    private val channels = ConcurrentHashMap<String, DataChannel>()

    override fun registerCallback(cb: ISyncNetCallback?) {
        callback = cb
    }

    override fun startDataChannelSync(sessionHandleId: String, localDeviceId: ByteArray, iceServersConfig: ByteArray) {
        ensureFactory()
        val f = factory!!
        val servers = parseIceServers(iceServersConfig)
        val rtcConfig = PeerConnection.RTCConfiguration(servers)
        val observer = object : PeerConnection.Observer {
            override fun onSignalingChange(state: PeerConnection.SignalingState) = Unit

            override fun onIceConnectionChange(state: PeerConnection.IceConnectionState) {
                if (state == PeerConnection.IceConnectionState.CLOSED || state == PeerConnection.IceConnectionState.FAILED) {
                    try {
                        callback?.onDataChannelClosed(sessionHandleId, if (state == PeerConnection.IceConnectionState.FAILED) 2 else 0)
                    } catch (_: Exception) {
                    }
                }
            }

            override fun onIceConnectionReceivingChange(receiving: Boolean) = Unit

            override fun onIceGatheringChange(state: PeerConnection.IceGatheringState) = Unit

            override fun onIceCandidate(candidate: IceCandidate) {
                val json = JSONObject()
                    .put("sdpMid", candidate.sdpMid)
                    .put("sdpMLineIndex", candidate.sdpMLineIndex)
                    .put("candidate", candidate.sdp).toString()
                runCatching { callback?.onLocalSdpOrCandidate(sessionHandleId, KIND_CANDIDATE, json) }
            }

            override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>?) = Unit

            override fun onAddStream(stream: org.webrtc.MediaStream) = Unit

            override fun onRemoveStream(stream: org.webrtc.MediaStream) = Unit

            override fun onDataChannel(channel: DataChannel) {
                channels[sessionHandleId] = channel
                attachChannelObserver(sessionHandleId, channel)
            }

            override fun onRenegotiationNeeded() = Unit

            override fun onAddTrack(receiver: org.webrtc.RtpReceiver, mediaStreams: Array<out org.webrtc.MediaStream>) = Unit
        }
        val pc = f.createPeerConnection(rtcConfig, observer) ?: return
        pcs[sessionHandleId] = pc
        val dc = pc.createDataChannel("svaka-sync", DataChannel.Init())
        channels[sessionHandleId] = dc
        attachChannelObserver(sessionHandleId, dc)
        pc.createOffer(
            SimpleSdpObserver(onCreate = { sdp ->
                pc.setLocalDescription(SimpleSdpObserver(), sdp)
                val wrapper = JSONObject().put("type", sdp.type.canonicalForm()).put("sdp", sdp.description).toString()
                runCatching { callback?.onLocalSdpOrCandidate(sessionHandleId, KIND_SDP, wrapper) }
            }),
            org.webrtc.MediaConstraints()
        )
    }

    override fun applySignalingSdp(sessionHandleId: String, type: String, sdp: String) {
        val pc = pcs[sessionHandleId] ?: return
        val sdpType = org.webrtc.SessionDescription.Type.fromCanonicalForm(type) ?: return
        pc.setRemoteDescription(SimpleSdpObserver(), org.webrtc.SessionDescription(sdpType, sdp))
        if (type == "offer") {
            pc.createAnswer(
                SimpleSdpObserver(onCreate = { answer ->
                    pc.setLocalDescription(SimpleSdpObserver(), answer)
                    val wrapper = JSONObject().put("type", answer.type.canonicalForm()).put("sdp", answer.description).toString()
                    runCatching { callback?.onLocalSdpOrCandidate(sessionHandleId, KIND_SDP, wrapper) }
                }),
                org.webrtc.MediaConstraints()
            )
        }
    }

    override fun addIceCandidate(sessionHandleId: String, candidateJson: String) {
        val pc = pcs[sessionHandleId] ?: return
        val ice = try {
            val obj = JSONObject(candidateJson)
            IceCandidate(obj.getString("sdpMid"), obj.getInt("sdpMLineIndex"), obj.getString("candidate"))
        } catch (_: JSONException) {
            return
        }
        pc.addIceCandidate(ice)
    }

    override fun sendDataFrame(sessionHandleId: String, frameBytes: ByteArray) {
        val dc = channels[sessionHandleId] ?: throw IllegalStateException("data channel not ready")
        if (dc.state() != DataChannel.State.OPEN) throw IllegalStateException("data channel not OPEN")
        if (dc.bufferedAmount() > MAX_BUFFERED_BYTES) throw IllegalStateException("data channel bufferedAmount exceeds cap")
        val ok = dc.send(DataChannel.Buffer(ByteBuffer.wrap(frameBytes), true))
        if (!ok) throw IllegalStateException("data channel send returned false")
    }

    override fun stopSession(sessionHandleId: String) {
        val ch = channels.remove(sessionHandleId)
        runCatching { ch?.close() }
        runCatching { ch?.dispose() }
        val pc = pcs.remove(sessionHandleId)
        runCatching { pc?.close() }
        runCatching { pc?.dispose() }
    }

    fun shutdownAll() {
        for (id in pcs.keys.toList()) stopSession(id)
        runCatching { factory?.dispose() }
        factory = null
    }

    private fun attachChannelObserver(sessionHandleId: String, dc: DataChannel) {
        dc.registerObserver(object : DataChannel.Observer {
            override fun onBufferedAmountChange(previousAmount: Long) = Unit

            override fun onStateChange() {
                if (dc.state() == DataChannel.State.OPEN) {
                    runCatching { callback?.onDataChannelOpen(sessionHandleId) }
                }
            }

            override fun onMessage(buffer: DataChannel.Buffer) {
                val remaining = buffer.data.remaining()
                if (remaining <= 0 || remaining > MAX_CALLBACK_FRAME_BYTES) {
                    try {
                        callback?.onDataChannelClosed(sessionHandleId, 4)
                    } catch (_: Exception) {
                    }
                    runCatching { dc.close() }
                    return
                }
                val bytes = ByteArray(remaining)
                buffer.data.get(bytes)
                runCatching { callback?.onDataFrame(sessionHandleId, bytes) }
            }
        })
    }

    private fun ensureFactory() {
        if (factory != null) return
        PeerConnectionFactory.initialize(PeerConnectionFactory.InitializationOptions.builder(context).createInitializationOptions())
        factory = PeerConnectionFactory.builder().createPeerConnectionFactory()
    }

    private fun parseIceServers(config: ByteArray): List<PeerConnection.IceServer> {
        val text = String(config, Charsets.UTF_8).trim()
        val arr = if (text.startsWith("[")) {
            try {
                JSONArray(text)
            } catch (_: JSONException) {
                JSONArray()
            }
        } else {
            JSONArray()
        }
        val out = ArrayList<PeerConnection.IceServer>()
        for (i in 0 until arr.length()) {
            val s = arr.optString(i, "")
            if (s.startsWith("stun:") || s.startsWith("turn:")) out.add(PeerConnection.IceServer.builder(s).createIceServer())
        }
        return out
    }

    companion object {
        const val KIND_SDP = 1
        const val KIND_CANDIDATE = 2
        const val MAX_BUFFERED_BYTES = 2L * 1024 * 1024
        const val MAX_CALLBACK_FRAME_BYTES = 64 * 1024
    }
}
