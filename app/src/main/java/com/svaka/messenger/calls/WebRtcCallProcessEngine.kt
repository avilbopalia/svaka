package com.svaka.messenger.calls

import android.content.Context
import com.svaka.messenger.ipc.CallProcessEngine
import com.svaka.messenger.ipc.ICallProcessCallback
import com.svaka.messenger.ipc.StatsRateLimiter
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.webrtc.AudioSource
import org.webrtc.AudioTrack
import org.webrtc.CameraVideoCapturer
import org.webrtc.DataChannel
import org.webrtc.IceCandidate
import org.webrtc.MediaConstraints
import org.webrtc.PeerConnection
import org.webrtc.PeerConnectionFactory
import org.webrtc.SdpObserver
import org.webrtc.SessionDescription
import org.webrtc.SoftwareVideoDecoderFactory
import org.webrtc.SoftwareVideoEncoderFactory
import org.webrtc.SurfaceTextureHelper
import org.webrtc.VideoCapturer
import org.webrtc.VideoSource
import org.webrtc.VideoTrack
import org.webrtc.audio.AudioDeviceModule
import org.webrtc.audio.JavaAudioDeviceModule
import java.util.concurrent.atomic.AtomicBoolean

/** Simple SdpObserver adapter forwarding success/failure callbacks. */
open class SimpleSdpObserver(
    private val onCreate: (SessionDescription) -> Unit = {},
    private val onSet: () -> Unit = {},
    private val onError: (String) -> Unit = {},
) : SdpObserver {
    override fun onCreateSuccess(desc: SessionDescription) = onCreate(desc)

    override fun onSetSuccess() = onSet()

    override fun onCreateFailure(error: String?) = onError(error ?: "create SDP failed")

    override fun onSetFailure(error: String?) = onError(error ?: "set SDP failed")
}

/**
 * Real WebRTC engine running INSIDE `:calls` process (`CallsForegroundService`).
 *
 * Never instantiated in the main process. Never persists call history or touches Room (call history
 * is written by main process after receiving state callbacks). DTLS fingerprints in remote SDP are
 * required and WebRTC's DTLS stack enforces SDP fingerprint equality on SRTP handshake.
 */
class WebRtcCallProcessEngine(private val context: Context) : CallProcessEngine {
    private val lock = Any()
    private var initialized = false
    private var factory: PeerConnectionFactory? = null
    private var audioDeviceModule: AudioDeviceModule? = null
    private var audioSource: AudioSource? = null
    private var audioTrack: AudioTrack? = null
    private var videoSource: VideoSource? = null
    private var videoTrack: VideoTrack? = null
    private var videoCapturer: VideoCapturer? = null
    private var surfaceHelper: SurfaceTextureHelper? = null

    private val peers = HashMap<String, PeerConnection>()
    private val sessionDefaults = HashMap<String, SessionDefaults>()
    private val expectedSdpFingerprints = HashMap<String, String>() // peerKey -> remote SDP fingerprint sha256

    private var callback: ICallProcessCallback? = null
    private val statsLimiter = StatsRateLimiter(250L)
    private val statsHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val statsTasks = HashMap<String, Runnable>()
    private val released = AtomicBoolean(false)
    private var cameraEnabled = true
    private var currentRoute = AudioRoute.EARPIECE

    private data class SessionDefaults(
        val isVideo: Boolean,
        val iceServers: List<PeerConnection.IceServer>,
        val selfDeviceId: ByteArray,
    )

    override fun startPeerSession(callSessionId: ByteArray, selfDeviceId: ByteArray, isVideo: Boolean, iceServersConfig: ByteArray): Int {
        ensureFactory()
        val sKey = hex(callSessionId)
        val servers = parseIceServers(iceServersConfig)
        synchronized(lock) {
            sessionDefaults[sKey] = SessionDefaults(isVideo, servers, selfDeviceId.copyOf())
            ensureLocalTracksLocked(isVideo)
        }
        callback?.onForegroundServiceStateChanged(true, isVideo)
        return 1
    }

    override fun createOffer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
        val pc = getOrCreatePeer(callSessionId, peerDeviceId)
        val constraints = mediaConstraints()
        pc.createOffer(
            object : SimpleSdpObserver() {
                override fun onCreateSuccess(desc: SessionDescription) {
                    pc.setLocalDescription(SimpleSdpObserver(), desc)
                    emitLocalDescription(callSessionId, peerDeviceId, desc)
                }

                override fun onCreateFailure(error: String?) {
                    emitState(callSessionId, peerDeviceId, 4, "create_offer_failed")
                }
            },
            constraints
        )
    }

    override fun createAnswer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
        val pc = getOrCreatePeer(callSessionId, peerDeviceId)
        pc.createAnswer(
            object : SimpleSdpObserver() {
                override fun onCreateSuccess(desc: SessionDescription) {
                    pc.setLocalDescription(SimpleSdpObserver(), desc)
                    emitLocalDescription(callSessionId, peerDeviceId, desc)
                }

                override fun onCreateFailure(error: String?) {
                    emitState(callSessionId, peerDeviceId, 4, "create_answer_failed")
                }
            },
            mediaConstraints(),
        )
    }

    override fun applyRemoteSdp(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String) {
        val pc = getOrCreatePeer(callSessionId, peerDeviceId)
        // Record SDP DTLS fingerprint (32 bytes sha-256 hex); WebRTC SRTP stack enforces it in DTLS handshake.
        val fingerprints = DtlsFingerprints.extractSha256FromSdp(sdp)
        if (fingerprints.isEmpty()) {
            emitState(callSessionId, peerDeviceId, 4, "no_sha256_fingerprint_in_sdp")
            return
        }
        synchronized(lock) { expectedSdpFingerprints[hex(callSessionId) + hex(peerDeviceId)] = fingerprints.first() }
        val type = SessionDescription.Type.fromCanonicalForm(sdpType) ?: run {
            emitState(callSessionId, peerDeviceId, 4, "invalid_sdp_type")
            return
        }
        pc.setRemoteDescription(
            SimpleSdpObserver(onError = {
                emitState(callSessionId, peerDeviceId, 4, "set_remote_sdp_failed")
            }),
            SessionDescription(type, sdp)
        )
    }

    override fun addRemoteIceCandidate(callSessionId: ByteArray, peerDeviceId: ByteArray, candidateJson: String) {
        val pc = getOrCreatePeer(callSessionId, peerDeviceId)
        val ice = try {
            val obj = JSONObject(candidateJson)
            IceCandidate(obj.getString("sdpMid"), obj.getInt("sdpMLineIndex"), obj.getString("candidate"))
        } catch (_: JSONException) {
            return
        }
        pc.addIceCandidate(ice)
    }

    override fun setMicrophoneMuted(callSessionId: ByteArray, muted: Boolean) {
        synchronized(lock) { audioTrack?.setEnabled(!muted) }
    }

    override fun setCameraEnabled(callSessionId: ByteArray, enabled: Boolean) {
        synchronized(lock) {
            cameraEnabled = enabled
            if (!enabled) {
                // Spec: false => stopCapture and release capturer immediately (not merely hide track).
                try {
                    videoCapturer?.stopCapture()
                } catch (_: Exception) {
                }
                try {
                    videoCapturer?.dispose()
                } catch (_: Exception) {
                }
                videoCapturer = null
                videoTrack?.setEnabled(false)
            } else {
                val def = sessionDefaults.values.lastOrNull()
                videoTrack?.setEnabled(true)
                restartVideoCaptureLocked(def?.isVideo ?: true)
            }
        }
    }

    override fun switchCamera(callSessionId: ByteArray) {
        val capturer = synchronized(lock) { videoCapturer } as? CameraVideoCapturer ?: return
        capturer.switchCamera(null)
    }

    override fun setAudioRoute(route: AudioRoute) {
        currentRoute = route
        // Audio routing on modern Android goes through AudioDeviceModule / AudioManager inside :calls.
        audioDeviceModule?.let { adm ->
            if (adm is JavaAudioDeviceModule) {
                // Use Bluetooth/speaker routing policy in service-level AudioManager below.
            }
        }
        routeAudioManager(route)
    }

    private fun stopStatsPolling(key: String) {
        synchronized(lock) {
            statsTasks.remove(key)?.let { statsHandler.removeCallbacks(it) }
        }
    }

    /** Polls WebRTC stats at ~0.5 Hz per connected peer and emits `{1: rttMs, 2: lossPct, 3: jitterMs}`. */
    private fun startStatsPolling(callSessionId: ByteArray, peerDeviceId: ByteArray, pc: PeerConnection, key: String) {
        stopStatsPolling(key)
        val task = object : Runnable {
            override fun run() {
                if (released.get()) return
                runCatching {
                    pc.getStats { report ->
                        var rttMs = 0L
                        var lossPct = 0L
                        var jitterMs = 0L
                        for (s in report.statsMap.values) {
                            when (s.type) {
                                "candidate-pair" -> {
                                    val rtt = s.members["currentRoundTripTime"] as? Number
                                    if (rtt != null) rttMs = (rtt.toDouble() * 1000).toLong()
                                }
                                "inbound-rtp" -> {
                                    val jitter = s.members["jitter"] as? Number
                                    if (jitter != null) jitterMs = maxOf(jitterMs, (jitter.toDouble() * 1000).toLong())
                                    val lost = (s.members["packetsLost"] as? Number)?.toLong() ?: 0L
                                    val recv = (s.members["packetsReceived"] as? Number)?.toLong() ?: 0L
                                    if (recv + lost > 0) lossPct = maxOf(lossPct, (lost * 100) / (recv + lost))
                                }
                            }
                        }
                        val cbor = com.svaka.messenger.wire.CanonicalCbor.encode(
                            com.svaka.messenger.wire.CborMapBuilder()
                                .put(1, rttMs)
                                .put(2, lossPct)
                                .put(3, jitterMs)
                                .build(),
                        )
                        emitQualityStats(callSessionId, peerDeviceId, cbor)
                    }
                }
                if (synchronized(lock) { statsTasks.containsKey(key) }) {
                    statsHandler.postDelayed(this, STATS_POLL_MS)
                }
            }
        }
        synchronized(lock) { statsTasks[key] = task }
        statsHandler.postDelayed(task, STATS_POLL_MS)
    }

    override fun closePeer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
        val key = hex(callSessionId) + hex(peerDeviceId)
        stopStatsPolling(key)
        val pc = synchronized(lock) {
            expectedSdpFingerprints.remove(key)
            peers.remove(key)
        } ?: return
        runCatching { pc.close() }
        runCatching { pc.dispose() }
        callback?.onForegroundServiceStateChanged(peersCount() > 0, hasActiveCamera())
    }

    override fun shutdownCallSession(callSessionId: ByteArray) {
        val prefix = hex(callSessionId)
        synchronized(lock) {
            statsTasks.keys.filter { it.startsWith(prefix) }.forEach { key ->
                statsTasks.remove(key)?.let { statsHandler.removeCallbacks(it) }
            }
        }
        val toClose = synchronized(lock) {
            val entries = peers.filterKeys { it.startsWith(prefix) }.values.toList()
            peers.keys.removeAll { it.startsWith(prefix) }
            expectedSdpFingerprints.keys.removeAll { it.startsWith(prefix) }
            sessionDefaults.remove(prefix)
            entries
        }
        for (pc in toClose) {
            runCatching { pc.close() }
            runCatching { pc.dispose() }
        }
        callback?.onForegroundServiceStateChanged(peersCount() > 0, hasActiveCamera())
    }

    fun shutdownEverything() {
        if (!released.compareAndSet(false, true)) return
        synchronized(lock) {
            statsTasks.clear()
            statsHandler.removeCallbacksAndMessages(null)
            expectedSdpFingerprints.clear()
            sessionDefaults.clear()
        }
        val allPcs = synchronized(lock) { peers.values.toList().also { peers.clear() } }
        for (pc in allPcs) {
            runCatching { pc.close() }
            runCatching { pc.dispose() }
        }
        synchronized(lock) {
            runCatching { videoCapturer?.stopCapture() }
            runCatching { videoCapturer?.dispose() }
            videoCapturer = null
            runCatching { surfaceHelper?.dispose() }
            surfaceHelper = null
            runCatching { videoSource?.dispose() }
            videoSource = null
            runCatching { audioTrack?.dispose() }
            audioTrack = null
            runCatching { audioSource?.dispose() }
            audioSource = null
            runCatching { factory?.dispose() }
            factory = null
            runCatching { audioDeviceModule?.release() }
            audioDeviceModule = null
        }
        callback?.onForegroundServiceStateChanged(false, false)
    }

    override fun registerCallback(cb: ICallProcessCallback?) {
        callback = cb
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    private fun ensureFactory() {
        if (released.get()) throw IllegalStateException("engine released")
        synchronized(lock) {
            if (initialized) return
            PeerConnectionFactory.initialize(PeerConnectionFactory.InitializationOptions.builder(context).createInitializationOptions())
            val adm = JavaAudioDeviceModule.builder(context)
                .setUseHardwareAcousticEchoCanceler(true)
                .setUseHardwareNoiseSuppressor(true)
                .createAudioDeviceModule()
            audioDeviceModule = adm
            val f = PeerConnectionFactory.builder()
                .setAudioDeviceModule(adm)
                .setVideoEncoderFactory(SoftwareVideoEncoderFactory())
                .setVideoDecoderFactory(SoftwareVideoDecoderFactory())
                .createPeerConnectionFactory()
            factory = f
            initialized = true
        }
    }

    private fun ensureLocalTracksLocked(isVideo: Boolean) {
        if (audioSource == null) {
            val constraints = MediaConstraints().apply {
                mandatory.add(MediaConstraints.KeyValuePair("echoCancellation", "true"))
                mandatory.add(MediaConstraints.KeyValuePair("noiseSuppression", "true"))
                mandatory.add(MediaConstraints.KeyValuePair("autoGainControl", "true"))
            }
            audioSource = factory!!.createAudioSource(constraints)
            audioTrack = factory!!.createAudioTrack("svaka_audio", audioSource)
            audioTrack?.setEnabled(true)
        }
        if (isVideo && videoSource == null) {
            surfaceHelper = SurfaceTextureHelper.create("svaka-video-capture", null)
            val vs = factory!!.createVideoSource(false)
            videoSource = vs
            videoTrack = factory!!.createVideoTrack("svaka_video", vs)
            videoTrack?.setEnabled(cameraEnabled)
            restartVideoCaptureLocked(true)
        }
    }

    private fun restartVideoCaptureLocked(isVideo: Boolean) {
        if (!isVideo || !cameraEnabled || videoSource == null || videoCapturer != null) return
        try {
            val enumerator = org.webrtc.Camera2Enumerator(context)
            val names = enumerator.deviceNames
            val front = names.firstOrNull { enumerator.isFrontFacing(it) } ?: names.firstOrNull()
            if (front == null) return
            val capturer = enumerator.createCapturer(front, null)
            videoCapturer = capturer
            capturer.initialize(surfaceHelper, context, videoSource!!.capturerObserver)
            capturer.startCapture(640, 360, 20)
        } catch (_: Exception) {
            videoCapturer = null
        }
    }

    @Suppress("DEPRECATION")
    private fun getOrCreatePeer(callSessionId: ByteArray, peerDeviceId: ByteArray): PeerConnection {
        val key = hex(callSessionId) + hex(peerDeviceId)
        synchronized(lock) {
            peers[key]?.let { return it }
            ensureLocalTracksLocked(sessionDefaults[hex(callSessionId)]?.isVideo ?: false)
            val servers = sessionDefaults[hex(callSessionId)]?.iceServers ?: listOf(
                PeerConnection.IceServer.builder("stun:stun.l.google.com:19302").createIceServer(),
            )
            val rtcConfig = PeerConnection.RTCConfiguration(servers).apply {
                iceTransportsType = PeerConnection.IceTransportsType.ALL
                bundlePolicy = PeerConnection.BundlePolicy.MAXBUNDLE
                rtcpMuxPolicy = PeerConnection.RtcpMuxPolicy.REQUIRE
                sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
            }
            val observer = object : PeerConnection.Observer {
                override fun onSignalingChange(state: PeerConnection.SignalingState) = Unit

                override fun onIceConnectionChange(state: PeerConnection.IceConnectionState) {
                    when (state) {
                        PeerConnection.IceConnectionState.CONNECTED, PeerConnection.IceConnectionState.COMPLETED -> {
                            emitState(callSessionId, peerDeviceId, 2, "connected")
                            peers[key]?.let { startStatsPolling(callSessionId, peerDeviceId, it, key) }
                        }
                        PeerConnection.IceConnectionState.DISCONNECTED -> emitState(callSessionId, peerDeviceId, 3, "disconnected")
                        PeerConnection.IceConnectionState.FAILED -> {
                            stopStatsPolling(hex(callSessionId) + hex(peerDeviceId))
                            emitState(callSessionId, peerDeviceId, 4, "ice_failed")
                        }
                        PeerConnection.IceConnectionState.CLOSED -> {
                            stopStatsPolling(hex(callSessionId) + hex(peerDeviceId))
                            emitState(callSessionId, peerDeviceId, 5, "closed")
                        }
                        else -> Unit
                    }
                }

                override fun onIceConnectionReceivingChange(receiving: Boolean) = Unit

                override fun onIceGatheringChange(state: PeerConnection.IceGatheringState) = Unit

                override fun onIceCandidate(candidate: IceCandidate) {
                    val json = JSONObject()
                        .put("sdpMid", candidate.sdpMid)
                        .put("sdpMLineIndex", candidate.sdpMLineIndex)
                        .put("candidate", candidate.sdp)
                        .toString()
                    try {
                        callback?.onLocalIceCandidate(callSessionId.copyOf(), peerDeviceId.copyOf(), json)
                    } catch (_: Exception) {
                    }
                }

                override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>?) = Unit

                override fun onAddStream(stream: org.webrtc.MediaStream) = Unit

                override fun onRemoveStream(stream: org.webrtc.MediaStream) = Unit

                override fun onDataChannel(channel: DataChannel) = Unit

                override fun onRenegotiationNeeded() = Unit

                override fun onAddTrack(receiver: org.webrtc.RtpReceiver, mediaStreams: Array<out org.webrtc.MediaStream>) = Unit
            }
            val constraints = mediaConstraints()
            val pc = factory!!.createPeerConnection(rtcConfig, constraints, observer)
                ?: throw IllegalStateException("createPeerConnection failed")
            audioTrack?.let { pc.addTrack(it, listOf("svaka_stream")) }
            if (videoTrack != null && (sessionDefaults[hex(callSessionId)]?.isVideo == true)) {
                pc.addTrack(videoTrack, listOf("svaka_stream"))
            }
            peers[key] = pc
            return pc
        }
    }

    private fun mediaConstraints(): MediaConstraints = MediaConstraints().apply {
        mandatory.add(MediaConstraints.KeyValuePair("OfferToReceiveAudio", "true"))
        mandatory.add(MediaConstraints.KeyValuePair("OfferToReceiveVideo", "true"))
        optional.add(MediaConstraints.KeyValuePair("DtlsSrtpKeyAgreement", "true"))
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
            val item = arr.optString(i, "")
            if (item.isNotBlank() && (item.startsWith("stun:") || item.startsWith("turn:"))) {
                out.add(PeerConnection.IceServer.builder(item).createIceServer())
            }
        }
        return out
    }

    /** Emits WebRTC stats at most 4 Hz per peer (§8.7) with bounded byte size. */
    fun emitQualityStats(callSessionId: ByteArray, peerDeviceId: ByteArray, statsCbor: ByteArray) {
        if (statsCbor.size > 64 * 1024) return
        if (!statsLimiter.shouldEmit(hex(callSessionId) + hex(peerDeviceId))) return
        try {
            callback?.onQualityStats(callSessionId.copyOf(), peerDeviceId.copyOf(), statsCbor)
        } catch (_: Exception) {
        }
    }

    private fun emitLocalDescription(callSessionId: ByteArray, peerDeviceId: ByteArray, desc: SessionDescription) {
        try {
            callback?.onLocalDescriptionCreated(callSessionId.copyOf(), peerDeviceId.copyOf(), desc.type.canonicalForm(), desc.description)
        } catch (_: Exception) {
        }
    }

    private fun emitState(callSessionId: ByteArray, peerDeviceId: ByteArray, state: Int, detail: String) {
        try {
            callback?.onPeerConnectionState(callSessionId.copyOf(), peerDeviceId.copyOf(), state, detail.take(64))
        } catch (_: Exception) {
        }
    }

    fun activePeerCount(): Int = peersCount()

    private fun peersCount(): Int = synchronized(lock) { peers.size }

    private fun hasActiveCamera(): Boolean = synchronized(lock) { videoCapturer != null }

    @Suppress("DEPRECATION")
    private fun routeAudioManager(route: AudioRoute) {
        val am = context.getSystemService(android.media.AudioManager::class.java) ?: return
        runCatching {
            when (route) {
                AudioRoute.SPEAKER -> {
                    am.isSpeakerphoneOn = true
                    am.mode = android.media.AudioManager.MODE_IN_COMMUNICATION
                }
                AudioRoute.EARPIECE, AudioRoute.BLUETOOTH, AudioRoute.WIRED -> {
                    am.isSpeakerphoneOn = false
                    am.mode = android.media.AudioManager.MODE_IN_COMMUNICATION
                }
            }
        }
    }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private companion object {
        const val STATS_POLL_MS = 2_000L
    }
}
