package com.svaka.messenger.calls

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.UnsignedBytes
import com.svaka.messenger.wire.array
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.nullableText
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.security.MessageDigest

enum class CallMode(val wire: Int, val isVideo: Boolean, val isMesh: Boolean, val maxParticipants: Int) {
    P2P_AUDIO(1, false, false, 2),
    P2P_VIDEO(2, true, false, 2),
    MESH_AUDIO(3, false, true, 6),
    MESH_VIDEO(4, true, true, 4),
    ;

    companion object {
        fun fromWire(value: Int): CallMode = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown call mode $value")
    }
}

/**
 * Signed `CallSession` admission descriptor (FF-19, Algorithm J):
 * `participantDeviceIds` is the COMPLETE sorted distinct active device list **including host**
 * (`count <= 4` video mesh, `count <= 6` audio mesh; exact 2 for 1:1).
 * Domain tag `"SVAKA/v1/call-session\0"`, low-S raw ECDSA P-256 host signature over canonical fields 1..7,
 * signature stored as field 8.
 */
data class CallSessionDescriptor(
    val callSessionId: ByteArray,
    val hostDeviceId: ByteArray,
    val mode: CallMode,
    val participantDeviceIds: List<ByteArray>,
    val admissionExpiryUnixSec: Long,
    val protocolVersion: Long,
    val codecPolicyId: Long,
    val hostSignature: ByteArray,
) {
    init {
        require(callSessionId.size == 16) { "callSessionId must be 16 bytes" }
        require(hostDeviceId.size == 32) { "hostDeviceId must be 32 bytes" }
        require(protocolVersion == PROTOCOL_VERSION) { "unsupported protocolVersion" }
        require(codecPolicyId == DEFAULT_CODEC_POLICY_ID) { "unsupported codecPolicyId" }
        require(participantDeviceIds.isNotEmpty() && participantDeviceIds.all { it.size == 32 }) { "participants must be 32B ids" }
        val sorted = participantDeviceIds.sortedWith(UnsignedBytes.COMPARATOR)
        require(participantDeviceIds.indices.all { participantDeviceIds[it].contentEquals(sorted[it]) }) {
            "participantDeviceIds must be sorted in unsigned byte order"
        }
        for (i in 1 until sorted.size) require(!sorted[i].contentEquals(sorted[i - 1])) { "duplicate participant deviceId" }
        require(participantDeviceIds.any { it.contentEquals(hostDeviceId) }) { "host must be in participantDeviceIds" }
        if (mode.isMesh) {
            require(participantDeviceIds.size in 2..mode.maxParticipants) { "mesh participant count outside 2..${mode.maxParticipants}" }
        } else {
            require(participantDeviceIds.size == 2) { "1:1 call requires exactly 2 participants" }
        }
        require(admissionExpiryUnixSec > 0) { "admissionExpiryUnixSec must be positive" }
        require(hostSignature.size == 64 && P256.wellFormedLowS(hostSignature)) { "hostSignature must be low-S 64B" }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, protocolVersion)
            .put(2, callSessionId)
            .put(3, hostDeviceId)
            .put(4, mode.wire)
            .put(5, CborValue.Arr(participantDeviceIds.map { CborValue.Bytes(it) }))
            .put(6, admissionExpiryUnixSec)
            .put(7, codecPolicyId)
            .build(),
    )

    fun signingBytes(): ByteArray = DomainTags.CALL_SESSION + encodeUnsigned()

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, protocolVersion).put(2, callSessionId).put(3, hostDeviceId).put(4, mode.wire)
            .put(5, CborValue.Arr(participantDeviceIds.map { CborValue.Bytes(it) }))
            .put(6, admissionExpiryUnixSec).put(7, codecPolicyId).put(8, hostSignature).build(),
    )

    fun verifyHostSignature(hostPubSec1: ByteArray): Boolean =
        P256.verifyRaw(hostPubSec1, signingBytes(), hostSignature)

    fun isAdmittedDevice(deviceId: ByteArray): Boolean = participantDeviceIds.any { it.contentEquals(deviceId) }

    /**
     * Algorithm J receiver verification for an incoming `CALL_SESSION` message on `kind = 10`:
     * OpenMLS leaf sender must equal host, signature/expiry/cap verified, and own device listed
     * (or receiver IS host). Uninvited member gets [AuthorityVerdict.Denied] `E-6001` (caller ignores silently).
     */
    fun admitReceiver(
        receiverOwnDeviceId: ByteArray,
        mlsSenderDeviceId: ByteArray,
        roster: RosterStateView,
        nowUnixSec: Long,
    ): AuthorityVerdict {
        if (!MessageDigest.isEqual(mlsSenderDeviceId, hostDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "MLS sender is not host")
        }
        val hostDev = roster.device(hostDeviceId)
            ?: return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "host not in roster")
        if (!roster.isActiveDevice(hostDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "host device not active")
        }
        if (!verifyHostSignature(hostDev.keystorePubSec1)) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "host signature invalid")
        }
        if (participantDeviceIds.size > mode.maxParticipants) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_PARTICIPANT_CAP, "participant cap exceeded")
        }
        for (pid in participantDeviceIds) {
            if (!roster.isActiveDevice(pid)) {
                return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "participant is not an active roster device")
            }
        }
        if (nowUnixSec >= admissionExpiryUnixSec || admissionExpiryUnixSec > nowUnixSec + 360L) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "call admission window expired or unbounded")
        }
        val selfAllowed = isAdmittedDevice(receiverOwnDeviceId) ||
            MessageDigest.isEqual(receiverOwnDeviceId, hostDeviceId)
        if (!selfAllowed) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "own device not invited to this session")
        }
        return AuthorityVerdict.Allowed
    }

    /** Algorithm J `CALL_SIGNAL` filter: sender must be listed AND explicit recipient must equal own device. */
    fun checkSignalDelivery(senderDeviceId: ByteArray, recipientDeviceId: ByteArray, ownDeviceId: ByteArray, nowUnixSec: Long): AuthorityVerdict {
        if (nowUnixSec >= admissionExpiryUnixSec) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "call session expired")
        }
        if (!isAdmittedDevice(senderDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "signal sender not in participant list")
        }
        if (!recipientDeviceId.contentEquals(ownDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.CALL_SESSION_NOT_ADMITTED, "signal recipient is not this device")
        }
        return AuthorityVerdict.Allowed
    }

    companion object {
        const val PROTOCOL_VERSION = 1L
        const val DEFAULT_CODEC_POLICY_ID = 1L
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8)

        fun createSigned(
            callSessionId: ByteArray,
            hostDeviceId: ByteArray,
            mode: CallMode,
            participantDeviceIds: List<ByteArray>,
            nowUnixSec: Long,
            ttlSec: Long = 300L,
            codecPolicyId: Long = DEFAULT_CODEC_POLICY_ID,
            signByHostKeystore: (ByteArray) -> ByteArray,
        ): CallSessionDescriptor {
            require(ttlSec in 1..300L) { "join window TTL must be <= 300 seconds" }
            val sorted = participantDeviceIds.sortedWith(UnsignedBytes.COMPARATOR)
            val unsigned = CallSessionDescriptor(
                callSessionId, hostDeviceId, mode, sorted, nowUnixSec + ttlSec, PROTOCOL_VERSION, codecPolicyId, ByteArray(64) { 1 },
            )
            val sig = signByHostKeystore(unsigned.signingBytes())
            require(P256.wellFormedLowS(sig)) { "host signer must produce low-S signature" }
            return CallSessionDescriptor(
                callSessionId, hostDeviceId, mode, sorted, nowUnixSec + ttlSec, PROTOCOL_VERSION, codecPolicyId, sig,
            )
        }

        fun decode(bytes: ByteArray): CallSessionDescriptor {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "CallSession CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                val exp = map.uint(6)
                if (exp > Long.MAX_VALUE.toULong()) throw IllegalArgumentException("expiry overflow")
                val pids = map.array(5).map { item ->
                    val b = (item as? CborValue.Bytes)?.value ?: throw IllegalArgumentException("pid bytes required")
                    if (b.size != 32) throw IllegalArgumentException("pid 32B required")
                    b
                }
                return CallSessionDescriptor(
                    callSessionId = map.bytesExact(2, 16),
                    hostDeviceId = map.bytesExact(3, 32),
                    mode = CallMode.fromWire(map.uintIn(4, 1u, 4u).toInt()),
                    participantDeviceIds = pids,
                    admissionExpiryUnixSec = exp.toLong(),
                    protocolVersion = map.uintIn(1, 1u, 1u).toLong(),
                    codecPolicyId = map.uintIn(7, 1u, 1u).toLong(),
                    hostSignature = map.bytesExact(8, 64),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid CallSession fields: ${e.message}", e)
            }
        }
    }
}

enum class CallSignalType(val wire: Int) {
    OFFER(1),
    ANSWER(2),
    ICE_CANDIDATE(3),
    ACCEPT(4),
    DECLINE(5),
    HANGUP(6),
    ;

    companion object {
        fun fromWire(value: Int): CallSignalType = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown call signal type $value")
    }
}

/** `CALL_SIGNAL` payload with explicit `recipientDeviceId` so peers never parse others' SDP (Algorithm J). */
data class CallSignalPayload(
    val callSessionId: ByteArray,
    val recipientDeviceId: ByteArray,
    val type: CallSignalType,
    val sdp: String?,
    val sdpType: String?,
    val candidateJson: String?,
    val reason: String?,
) {
    init {
        require(callSessionId.size == 16 && recipientDeviceId.size == 32) { "bad signal ids" }
        require((sdp?.toByteArray(Charsets.UTF_8)?.size ?: 0) <= MAX_SDP_BYTES) { "sdp too large" }
        require((candidateJson?.toByteArray(Charsets.UTF_8)?.size ?: 0) <= MAX_CANDIDATE_BYTES) { "candidate too large" }
        require((reason?.toByteArray(Charsets.UTF_8)?.size ?: 0) <= 256) { "reason too long" }
        when (type) {
            CallSignalType.OFFER, CallSignalType.ANSWER -> {
                require(!sdp.isNullOrBlank() && (sdpType == "offer" || sdpType == "answer")) { "SDP offer/answer requires sdp and matching sdpType" }
            }
            CallSignalType.ICE_CANDIDATE -> require(!candidateJson.isNullOrBlank()) { "ICE candidate requires candidateJson" }
            else -> Unit
        }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1)
            .put(2, callSessionId)
            .put(3, recipientDeviceId)
            .put(4, type.wire)
            .put(5, sdp?.let { CborValue.Text(it) } ?: CborValue.Null)
            .put(6, sdpType?.let { CborValue.Text(it) } ?: CborValue.Null)
            .put(7, candidateJson?.let { CborValue.Text(it) } ?: CborValue.Null)
            .put(8, reason?.let { CborValue.Text(it) } ?: CborValue.Null)
            .build(),
    )

    companion object {
        const val MAX_SDP_BYTES = 64 * 1024
        const val MAX_CANDIDATE_BYTES = 64 * 1024
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8)

        fun decode(bytes: ByteArray): CallSignalPayload {
            if (bytes.size > MAX_SDP_BYTES + MAX_CANDIDATE_BYTES + 1024) {
                throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "CallSignalPayload too large")
            }
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "CallSignal CBOR invalid", e)
            }
            map.requireFields(FIELDS)
            return try {
                CallSignalPayload(
                    callSessionId = map.bytesExact(2, 16),
                    recipientDeviceId = map.bytesExact(3, 32),
                    type = CallSignalType.fromWire(map.uintIn(4, 1u, 6u).toInt()),
                    sdp = map.nullableText(5, MAX_SDP_BYTES),
                    sdpType = map.nullableText(6, 16),
                    candidateJson = map.nullableText(7, MAX_CANDIDATE_BYTES),
                    reason = map.nullableText(8, 256),
                )
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid CallSignal fields: ${e.message}", e)
            }
        }
    }
}

/** DTLS-SRTP fingerprint binding (Algorithm J, E-6003). */
object DtlsFingerprints {
    private val LINE_REGEX = Regex("(?m)^a=fingerprint:sha-256\\s+([0-9A-Fa-f:]+)\\s*$")
    private val FP_REGEX = Regex("^([0-9A-F]{2}:){31}[0-9A-F]{2}$")

    fun extractSha256FromSdp(sdp: String): List<String> =
        LINE_REGEX.findAll(sdp).map { it.groupValues[1].uppercase() }.filter { FP_REGEX.matches(it) }.distinct().toList()

    fun normalize(fingerprint: String): String? {
        val upper = fingerprint.trim().uppercase()
        if (FP_REGEX.matches(upper)) return upper
        // Accept 64-char hex without colons as canonical display convenience, normalize to colon form.
        if (upper.matches(Regex("[0-9A-F]{64}"))) return upper.chunked(2).joinToString(":")
        return null
    }

    /** Constant-time comparison over canonical colon-separated uppercase form; false on malformed input. */
    fun fingerprintsMatch(expectedFromMls: String, actualInSdp: String): Boolean {
        val e = normalize(expectedFromMls) ?: return false
        val a = normalize(actualInSdp) ?: return false
        return MessageDigest.isEqual(e.toByteArray(Charsets.US_ASCII), a.toByteArray(Charsets.US_ASCII))
    }

    fun isFingerprintPresentInSdp(expectedFromMls: String, sdp: String): Boolean {
        val e = normalize(expectedFromMls) ?: return false
        return extractSha256FromSdp(sdp).any { fingerprintsMatch(e, it) }
    }
}
