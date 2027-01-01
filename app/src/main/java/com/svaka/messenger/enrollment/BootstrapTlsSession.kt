package com.svaka.messenger.enrollment

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.roster.BootstrapHello
import com.svaka.messenger.roster.BootstrapProof
import com.svaka.messenger.roster.BootstrapRecordFraming
import com.svaka.messenger.roster.BootstrapSequenceGuard
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.security.attestation.AttestationChallenge
import com.svaka.messenger.transport.SelfSignedTlsCertificate
import com.svaka.messenger.transport.StaticTlsKeyManager
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.array
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/** Canonical network/profile tuple packed by joiner inside bootstrap TLS (fields 1..5). */
data class JoinerNetworkTuple(
    val transportPubKey32: ByteArray,
    val pushEndpointUrl: String,
    val p256dhPub: ByteArray,
    val authSecret: ByteArray,
    val displayName: String,
) {
    init {
        require(transportPubKey32.size == 32) { "transportPubKey32 must be 32 bytes" }
        require(pushEndpointUrl.length <= 1024) { "push endpoint too long" }
        require(p256dhPub.size == 65 && authSecret.size == 16) { "p256dh must be 65B and auth 16B" }
        require(displayName.toByteArray(Charsets.UTF_8).size in 1..64) { "displayName length invalid" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, transportPubKey32)
            .put(2, pushEndpointUrl)
            .put(3, p256dhPub)
            .put(4, authSecret)
            .put(5, displayName)
            .build(),
    )

    companion object {
        fun decode(bytes: ByteArray): JoinerNetworkTuple {
            val map = decodeCanonicalMap(bytes)
            requireFieldsOf(map, setOf(1, 2, 3, 4, 5))
            val url = (map.get(2UL) as CborValue.Text).value
            val name = (map.get(5UL) as CborValue.Text).value
            return JoinerNetworkTuple(
                map.bytesExact(1, 32), url, map.bytesExact(3, 65), map.bytesExact(4, 16), name,
            )
        }

        private fun requireFieldsOf(map: com.svaka.messenger.wire.CborValue.Map, fields: Set<Int>) {
            if (map.entries.map { ((it.first as CborValue.UInt).value).toInt() }.toSet() != fields) {
                throw IllegalArgumentException("unexpected JoinerNetworkTuple fields")
            }
        }
    }
}

/** Bounded `JoinerEvidence` record sent inside pinned TLS after mutual PSK proof keys derived. */
data class JoinerEvidence(
    val attestationChainDer: List<ByteArray>,
    val joinerMlsIdentityPub: ByteArray,
    val pushTupleBytes: ByteArray,
    val proofJoiner: ByteArray,
) {
    init {
        require(attestationChainDer.size in 1..6) { "attestation chain must have 1..6 certs" }
        require(attestationChainDer.all { it.isNotEmpty() && it.size <= 16 * 1024 }) { "bad attestation cert size" }
        require(joinerMlsIdentityPub.isNotEmpty() && joinerMlsIdentityPub.size <= 1024) { "MLS identity pub too large" }
        require(pushTupleBytes.size <= 16 * 1024) { "push tuple too large" }
        require(proofJoiner.size == 32) { "proofJoiner must be 32 bytes" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, CborValue.Arr(attestationChainDer.map { CborValue.Bytes(it) }))
            .put(2, joinerMlsIdentityPub)
            .put(3, pushTupleBytes)
            .put(4, proofJoiner)
            .build(),
    )

    companion object {
        private val FIELDS = setOf(1, 2, 3, 4)

        fun decode(bytes: ByteArray): JoinerEvidence {
            val map = decodeCanonicalMap(bytes)
            map.requireFields(FIELDS)
            val certs = map.array(1).map { (it as CborValue.Bytes).value }
            return JoinerEvidence(certs, map.bytes(2), map.bytes(3), map.bytesExact(4, 32))
        }
    }
}

/** Outcome of completing the human SAS decision phase (one atomic DB commit on match only). */
sealed interface SasCompletionOutcome {
    data class Committed(val inviteState: InviteState) : SasCompletionOutcome

    data class Burned(val code: ErrorCode, val inviteState: InviteState = InviteState.BURNED) : SasCompletionOutcome

    data class Rejected(val code: ErrorCode, val inviteState: InviteState, val detail: String = "") : SasCompletionOutcome
}

/**
 * Open post-handshake session paused before human SAS decision. Holds the TLS socket open with
 * sequence-numbered records (`BootstrapRecordFraming`) so neither side can replay a decision frame.
 */
class PendingBootstrapSession internal constructor(
    val isServer: Boolean,
    val qrInvite: QrInvite,
    val sasWords: List<String>,
    val transcriptHash: ByteArray,
    val hello: BootstrapHello,
    val evidence: JoinerEvidence?,
    val attestationSecurityLevel: Int,
    private val socket: SSLSocket,
    private val input: InputStream,
    private val output: OutputStream,
    private val sendSeq: java.util.concurrent.atomic.AtomicLong,
    private val recvGuard: BootstrapSequenceGuard,
    private val nowUnixSec: () -> Long,
    private val serverHooks: ServerHooks?,
    private val clientWordList: List<String>?,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)

    interface ServerHooks {
        fun commitVerifiedEnrollment(session: PendingBootstrapSession): Result<Unit>

        fun onNonceBurned(inviteId: ByteArray, nextState: InviteState, reasonCode: ErrorCode)
    }

    private fun sendFrame(bytes: ByteArray) {
        val seq = sendSeq.getAndIncrement()
        socket.soTimeout = 10_000
        val framed = BootstrapRecordFraming.encode(seq, bytes)
        val out = DataOutputStream(output)
        out.writeInt(framed.size)
        out.write(framed)
        out.flush()
    }

    private fun recvFrame(): ByteArray {
        val inputData = DataInputStream(input)
        val len = inputData.readInt()
        if (len <= 8 || len > BootstrapRecordFraming.MAX_RECORD_BYTES + 8) {
            throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "bootstrap record frame length out of bounds")
        }
        val framed = ByteArray(len).also { buf ->
            var off = 0
            while (off < len) {
                val n = input.read(buf, off, len - off)
                if (n < 0) throw ProtocolException(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, "EOF reading bootstrap record")
                off += n
            }
        }
        val seq = BootstrapRecordFraming.decodeSequence(framed)
        recvGuard.accept(seq)
        return BootstrapRecordFraming.payload(framed)
    }

    /**
     * Client (joiner) sends its SAS decision; server applies commit/burn and responds.
     * Both sides block briefly; callers run client/server on separate threads (or coroutine IO).
     */
    fun completeSasDecision(matched: Boolean): SasCompletionOutcome {
        if (!isServer) return completeClientDecision(matched)
        return completeServerDecision()
    }

    private fun completeClientDecision(matched: Boolean): SasCompletionOutcome {
        try {
            val decision = CanonicalCbor.encode(CborMapBuilder().put(1, if (matched) 1L else 0L).build())
            sendFrame(decision)
            val responseBytes = recvFrame()
            val map = decodeCanonicalMap(responseBytes)
            val ok = map.uintIn(1, 0u, 1u) == 1UL
            val errCode = map.uint(2).toInt()
            return if (ok) {
                SasCompletionOutcome.Committed(InviteState.CONSUMED)
            } else {
                val error = ErrorCode.entries.firstOrNull { it.numeric == errCode } ?: ErrorCode.SAS_MISMATCH_OR_CANCELLED
                SasCompletionOutcome.Burned(error, InviteState.BURNED)
            }
        } catch (e: Exception) {
            return SasCompletionOutcome.Rejected(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, InviteState.BURNED, detail = "${e.javaClass.simpleName}: ${e.message}")
        } finally {
            close()
        }
    }

    private fun completeServerDecision(): SasCompletionOutcome {
        val hooks = serverHooks ?: throw IllegalStateException("server hooks missing")
        try {
            val decisionBytes = recvFrame()
            val map = decodeCanonicalMap(decisionBytes)
            val matched = map.uintIn(1, 0u, 1u) == 1UL
            if (!matched) {
                hooks.onNonceBurned(qrInvite.inviteId, InviteState.BURNED, ErrorCode.SAS_MISMATCH_OR_CANCELLED)
                sendFrame(CanonicalCbor.encode(CborMapBuilder().put(1, 0).put(2, ErrorCode.SAS_MISMATCH_OR_CANCELLED.numeric.toLong()).build()))
                return SasCompletionOutcome.Burned(ErrorCode.SAS_MISMATCH_OR_CANCELLED)
            }
            val commitResult = try {
                hooks.commitVerifiedEnrollment(this)
            } catch (e: Exception) {
                Result.failure<Unit>(e)
            }
            return if (commitResult.isSuccess) {
                sendFrame(CanonicalCbor.encode(CborMapBuilder().put(1, 1).put(2, 0L).build()))
                SasCompletionOutcome.Committed(InviteState.CONSUMED)
            } else {
                // Commit failure after SAS must never leave an active partially used nonce usable: burn it.
                hooks.onNonceBurned(qrInvite.inviteId, InviteState.BURNED, ErrorCode.STORAGE_TX_ABORTED)
                sendFrame(CanonicalCbor.encode(CborMapBuilder().put(1, 0).put(2, ErrorCode.STORAGE_TX_ABORTED.numeric.toLong()).build()))
                SasCompletionOutcome.Burned(ErrorCode.STORAGE_TX_ABORTED)
            }
        } catch (e: Exception) {
            // Peer disconnected / cancelled during SAS before any commit — burn nonce so a half-used
            // invite cannot be reused for a different joiner.
            runCatching { serverHooks?.onNonceBurned(qrInvite.inviteId, InviteState.BURNED, ErrorCode.SAS_MISMATCH_OR_CANCELLED) }
            return SasCompletionOutcome.Burned(ErrorCode.SAS_MISMATCH_OR_CANCELLED)
        } finally {
            close()
        }
    }

    /**
     * Immediate one-sided cancel/Back from SAS: burns local nonce via DB hook on server and closes
     * socket immediately without waiting on peer. Peer sees EOF and burns its own copy too.
     */
    fun cancelLocallyAndBurn(): SasCompletionOutcome {
        if (isServer) {
            runCatching { serverHooks?.onNonceBurned(qrInvite.inviteId, InviteState.BURNED, ErrorCode.SAS_MISMATCH_OR_CANCELLED) }
        }
        // Shut down both directions first so the peer observes EOF promptly and this call never waits
        // for a TLS close-notify handshake that the peer may not be reading right now.
        runCatching { socket.shutdownInput() }
        runCatching { socket.shutdownOutput() }
        close()
        return SasCompletionOutcome.Burned(ErrorCode.SAS_MISMATCH_OR_CANCELLED)
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            runCatching { socket.shutdownInput() }
            runCatching { socket.shutdownOutput() }
            runCatching { socket.close() }
        }
    }

    companion object {
        internal const val STATUS_PROOF_OK = 1L
        internal const val STATUS_HMAC_BURNED = 3L
        internal const val STATUS_ATTESTATION_REJECTED = 4L
    }
}

/**
 * Admin-side TLS 1.3 bootstrap listener pinned to [QrInvite.bootstrapTlsPubKeySec1]. Accepts one
 * enrollment handshake per `acceptSession` call (UI shows one QR → one joiner at a time).
 */
class BootstrapServerSession(
    private val qrInvite: QrInvite,
    private val exactQrBytes: ByteArray,
    private val tlsKeyPair: java.security.KeyPair,
    private val tlsCert: X509Certificate,
    private val wordList: List<String>,
    private val nowUnixSec: () -> Long,
    private val isInviteActive: (ByteArray) -> Boolean,
    private val bindJoinerKey: (ByteArray, ByteArray) -> Boolean,
    private val verifyAttestation: (chainDer: List<ByteArray>, expectedPubSec1: ByteArray, challenge: ByteArray) -> Int,
    private val onNonceBurned: (inviteId: ByteArray, nextState: InviteState, reasonCode: ErrorCode) -> Unit,
    private val commitEnrollment: (session: PendingBootstrapSession) -> Result<Unit>,
    private val bindHost: String = "0.0.0.0",
) {
    private var serverSocket: SSLServerSocket? = null

    fun startListening(port: Int = 0): Int {
        check(serverSocket == null) { "already listening" }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(arrayOf(StaticTlsKeyManager(tlsKeyPair, tlsCert)), null, null)
        val ss = ctx.serverSocketFactory.createServerSocket(port, 4, java.net.InetAddress.getByName(bindHost)) as SSLServerSocket
        ss.enabledProtocols = arrayOf("TLSv1.3")
        serverSocket = ss
        return ss.localPort
    }

    fun boundPort(): Int = serverSocket?.localPort ?: 0

    fun stopListening() {
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    /**
     * Accepts and runs frames 1–4 up to the human SAS step. Returns [PendingBootstrapSession]
     * (socket kept open) or throws [ProtocolException] after burning/rejecting as specified.
     */
    fun acceptUntilSas(): PendingBootstrapSession {
        val ss = serverSocket ?: throw IllegalStateException("server not listening")
        val socket = ss.accept() as SSLSocket
        socket.enabledProtocols = arrayOf("TLSv1.3")
        socket.soTimeout = 15_000
        try {
            socket.startHandshake()
            val input = socket.inputStream
            val output = socket.getOutputStream()
            val sendSeq = java.util.concurrent.atomic.AtomicLong(1L)
            val recvGuard = BootstrapSequenceGuard()

            fun sendFrame(b: ByteArray) {
                val framed = BootstrapRecordFraming.encode(sendSeq.getAndIncrement(), b)
                val dos = DataOutputStream(output)
                dos.writeInt(framed.size)
                dos.write(framed)
                dos.flush()
            }

            fun recvFrame(): ByteArray {
                val len = DataInputStream(input).readInt()
                if (len <= 8 || len > BootstrapRecordFraming.MAX_RECORD_BYTES + 8) throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "bad frame size")
                val framed = ByteArray(len)
                var off = 0
                while (off < len) {
                    val n = input.read(framed, off, len - off)
                    if (n < 0) throw ProtocolException(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, "EOF on bootstrap socket")
                    off += n
                }
                recvGuard.accept(BootstrapRecordFraming.decodeSequence(framed))
                return BootstrapRecordFraming.payload(framed)
            }

            // seq 1: BootstrapHello
            val helloBytes = recvFrame()
            val hello = BootstrapHello.decodeAndVerify(helloBytes, qrInvite.inviteId)
            if (!isInviteActive(qrInvite.inviteId)) {
                throw ProtocolException(ErrorCode.INVITE_ALREADY_USED, "invite nonce no longer ACTIVE")
            }
            if (nowUnixSec() > qrInvite.expiryUnixSec) {
                onNonceBurned(qrInvite.inviteId, InviteState.EXPIRED, ErrorCode.INVITE_EXPIRED)
                throw ProtocolException(ErrorCode.INVITE_EXPIRED, "invite expired at bootstrap")
            }
            // Bind nonce to one joiner key only (schema `bound_joiner_pubkey` invariant).
            if (!bindJoinerKey(qrInvite.inviteId, hello.joinerKeystorePubSec1)) {
                throw ProtocolException(ErrorCode.INVITE_ALREADY_USED, "nonce already bound to a different joiner key")
            }

            // seq 2: adminServerNonce (32B random inside TLS)
            val adminServerNonce = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
            sendFrame(adminServerNonce)

            val transcriptHash = BootstrapProof.transcriptHash(
                exactQrInviteBytes = exactQrBytes,
                exactServerCertDer = tlsCert.encoded,
                adminServerNonce = adminServerNonce,
                helloWithoutSignatureBytes = hello.withoutSignatureBytes(),
            )

            // seq 3: JoinerEvidence (contains proofJoiner)
            val evidence = JoinerEvidence.decode(recvFrame())
            if (!BootstrapProof.verifyJoinerProof(qrInvite.inviteId, qrInvite.inviteSecret, transcriptHash, evidence.proofJoiner)) {
                // Spec: HMAC mismatch burns nonce IMMEDIATELY and closes socket.
                onNonceBurned(qrInvite.inviteId, InviteState.BURNED, ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED)
                sendFrame(CanonicalCbor.encode(CborMapBuilder().put(1, PendingBootstrapSession.STATUS_HMAC_BURNED).build()))
                throw ProtocolException(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, "joiner HMAC proof mismatch — nonce burned")
            }

            val securityLevel = verifyAttestation(
                evidence.attestationChainDer,
                hello.joinerKeystorePubSec1,
                AttestationChallenge.derive(qrInvite.inviteId, hello.joinClientNonce),
            )
            if (securityLevel <= 0) {
                val proofAdmin = BootstrapProof.adminProof(qrInvite.inviteId, qrInvite.inviteSecret, transcriptHash)
                sendFrame(
                    CanonicalCbor.encode(
                        CborMapBuilder().put(1, PendingBootstrapSession.STATUS_ATTESTATION_REJECTED).put(2, proofAdmin).build(),
                    ),
                )
                throw ProtocolException(ErrorCode.ATTESTATION_CHAIN_UNTRUSTED, "attestation failed policy on admin")
            }

            val proofAdmin = BootstrapProof.adminProof(qrInvite.inviteId, qrInvite.inviteSecret, transcriptHash)
            sendFrame(
                CanonicalCbor.encode(
                    CborMapBuilder().put(1, PendingBootstrapSession.STATUS_PROOF_OK).put(2, proofAdmin).build(),
                ),
            )

            val words = SasDerivation.deriveWords(wordList, transcriptHash, hello.joinerKeystorePubSec1, evidence.joinerMlsIdentityPub)
            val hooks = object : PendingBootstrapSession.ServerHooks {
                override fun commitVerifiedEnrollment(session: PendingBootstrapSession): Result<Unit> = commitEnrollment(session)

                override fun onNonceBurned(inviteId: ByteArray, nextState: InviteState, reasonCode: ErrorCode) =
                    this@BootstrapServerSession.onNonceBurned(inviteId, nextState, reasonCode)
            }
            return PendingBootstrapSession(
                isServer = true, qrInvite = qrInvite, sasWords = words, transcriptHash = transcriptHash,
                hello = hello, evidence = evidence, attestationSecurityLevel = securityLevel, socket = socket, input = input, output = output,
                sendSeq = java.util.concurrent.atomic.AtomicLong(sendSeq.get()), recvGuard = recvGuard,
                nowUnixSec = nowUnixSec, serverHooks = hooks, clientWordList = null,
            )
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }
}

/**
 * Joiner-side bootstrap client. Pins the TLS server public key (compressed SEC1 point must equal
 * `bootstrapTlsPubKeySec1` in QR) BEFORE sending PoP or PSK proof, verifies server proof and derives
 * identical 6 SAS words.
 */
class BootstrapClient(
    private val exactQrBytes: ByteArray,
    private val joinerKeystorePubSec1: ByteArray,
    private val mlsIdentityPub: ByteArray,
    private val attestationChainDer: List<ByteArray>,
    private val pushTupleBytes: ByteArray,
    private val wordList: List<String>,
    private val signPoPDigest: (ByteArray) -> ByteArray,
    private val nowUnixSec: () -> Long = { System.currentTimeMillis() / 1000L },
    private val joinClientNonceOverride: ByteArray? = null,
) {
    init {
        joinClientNonceOverride?.let { require(it.size == 32) { "joinClientNonce must be 32 bytes" } }
    }

    fun connectUntilSas(host: String, port: Int, timeoutMs: Int = 10_000): PendingBootstrapSession {
        val qr = QrInvite.decodeAndVerify(
            exactQrBytes,
            expectedGenesisHash = qrGenesisHash(exactQrBytes),
            nowUnixSec = nowUnixSec(),
        )
        val tlsCtx = SSLContext.getInstance("TLS")
        tlsCtx.init(null, arrayOf(BootstrapTlsPinTrustManager(qr.bootstrapTlsPubKeySec1)), null)
        val socket = tlsCtx.socketFactory.createSocket() as SSLSocket
        socket.enabledProtocols = arrayOf("TLSv1.3")
        socket.soTimeout = timeoutMs
        try {
            socket.connect(java.net.InetSocketAddress(host, port), timeoutMs)
            socket.startHandshake()
            val serverCert = socket.session.peerCertificates[0] as X509Certificate
            val input = socket.inputStream
            val output = socket.getOutputStream()
            val sendSeq = java.util.concurrent.atomic.AtomicLong(1L)
            val recvGuard = BootstrapSequenceGuard()

            fun sendFrame(b: ByteArray) {
                val framed = BootstrapRecordFraming.encode(sendSeq.getAndIncrement(), b)
                val dos = DataOutputStream(output)
                dos.writeInt(framed.size)
                dos.write(framed)
                dos.flush()
            }

            fun recvFrame(): ByteArray {
                val len = DataInputStream(input).readInt()
                if (len <= 8 || len > BootstrapRecordFraming.MAX_RECORD_BYTES + 8) throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "bad server frame size")
                val framed = ByteArray(len)
                var off = 0
                while (off < len) {
                    val n = input.read(framed, off, len - off)
                    if (n < 0) throw ProtocolException(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, "server closed during bootstrap")
                    off += n
                }
                recvGuard.accept(BootstrapRecordFraming.decodeSequence(framed))
                return BootstrapRecordFraming.payload(framed)
            }

            // Build and sign Hello PoP over SHA-256(DEVICE_POP || inviteId || joinClientNonce || pub).
            val joinClientNonce = joinClientNonceOverride?.copyOf() ?: ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
            val hello = BootstrapHello.create(
                inviteId = qr.inviteId, joinClientNonce = joinClientNonce,
                joinerKeystorePubSec1 = joinerKeystorePubSec1,
                signDigest = signPoPDigest,
            )
            sendFrame(hello.encode())

            // seq 2: server nonce (32B)
            val adminServerNonce = recvFrame()
            require(adminServerNonce.size == 32) { "adminServerNonce must be 32B" }

            val transcriptHash = BootstrapProof.transcriptHash(
                exactQrInviteBytes = exactQrBytes,
                exactServerCertDer = serverCert.encoded,
                adminServerNonce = adminServerNonce,
                helloWithoutSignatureBytes = hello.withoutSignatureBytes(),
            )
            val proofJoiner = BootstrapProof.joinerProof(qr.inviteId, qr.inviteSecret, transcriptHash)
            val evidence = JoinerEvidence(attestationChainDer, mlsIdentityPub, pushTupleBytes, proofJoiner)
            sendFrame(evidence.encode())

            // seq 4: status + proofAdmin
            val statusMap = decodeCanonicalMap(recvFrame())
            val status = statusMap.uint(1).toLong()
            if (status == PendingBootstrapSession.STATUS_HMAC_BURNED) {
                runCatching { socket.close() }
                throw ProtocolException(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, "invite nonce burned by admin on HMAC mismatch")
            }
            val proofAdmin = statusMap.bytes(2)
            val expectedAdmin = BootstrapProof.adminProof(qr.inviteId, qr.inviteSecret, transcriptHash)
            if (!MessageDigest.isEqual(expectedAdmin, proofAdmin)) {
                // Never trust server that cannot prove PSK knowledge — treat as invalid channel.
                runCatching { socket.close() }
                throw ProtocolException(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, "server admin proof invalid")
            }
            if (status != PendingBootstrapSession.STATUS_PROOF_OK) {
                runCatching { socket.close() }
                throw ProtocolException(
                    if (status == PendingBootstrapSession.STATUS_ATTESTATION_REJECTED) ErrorCode.ATTESTATION_CHAIN_UNTRUSTED else ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED,
                    "server rejected bootstrap (status=$status)",
                )
            }

            val words = SasDerivation.deriveWords(wordList, transcriptHash, joinerKeystorePubSec1, mlsIdentityPub)
            socket.soTimeout = 15_000
            return PendingBootstrapSession(
                isServer = false, qrInvite = qr, sasWords = words, transcriptHash = transcriptHash,
                hello = hello, evidence = null, attestationSecurityLevel = 0, socket = socket, input = input, output = output,
                sendSeq = sendSeq, recvGuard = recvGuard, nowUnixSec = nowUnixSec, serverHooks = null,
                clientWordList = wordList,
            )
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }

    private fun qrGenesisHash(qrBytes: ByteArray): ByteArray =
        decodeCanonicalMap(qrBytes).bytes(3)

    private class BootstrapTlsPinTrustManager(private val expectedCompressedSec1: ByteArray) : X509TrustManager {
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            if (chain.isNullOrEmpty()) throw CertificateException("empty server certificate chain")
            val leaf = chain[0]
            leaf.checkValidity()
            val ecPub = leaf.publicKey as? java.security.interfaces.ECPublicKey
                ?: throw CertificateException("bootstrap TLS cert is not EC P-256")
            val compressed = P256.encode(ecPub).compressed
            if (!MessageDigest.isEqual(compressed, expectedCompressedSec1)) {
                throw CertificateException("E-4002 bootstrap TLS SPKI pin mismatch (EC point != bootstrapTlsPubKeySec1)")
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    companion object {
        fun buildSelfSignedBootstrapTlsCert(tlsKeyPair: java.security.KeyPair): X509Certificate =
            SelfSignedTlsCertificate.create(tlsKeyPair, "svaka-bootstrap-tls", validityDays = 1)
    }
}
