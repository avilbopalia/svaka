package com.svaka.messenger.transport

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyPair
import java.security.MessageDigest
import java.security.Principal
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import kotlin.concurrent.thread

class LanPeerSession(
    private val socket: SSLSocket,
    override val remoteDeviceId: ByteArray,
    private val maxFrameBytes: Int,
    onClosed: (LanPeerSession) -> Unit = {},
) : PeerSession {
    private val writeLock = Any()
    private val closed = AtomicBoolean(false)
    private val onClosedCb = onClosed

    override suspend fun sendFrame(frameBytes: ByteArray): Result<Unit> =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { sendFrameBlocking(frameBytes) }

    fun sendFrameBlocking(frameBytes: ByteArray): Result<Unit> {
        if (closed.get() || socket.isClosed) return Result.failure(ProtocolException(ErrorCode.PEER_UNREACHABLE, "session closed"))
        if (frameBytes.isEmpty() || frameBytes.size > maxFrameBytes) {
            return Result.failure(ProtocolException(ErrorCode.FRAME_TOO_LARGE, "frame exceeds maxFrameBytes"))
        }
        return try {
            synchronized(writeLock) {
                writeFrameRaw(socket.getOutputStream(), frameBytes)
            }
            Result.success(Unit)
        } catch (e: IOException) {
            closeBlocking()
            Result.failure(ProtocolException(ErrorCode.PEER_UNREACHABLE, "peer socket write failed", e))
        }
    }

    override suspend fun close(): Unit = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { closeBlocking() }

    fun closeBlocking() {
        if (closed.compareAndSet(false, true)) {
            try {
                socket.close()
            } catch (_: Exception) {
            }
            onClosedCb(this)
        }
    }

    companion object {
        internal fun writeFrameRaw(out: OutputStream, frame: ByteArray) {
            val len = frame.size
            out.write(byteArrayOf(((len ushr 24) and 0xff).toByte(), ((len ushr 16) and 0xff).toByte(), ((len ushr 8) and 0xff).toByte(), (len and 0xff).toByte()))
            out.write(frame)
            out.flush()
        }

        internal fun readFrameRaw(input: InputStream, maxBytes: Int): ByteArray {
            val hdr = readExact(input, 4)
            val len = ((hdr[0].toInt() and 0xff) shl 24) or ((hdr[1].toInt() and 0xff) shl 16) or
                ((hdr[2].toInt() and 0xff) shl 8) or (hdr[3].toInt() and 0xff)
            if (len <= 0 || len > maxBytes) throw IOException("invalid frame length $len (max $maxBytes)")
            return readExact(input, len)
        }

        private fun readExact(input: InputStream, n: Int): ByteArray {
            val buf = ByteArray(n)
            var off = 0
            while (off < n) {
                val r = input.read(buf, off, n - off)
                if (r < 0) throw EOFException("EOF after $off of $n bytes")
                off += r
            }
            return buf
        }
    }
}

internal class StaticTlsKeyManager(
    private val keyPair: KeyPair,
    private val cert: X509Certificate,
) : X509ExtendedKeyManager() {
    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null

    override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? = null

    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> = arrayOf(ALIAS)

    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = ALIAS

    override fun getCertificateChain(alias: String?): Array<X509Certificate>? = if (alias == ALIAS) arrayOf(cert) else null

    override fun getPrivateKey(alias: String?): java.security.PrivateKey? = if (alias == ALIAS) keyPair.private else null

    private companion object {
        const val ALIAS = "svaka-tls-ec"
    }
}

/**
 * LAN / hotspot TLS 1.3 peer transport with:
 * - TLSv1.3 only (`SSLSocket.enabledProtocols = ["TLSv1.3"]`), exact SPKI SHA-256 pin verification
 *   (`PinnedSpkiTrustManager`, E-4002 on mismatch);
 * - post-handshake mutual proof using roster cross-certified Ed25519 transport keys bound to
 *   nonces + direction byte (`DomainTags.TRANSPORT_SESSION_PROOF`) — self-asserted keys rejected;
 * - length-prefixed frames capped at [maxFrameBytes] checked BEFORE allocation; oversized frames
 *   drop the connection without allocating (`E-1002` policy).
 */
class LanTlsTransport(
    private val localDeviceId: ByteArray,
    private val tlsKeyPair: KeyPair,
    private val tlsCert: X509Certificate,
    private val transportSeed32: ByteArray,
    private val rosterTransportPub: (ByteArray) -> ByteArray?,
    private val bindHost: String = "0.0.0.0",
    private val maxFrameBytes: Int = DEFAULT_MAX_FRAME_BYTES,
    private val handshakeTimeoutMs: Int = 5_000,
    private val idleTimeoutMs: Int = 15_000,
    private val random: SecureRandom = SecureRandom(),
) : PeerTransport {
    init {
        require(localDeviceId.size == 32) { "localDeviceId must be 32B" }
        require(transportSeed32.size == 32) { "transportSeed32 must be 32B" }
        require(maxFrameBytes in 256..4 * 1024 * 1024) { "maxFrameBytes out of bounds" }
    }

    override val transportType: TransportType get() = TransportType.LAN_TLS

    private val serverClosed = AtomicBoolean(false)
    private var serverSocket: SSLServerSocket? = null
    private val sessions = ConcurrentHashMap.newKeySet<LanPeerSession>()
    private val rawSockets = ConcurrentHashMap.newKeySet<SSLSocket>()
    private val sessionListeners = CopyOnWriteArrayList<(LanPeerSession) -> Unit>()

    /** Registers a listener called for every inbound authenticated peer session (to send replies). */
    fun addSessionListener(listener: (LanPeerSession) -> Unit) {
        sessionListeners.add(listener)
    }

    fun startServerBlocking(onFrame: (VerifiedPeerFrame) -> Unit, requestedPort: Int = 0): Int {
        check(serverSocket == null) { "server already started" }
        serverClosed.set(false)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(arrayOf(StaticTlsKeyManager(tlsKeyPair, tlsCert)), null, random)
        val ss = ctx.serverSocketFactory.createServerSocket(requestedPort, 32, java.net.InetAddress.getByName(bindHost)) as SSLServerSocket
        ss.useClientMode = false
        ss.enabledProtocols = arrayOf("TLSv1.3")
        serverSocket = ss
        thread(name = "svaka-lan-accept", isDaemon = true) {
            while (!serverClosed.get() && !ss.isClosed) {
                try {
                    val client = ss.accept() as SSLSocket
                    rawSockets.add(client)
                    handshakeExecutor.execute {
                        handleInboundSocket(client, onFrame)
                    }
                } catch (_: Exception) {
                    if (serverClosed.get()) break
                    // Transient accept failure: keep listening while server socket is open.
                }
            }
        }
        return ss.localPort
    }

    /** Stops the inbound accept loop and closes all active sockets/sessions. */
    private val handshakeExecutor = java.util.concurrent.Executors.newFixedThreadPool(8)

    fun stopServer() {
        serverClosed.set(true)
        runCatching { serverSocket?.close() }
        rawSockets.forEach { runCatching { it.close() } }
        sessions.forEach { runCatching { it.closeBlocking() } }
        rawSockets.clear()
        sessions.clear()
        serverSocket = null
        handshakeExecutor.shutdownNow()
    }

    /** Closes authenticated sessions for a revoked device so inbound frames stop being processed. */
    fun closeSessionsForDevice(deviceId: ByteArray) {
        sessions.filter { it.remoteDeviceId.contentEquals(deviceId) }.forEach { runCatching { it.closeBlocking() } }
        sessions.removeAll { it.remoteDeviceId.contentEquals(deviceId) }
    }

    override suspend fun startListening(onFrame: suspend (VerifiedPeerFrame) -> Unit): Result<Unit> =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                startServerBlocking({ frame -> kotlinx.coroutines.runBlocking { onFrame(frame) } })
                Unit
            }
        }

    private fun handleInboundSocket(socket: SSLSocket, onFrame: (VerifiedPeerFrame) -> Unit) {
        var session: LanPeerSession? = null
        try {
            socket.useClientMode = false
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.soTimeout = handshakeTimeoutMs
            socket.startHandshake()
            val input = socket.inputStream
            val out = socket.getOutputStream()

            // Challenge first: the server nonce must be covered by the client proof to
            // prevent replay of a captured AUTH_INIT across connections.
            val serverNonce = ByteArray(32).also { random.nextBytes(it) }
            LanPeerSession.writeFrameRaw(out, byteArrayOf(TYPE_AUTH_CHALLENGE.toByte()) + serverNonce)

            val init = LanPeerSession.readFrameRaw(input, AUTH_FRAME_BYTES)
            require(init.size == AUTH_FRAME_SIZE && init[0] == TYPE_AUTH_INIT.toByte()) { "bad auth init" }
            val clientDev = init.copyOfRange(1, 33)
            val clientNonce = init.copyOfRange(33, 65)
            val sigC = init.copyOfRange(65, 129)
            val expectedPub = rosterTransportPub(clientDev)
                ?: throw IOException("origin device not in roster")
            val digestIn = DomainTags.TRANSPORT_SESSION_PROOF + byteArrayOf(TYPE_AUTH_INIT.toByte()) + clientDev + clientNonce + serverNonce
            if (!Ed25519Transport.verify(expectedPub, digestIn, sigC)) {
                throw IOException("client transport proof invalid")
            }

            val sDigest = DomainTags.TRANSPORT_SESSION_PROOF + byteArrayOf(TYPE_AUTH_ACCEPT.toByte()) +
                localDeviceId + clientNonce + serverNonce
            val sigS = Ed25519Transport.sign(transportSeed32, sDigest)
            val acceptMsg = byteArrayOf(TYPE_AUTH_ACCEPT.toByte()) + localDeviceId + serverNonce + sigS
            LanPeerSession.writeFrameRaw(out, acceptMsg)

            socket.soTimeout = idleTimeoutMs
            val s = LanPeerSession(socket, clientDev.copyOf(), maxFrameBytes) { closed -> sessions.remove(closed) }
            session = s
            sessions.add(s)
            for (l in sessionListeners) runCatching { l(s) }

            while (!serverClosed.get() && !socket.isClosed) {
                try {
                    if (rosterTransportPub(clientDev) == null) break
                    val frame = LanPeerSession.readFrameRaw(input, maxFrameBytes)
                    onFrame(VerifiedPeerFrame(clientDev.copyOf(), frame))
                } catch (e: SocketTimeoutException) {
                    continue // idle poll: low-cost timeout keeps socket responsive to closeAll
                } catch (e: IOException) {
                    break // malformed/oversized frame or EOF -> drop connection
                }
            }
        } catch (_: Exception) {
            // Handshake/proof failures close silently — never crash accept loop.
        } finally {
            rawSockets.remove(socket)
            session?.closeBlocking() ?: runCatching { socket.close() }
        }
    }

    fun connectBlocking(peer: DeviceDescriptor, timeoutMs: Long, onFrame: (VerifiedPeerFrame) -> Unit = {}): LanPeerSession {
        require(timeoutMs in 200..60_000) { "timeoutMs out of range" }
        // Cross-check descriptor's transport key against roster cross-cert binding.
        val rosterPub = rosterTransportPub(peer.deviceId)
            ?: throw ProtocolException(ErrorCode.PEER_CERT_PIN_MISMATCH, "peer not in roster")
        if (!MessageDigest.isEqual(rosterPub, peer.transportPublicKey32)) {
            throw ProtocolException(ErrorCode.PEER_CERT_PIN_MISMATCH, "descriptor transport key != roster cross-cert")
        }
        val tlsCtx = SSLContext.getInstance("TLS")
        tlsCtx.init(null, arrayOf(PinnedSpkiTrustManager(peer.tlsSpkiSha256)), random)
        val socket = tlsCtx.socketFactory.createSocket() as SSLSocket
        rawSockets.add(socket)
        try {
            socket.useClientMode = true
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.soTimeout = timeoutMs.toInt()
            socket.connect(InetSocketAddress(peer.host, peer.port), timeoutMs.toInt())
            socket.startHandshake()
        } catch (e: SSLHandshakeException) {
            rawSockets.remove(socket)
            runCatching { socket.close() }
            throw ProtocolException(ErrorCode.PEER_CERT_PIN_MISMATCH, "TLS SPKI pin / handshake failed", e)
        } catch (e: Exception) {
            rawSockets.remove(socket)
            runCatching { socket.close() }
            throw ProtocolException(ErrorCode.PEER_UNREACHABLE, "TLS connect failed: ${e.javaClass.simpleName}", e)
        }

        try {
            val serverChallenge = LanPeerSession.readFrameRaw(socket.inputStream, AUTH_FRAME_BYTES)
            require(serverChallenge.size == AUTH_CHALLENGE_SIZE && serverChallenge[0] == TYPE_AUTH_CHALLENGE.toByte()) {
                "bad auth challenge"
            }
            val serverNonce = serverChallenge.copyOfRange(1, AUTH_CHALLENGE_SIZE)
            val clientNonce = ByteArray(32).also { random.nextBytes(it) }
            val cDigest = DomainTags.TRANSPORT_SESSION_PROOF + byteArrayOf(TYPE_AUTH_INIT.toByte()) +
                localDeviceId + clientNonce + serverNonce
            val sigC = Ed25519Transport.sign(transportSeed32, cDigest)
            LanPeerSession.writeFrameRaw(socket.getOutputStream(), byteArrayOf(TYPE_AUTH_INIT.toByte()) + localDeviceId + clientNonce + sigC)

            val accept = LanPeerSession.readFrameRaw(socket.inputStream, AUTH_FRAME_BYTES)
            require(accept.size == AUTH_FRAME_SIZE && accept[0] == TYPE_AUTH_ACCEPT.toByte()) { "bad auth accept" }
            val serverDev = accept.copyOfRange(1, 33)
            val acceptServerNonce = accept.copyOfRange(33, 65)
            require(MessageDigest.isEqual(serverNonce, acceptServerNonce)) { "server nonce mismatch" }
            val sigS = accept.copyOfRange(65, 129)
            if (!MessageDigest.isEqual(serverDev, peer.deviceId)) throw IOException("auth serverDeviceId mismatch")
            val sDigest = DomainTags.TRANSPORT_SESSION_PROOF + byteArrayOf(TYPE_AUTH_ACCEPT.toByte()) +
                serverDev + clientNonce + acceptServerNonce
            if (!Ed25519Transport.verify(rosterPub, sDigest, sigS)) throw IOException("server transport proof invalid")

            socket.soTimeout = idleTimeoutMs
            val s = LanPeerSession(socket, peer.deviceId.copyOf(), maxFrameBytes) { closed ->
                sessions.remove(closed)
                rawSockets.remove(socket)
            }
            sessions.add(s)
            thread(name = "svaka-lan-client-reader", isDaemon = true) {
                try {
                    while (!socket.isClosed && !serverClosed.get()) {
                        try {
                            val frame = LanPeerSession.readFrameRaw(socket.inputStream, maxFrameBytes)
                            onFrame(VerifiedPeerFrame(peer.deviceId, frame))
                        } catch (e: SocketTimeoutException) {
                            continue
                        } catch (e: IOException) {
                            break
                        }
                    }
                } finally {
                    s.closeBlocking()
                }
            }
            return s
        } catch (e: ProtocolException) {
            rawSockets.remove(socket)
            runCatching { socket.close() }
            throw e
        } catch (e: Exception) {
            rawSockets.remove(socket)
            runCatching { socket.close() }
            throw ProtocolException(ErrorCode.PEER_CERT_PIN_MISMATCH, "mutual transport auth failed", e)
        }
    }

    override suspend fun connectTo(peer: DeviceDescriptor, timeoutMs: Long): Result<PeerSession> =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching { connectBlocking(peer, timeoutMs) }
        }

    fun closeAllBlocking() {
        serverClosed.set(true)
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        for (s in sessions.toList()) runCatching { s.closeBlocking() }
        sessions.clear()
        for (s in rawSockets.toList()) runCatching { s.close() }
        rawSockets.clear()
        sessionListeners.clear()
    }

    override suspend fun closeAll() = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { closeAllBlocking() }

    fun activeSessionCount(): Int = sessions.size

    companion object {
        const val DEFAULT_MAX_FRAME_BYTES = 512 * 1024
        private const val AUTH_FRAME_BYTES = 1024
        private const val AUTH_FRAME_SIZE = 129
        private const val AUTH_CHALLENGE_SIZE = 33
        private const val TYPE_AUTH_INIT = 1
        private const val TYPE_AUTH_ACCEPT = 2
        private const val TYPE_AUTH_CHALLENGE = 3
    }
}
