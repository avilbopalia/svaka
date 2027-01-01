package com.svaka.messenger.transport

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import kotlinx.coroutines.suspendCancellableCoroutine
import java.net.Inet4Address
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * LAN discovery over mDNS/DNS-SD (productmap W5): the bootstrap/admin side advertises
 * `_svaka._tcp` while an invite listener is live; a joiner without a QR host hint resolves
 * the first advertiser. No traffic escapes the local network, and all payloads remain inside
 * the pinned TLS bootstrap session — NSD only locates a host:port.
 */
object SvakaNsd {
    const val SERVICE_TYPE = "_svaka._tcp"

    /** Stable, DNS-safe service name derived from the advertiser device id. */
    fun serviceNameFor(deviceId: ByteArray): String {
        require(deviceId.isNotEmpty()) { "deviceId required" }
        val hex = deviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return "svaka-" + hex.take(16)
    }
}

data class DiscoveredPeer(
    val serviceName: String,
    val hostAddress: String,
    val port: Int,
    /** TXT attributes (opaque values only — e.g. `dev` device-id hex, `spki` pin hex). */
    val txt: Map<String, String> = emptyMap(),
)

/** Advertises this device's bootstrap listener until [unregister] (invite burn/expiry). */
class NsdAdvertiser(context: Context) {
    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private var registration: NsdManager.RegistrationListener? = null

    fun register(serviceName: String, port: Int, serviceType: String = SvakaNsd.SERVICE_TYPE, txt: Map<String, String> = emptyMap()) {
        unregister()
        val info = NsdServiceInfo().apply {
            this.serviceName = serviceName
            this.serviceType = serviceType
            this.port = port
            for ((k, v) in txt) setAttribute(k, v)
        }
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) = Unit

            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit

            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) = Unit

            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
        }
        registration = listener
        runCatching { nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener) }
    }

    fun unregister() {
        registration?.let { runCatching { nsdManager.unregisterService(it) } }
        registration = null
    }
}

class NsdDiscovery(private val context: Context) {
    /**
     * Resolves the first `_svaka._tcp` advertiser with an IPv4 host, or `null` on timeout.
     * Used only as a fallback when the QR invite carries no bootstrap host hint.
     */
    suspend fun discoverFirst(timeoutMs: Long = 10_000L, serviceType: String = SvakaNsd.SERVICE_TYPE): DiscoveredPeer? {
        val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
        return try {
            suspendCancellableCoroutine { cont ->
                var discoveryListener: NsdManager.DiscoveryListener? = null
                val timeout = Runnable {
                    runCatching { discoveryListener?.let { nsdManager.stopServiceDiscovery(it) } }
                    if (cont.isActive) cont.resume(null)
                }
                val handler = android.os.Handler(android.os.Looper.getMainLooper())
                handler.postDelayed(timeout, timeoutMs)
                cont.invokeOnCancellation {
                    handler.removeCallbacks(timeout)
                    runCatching { discoveryListener?.let { nsdManager.stopServiceDiscovery(it) } }
                }
                val dl = object : NsdManager.DiscoveryListener {
                    override fun onDiscoveryStarted(serviceType: String) = Unit

                    override fun onDiscoveryStopped(serviceType: String) = Unit

                    override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                        handler.removeCallbacks(timeout)
                        if (cont.isActive) cont.resume(null)
                    }

                    override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit

                    override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                        val rl = object : NsdManager.ResolveListener {
                            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit

                            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                                val host = serviceInfo.host.hostAddress
                                if (host != null && cont.isActive) {
                                    handler.removeCallbacks(timeout)
                                    runCatching {
                                        discoveryListener?.let { nsdManager.stopServiceDiscovery(it) }
                                    }
                                    cont.resume(
                                        DiscoveredPeer(
                                            serviceName = serviceInfo.serviceName,
                                            hostAddress = host,
                                            port = serviceInfo.port,
                                            txt = serviceInfo.attributes?.mapValues { (_, v) ->
                                                String(v, Charsets.UTF_8)
                                            } ?: emptyMap(),
                                        ),
                                    )
                                }
                            }
                        }
                        @Suppress("DEPRECATION")
                        runCatching { nsdManager.resolveService(serviceInfo, rl) }
                            .onFailure { e -> if (cont.isActive) cont.resumeWithException(e) }
                    }

                    override fun onServiceLost(serviceInfo: NsdServiceInfo) = Unit
                }
                discoveryListener = dl
                runCatching { nsdManager.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, dl) }
                    .onFailure { e ->
                        handler.removeCallbacks(timeout)
                        if (cont.isActive) cont.resumeWithException(e)
                    }
            }
        } catch (e: Exception) {
            null
        }
    }

    /** True when [host] is a usable site-local IPv4 literal (NSD fallback sanity check). */
    fun isUsableHostHint(host: String?): Boolean {
        if (host.isNullOrBlank()) return false
        val addr = runCatching { java.net.InetAddress.getByName(host) }.getOrNull() ?: return false
        return addr is Inet4Address && !addr.isLoopbackAddress
    }
}
