package com.svaka.messenger.push

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

sealed interface PushHttpResult {
    data class Accepted(val httpCode: Int) : PushHttpResult

    /** Endpoint returned 404/410 Gone: subscription dead — delete push target and trigger rotation. */
    data class EndpointGone(val httpCode: Int) : PushHttpResult

    data class Failed(
        val code: ErrorCode,
        val retryable: Boolean,
        val httpCode: Int? = null,
    ) : PushHttpResult
}

/**
 * Peer-originated RFC 8291 push sender (productmap §8.1.3, §8.3.8, §8.3.9).
 *
 * Encrypts [ticketBytes] with `PushCrypto` (fixed `rs=3072`, 3,158-byte body, derived HKDF
 * AES-128-GCM nonce via JCA) and POSTs directly to the receiver's UnifiedPush/ntfy endpoint
 * (no owned server). Only 2xx means accepted by push service; delivery acks still come over MLS.
 */
class OkHttpPushSender(
    private val client: OkHttpClient = defaultClient(),
    private val allowLoopbackHttpForTests: Boolean = false,
) {
    fun sendSync(capability: PushCapability, ticketBytes: ByteArray, kind: PushTicket.Kind): PushHttpResult {
        if (!isAllowedEndpoint(capability.endpointUrl, allowLoopbackHttpForTests)) {
            return PushHttpResult.Failed(ErrorCode.WIRE_MALFORMED, retryable = false)
        }
        if (ticketBytes.isEmpty() || ticketBytes.size > PushCrypto.MAX_PLAINTEXT_LENGTH) {
            return PushHttpResult.Failed(ErrorCode.FRAME_TOO_LARGE, retryable = false)
        }
        val bodyBytes = try {
            PushCrypto.encryptWithFreshEphemeral(
                uaPublic = capability.p256dhPub,
                authSecret = capability.authSecret,
                salt = PushCrypto.generateSalt(),
                plaintext = ticketBytes,
            )
        } catch (e: Exception) {
            return PushHttpResult.Failed(ErrorCode.WIRE_MALFORMED, retryable = false)
        }
        val headers = PushHttpHeaders.forKind(kind)
        val requestBuilder = Request.Builder().url(capability.endpointUrl)
        for ((k, v) in headers) requestBuilder.header(k, v)
        val request = requestBuilder
            .post(bodyBytes.toRequestBody(PushHttpHeaders.CONTENT_TYPE_VALUE.toMediaType()))
            .build()
        return try {
            client.newCall(request).execute().use { resp ->
                val code = resp.code
                when {
                    code in 200..299 -> PushHttpResult.Accepted(code)
                    code == 404 || code == 410 -> PushHttpResult.EndpointGone(code)
                    else -> PushHttpResult.Failed(
                        code = ErrorCode.PUSH_ENDPOINT_HTTP_FAIL,
                        retryable = code == 429 || code in 500..599 || code == 408,
                        httpCode = code,
                    )
                }
            }
        } catch (_: IOException) {
            // Never attach exception messages containing endpoint URLs to protocol results.
            PushHttpResult.Failed(ErrorCode.PUSH_ENDPOINT_HTTP_FAIL, retryable = true, httpCode = null)
        }
    }

    /** Implements §8.1.3 `PushSender` suspend contract (safe to call from Dispatchers.IO). */
    suspend fun sendPush(capability: PushCapability, ticketBytes: ByteArray, isCall: Boolean): Result<Unit> {
        val kind = if (isCall) PushTicket.Kind.CALL_INVITE else PushTicket.Kind.CHAT_WAKE
        return when (val r = sendSync(capability, ticketBytes, kind)) {
            is PushHttpResult.Accepted -> Result.success(Unit)
            is PushHttpResult.EndpointGone -> Result.failure(
                ProtocolException(ErrorCode.PUSH_ENDPOINT_HTTP_FAIL, "push endpoint gone (${r.httpCode}); rotate subscription"),
            )
            is PushHttpResult.Failed -> Result.failure(
                ProtocolException(r.code, "push send failed (retryable=${r.retryable})"),
            )
        }
    }

    companion object {
        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(true)
            .build()

        fun isAllowedEndpoint(url: String, allowLoopbackHttp: Boolean = false): Boolean {
            val parsed = try {
                url.toHttpUrlOrNull()
            } catch (_: Exception) {
                null
            } ?: return false
            if (parsed.isHttps && parsed.host.isNotBlank()) return true
            return allowLoopbackHttp && !parsed.isHttps &&
                (parsed.host == "127.0.0.1" || parsed.host == "localhost" || parsed.host == "::1")
        }
    }
}
