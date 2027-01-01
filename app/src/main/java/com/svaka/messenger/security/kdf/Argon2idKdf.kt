package com.svaka.messenger.security.kdf

import com.svaka.messenger.nativebridge.MlsBridgeException
import com.svaka.messenger.nativebridge.NativeKdfJni
import java.nio.ByteBuffer

class KdfParamsUnsafeException(message: String) : RuntimeException(message)

/** Bounded Argon2id parameters; validated before any bridge call. */
data class Argon2Params(
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int = 1,
) {
    init {
        if (memoryKiB !in MIN_MEMORY_KIB..MAX_MEMORY_KIB) {
            throw KdfParamsUnsafeException("Argon2 memory $memoryKiB KiB outside $MIN_MEMORY_KIB..$MAX_MEMORY_KIB KiB")
        }
        if (iterations !in MIN_ITERATIONS..MAX_ITERATIONS) {
            throw KdfParamsUnsafeException("Argon2 iterations $iterations outside $MIN_ITERATIONS..$MAX_ITERATIONS")
        }
        if (parallelism != REQUIRED_PARALLELISM) {
            throw KdfParamsUnsafeException("Argon2 parallelism must be $REQUIRED_PARALLELISM")
        }
    }

    companion object {
        const val MIN_MEMORY_KIB = 8 * 1024
        const val MAX_MEMORY_KIB = 512 * 1024
        const val MIN_ITERATIONS = 2
        const val MAX_ITERATIONS = 10
        const val REQUIRED_PARALLELISM = 1

        /** Recovery passphrase default (64 MiB, t=3, p=1) — must run off the main thread. */
        val RECOVERY_DEFAULT = Argon2Params(memoryKiB = 64 * 1024, iterations = 3)

        /** Backup container bounds from productmap 8.6 (16 MiB..512 MiB, 2..10 iterations). */
        const val BACKUP_MIN_MEMORY_KIB = 16 * 1024
        const val BACKUP_MAX_MEMORY_KIB = 512 * 1024

        fun forBackupHeader(memoryKiB: Int, iterations: Int, parallelism: Int): Argon2Params {
            if (memoryKiB !in BACKUP_MIN_MEMORY_KIB..BACKUP_MAX_MEMORY_KIB) {
                throw KdfParamsUnsafeException("E-5006 backup argon2 memoryKiB=$memoryKiB outside $BACKUP_MIN_MEMORY_KIB..$BACKUP_MAX_MEMORY_KIB")
            }
            if (iterations !in MIN_ITERATIONS..MAX_ITERATIONS) {
                throw KdfParamsUnsafeException("E-5006 backup argon2 iterations=$iterations outside $MIN_ITERATIONS..$MAX_ITERATIONS")
            }
            if (parallelism != REQUIRED_PARALLELISM) {
                throw KdfParamsUnsafeException("E-5006 backup argon2 parallelism must be $REQUIRED_PARALLELISM")
            }
            return Argon2Params(memoryKiB, iterations, parallelism)
        }
    }
}

/**
 * Argon2id KDF executed by the Rust bridge (`svaka-core::kdf`).
 * Inputs are copied, the bridge zeroizes its copies, and callers must zeroize returned keys.
 */
object Argon2idKdf {
    const val SALT_BYTES_MIN = 16
    const val SALT_BYTES_MAX = 64
    const val OUTPUT_BYTES_MIN = 16
    const val OUTPUT_BYTES_MAX = 64
    const val PASSWORD_BYTES_MAX = 4096
    private const val REQUEST_VERSION = 1

    /**
     * Blocks for the duration of the KDF. Never call on the main thread; use a dedicated
     * background dispatcher and expect tens to hundreds of milliseconds at default params.
     */
    fun derive(password: ByteArray, salt: ByteArray, params: Argon2Params, outputBytes: Int = 32): ByteArray {
        require(password.isNotEmpty() && password.size <= PASSWORD_BYTES_MAX) { "password length out of bounds" }
        require(salt.size in SALT_BYTES_MIN..SALT_BYTES_MAX) { "salt length out of bounds" }
        require(outputBytes in OUTPUT_BYTES_MIN..OUTPUT_BYTES_MAX) { "output length out of bounds" }
        val request = encodeRequest(password, salt, params, outputBytes)
        try {
            return decodeResponse(NativeKdfJni.call(request), outputBytes)
        } finally {
            request.fill(0)
        }
    }

    internal fun encodeRequest(password: ByteArray, salt: ByteArray, params: Argon2Params, outputBytes: Int): ByteArray {
        require(password.isNotEmpty() && password.size <= PASSWORD_BYTES_MAX) { "password length out of bounds" }
        require(salt.size in SALT_BYTES_MIN..SALT_BYTES_MAX) { "salt length out of bounds" }
        require(outputBytes in OUTPUT_BYTES_MIN..OUTPUT_BYTES_MAX) { "output length out of bounds" }
        val size = 1 + 4 * 5 + 4 + salt.size + password.size
        val buf = ByteBuffer.allocate(size)
        buf.put(REQUEST_VERSION.toByte())
        buf.putInt(params.memoryKiB)
        buf.putInt(params.iterations)
        buf.putInt(params.parallelism)
        buf.putInt(outputBytes)
        buf.putInt(salt.size)
        buf.put(salt)
        buf.putInt(password.size)
        buf.put(password)
        return buf.array()
    }

    internal fun decodeResponse(response: ByteArray, expectedOutputBytes: Int): ByteArray {
        if (response.isEmpty()) error("empty KDF bridge response")
        if (response[0] == 0.toByte()) {
            if (response.size != expectedOutputBytes + 1) error("unexpected KDF output length ${response.size - 1}")
            return response.copyOfRange(1, response.size)
        }
        if (response.size >= 7) {
            val code = ((response[1].toInt() and 0xff) shl 8) or (response[2].toInt() and 0xff)
            val msgLen = ByteBuffer.wrap(response, 3, 4).int
            val msg = if (msgLen > 0 && 7 + msgLen <= response.size) {
                String(response, 7, msgLen, Charsets.UTF_8)
            } else {
                "KDF bridge error"
            }
            throw MlsBridgeException(code, msg)
        }
        error("malformed KDF bridge response")
    }
}
