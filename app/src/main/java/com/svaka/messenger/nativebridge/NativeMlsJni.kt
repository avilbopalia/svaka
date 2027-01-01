package com.svaka.messenger.nativebridge

import androidx.annotation.Keep

/**
 * Raw MLS JNI boundary. The external method is private on an internal object and is
 * reachable only through [SvakaMlsEngine], which validates every argument and length.
 */
@Keep
internal object NativeMlsJni {
    init {
        System.loadLibrary("svaka_jni")
    }

    @Keep
    private external fun invoke(
        handle: Long,
        opcode: Int,
        args: ByteArray?,
    ): ByteArray?

    fun call(
        handle: Long,
        opcode: Int,
        args: ByteArray,
    ): ByteArray {
        return invoke(handle, opcode, args)
            ?: throw MlsBridgeException(NativeMlsJniErrorCodes.NULL_RESPONSE, "native MLS bridge returned null")
    }
}

internal object NativeMlsJniErrorCodes {
    const val NULL_RESPONSE = 3009
    const val MALFORMED_RESPONSE = 3009
}

@Keep
class MlsBridgeException(val code: Int, message: String) : RuntimeException("E-$code $message")
