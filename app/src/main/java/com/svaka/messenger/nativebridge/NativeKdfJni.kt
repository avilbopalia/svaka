package com.svaka.messenger.nativebridge

import androidx.annotation.Keep

/**
 * Raw Argon2id JNI boundary. Only [com.svaka.messenger.security.kdf.Argon2idKdf] calls [invoke],
 * after checking parameter bounds and packing a bounded request.
 */
@Keep
internal object NativeKdfJni {
    init {
        System.loadLibrary("svaka_jni")
    }

    @Keep
    private external fun invoke(args: ByteArray?): ByteArray?

    fun call(args: ByteArray): ByteArray {
        return invoke(args) ?: throw MlsBridgeException(3009, "native KDF bridge returned null")
    }
}
