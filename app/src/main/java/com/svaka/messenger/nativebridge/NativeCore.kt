package com.svaka.messenger.nativebridge

import androidx.annotation.Keep

/**
 * Validating Kotlin wrapper around the raw JNI boundary.
 * Raw methods are private `external`; no untrusted length or null input reaches Rust unchecked.
 */
@Keep
internal object NativeCore {
    const val ABI_VERSION = 1

    init {
        System.loadLibrary("svaka_jni")
    }

    @Keep private external fun hello(): ByteArray?

    @Keep private external fun abiVersion(): Int

    @Keep private external fun selfTest(): ByteArray?

    fun helloString(): String {
        val raw = hello() ?: error("native bridge returned null")
        return raw.decodeToString(throwOnInvalidSequence = true)
    }

    fun nativeAbiVersion(): Int = abiVersion()

    fun selfTestDigest(): ByteArray {
        val raw = selfTest() ?: error("native bridge returned null")
        if (raw.size != 32) error("native self-test returned ${raw.size} bytes")
        return raw
    }
}
