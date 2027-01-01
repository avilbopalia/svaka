package com.svaka.messenger.nativebridge

import androidx.annotation.Keep

/** Raw memfd_create JNI boundary; only [com.svaka.messenger.vault.pdf.MemfdPdfSource] calls it. */
@Keep
internal object NativeMemfdJni {
    init {
        System.loadLibrary("svaka_jni")
    }

    @Keep
    private external fun create(name: String): Int

    @Keep
    private external fun closeFd(fd: Int): Int

    fun createOrThrow(name: String): Int {
        val fd = create(name)
        if (fd < 0) throw IllegalStateException("memfd_create failed (errno ${-fd})")
        return fd
    }

    /** Closes a raw fd; ignores invalid descriptors. */
    fun close(fd: Int) {
        if (fd >= 0) closeFd(fd)
    }
}
