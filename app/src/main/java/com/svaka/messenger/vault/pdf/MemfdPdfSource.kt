package com.svaka.messenger.vault.pdf

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import com.svaka.messenger.nativebridge.NativeMemfdJni
import java.io.IOException
import java.io.InputStream

class PdfSourceException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Writes decrypted PDF bytes from the Tink StreamingAead plaintext stream into an anonymous
 * `memfd` descriptor. No filesystem path or plaintext temp file is ever created (ADR 0001).
 */
class MemfdPdfSource(
    private val createFd: (String) -> Int = { NativeMemfdJni.createOrThrow(it) },
    private val adoptFd: (Int) -> ParcelFileDescriptor = { ParcelFileDescriptor.adoptFd(it) },
    private val writeChunk: (ParcelFileDescriptor, ByteArray, Int, Int) -> Int = { pfd, buf, off, len ->
        Os.write(pfd.fileDescriptor, buf, off, len)
    },
    private val closeFd: (Int) -> Unit = { NativeMemfdJni.close(it) },
) {
    /**
     * Copies up to [maxBytes] (default 512 MiB) of plaintext PDF into a fresh memfd and returns
     * an owned [ParcelFileDescriptor] positioned at offset 0. The caller must hand ownership to
     * [PdfViewerSession] (or close it directly). On error the descriptor is closed.
     */
    fun writeFrom(plaintext: InputStream, maxBytes: Long = DEFAULT_MAX_BYTES, name: String = "svaka-pdf"): ParcelFileDescriptor {
        require(maxBytes in 1..HARD_MAX_BYTES) { "maxBytes out of range" }
        val fd = createFd(name)
        val pfd = try {
            adoptFd(fd)
        } catch (e: Exception) {
            closeFdQuietly(fd)
            throw PdfSourceException("failed to adopt memfd", e)
        }
        try {
            val buf = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val n = plaintext.read(buf)
                if (n < 0) break
                if (n == 0) continue
                total += n
                if (total > maxBytes) throw PdfSourceException("PDF plaintext exceeds cap $maxBytes bytes")
                var off = 0
                while (off < n) {
                    val written = try {
                        writeChunk(pfd, buf, off, n - off)
                    } catch (e: ErrnoException) {
                        if (e.errno == android.system.OsConstants.EINTR) continue
                        throw PdfSourceException("memfd write failed (errno ${e.errno})", e)
                    } catch (e: IOException) {
                        throw PdfSourceException("memfd write failed", e)
                    }
                    if (written <= 0) throw PdfSourceException("memfd write returned $written")
                    off += written
                }
            }
            if (total == 0L) throw PdfSourceException("empty PDF plaintext")
            // Rewind to offset 0 for PdfRenderer's seekable read.
            Os.lseek(pfd.fileDescriptor, 0L, android.system.OsConstants.SEEK_SET)
            buf.fill(0)
            return pfd
        } catch (e: Exception) {
            try {
                pfd.close()
            } catch (_: Exception) {
            }
            throw if (e is PdfSourceException) e else PdfSourceException("failed to stage PDF in memfd", e)
        }
    }

    private fun closeFdQuietly(fd: Int) {
        try {
            closeFd(fd)
        } catch (_: Exception) {
        }
    }

    companion object {
        const val DEFAULT_MAX_BYTES = 512L * 1024 * 1024
        const val HARD_MAX_BYTES = 768L * 1024 * 1024
    }
}
