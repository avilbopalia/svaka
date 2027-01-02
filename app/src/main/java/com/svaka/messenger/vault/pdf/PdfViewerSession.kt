package com.svaka.messenger.vault.pdf

import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Owns one `PdfRenderer` over a memfd descriptor, registers a close hook in [VaultFdRegistry],
 * and closes renderer + FD on viewer close or vault lock. Rendering never writes plaintext to disk.
 */
class PdfViewerSession private constructor(
    private val pfd: ParcelFileDescriptor,
    private val renderer: PdfRenderer,
    private val registry: VaultFdRegistry?,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)
    private var registrationId: Long? = null

    init {
        if (registry != null) {
            try {
                registrationId = registry.register { close() }
            } catch (e: Exception) {
                try {
                    renderer.close()
                } catch (_: Exception) {
                }
                try {
                    pfd.close()
                } catch (_: Exception) {
                }
                throw PdfSourceException("vault is locked; refusing to open PDF viewer", e)
            }
        }
    }

    val pageCount: Int get() = if (closed.get()) 0 else renderer.pageCount

    /** Renders [pageIndex] into a new ARGB_8888 bitmap of [width] x [height] pixels. */
    fun renderPage(pageIndex: Int, width: Int, height: Int, transparentBackground: Boolean = false): Bitmap {
        check(!closed.get()) { "PDF viewer session is closed" }
        require(width in 1..MAX_PAGE_DIMENSION && height in 1..MAX_PAGE_DIMENSION) { "invalid render dimensions" }
        require(pageIndex in 0 until renderer.pageCount) { "page index out of range" }
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        renderer.openPage(pageIndex).use { page ->
            if (!transparentBackground) bitmap.eraseColor(Color.WHITE)
            page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
        }
        return bitmap
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try {
            renderer.close()
        } catch (_: Exception) {
        }
        try {
            pfd.close()
        } catch (_: Exception) {
        }
        val id = registrationId
        registrationId = null
        if (id != null) registry?.unregister(id)
    }

    companion object {
        const val MAX_PAGE_DIMENSION = 8192

        /** Wraps an already-staged memfd PFD. Takes ownership of [pfd] even on failure. */
        fun open(pfd: ParcelFileDescriptor, registry: VaultFdRegistry? = null): PdfViewerSession {
            // If the registry is already closed, fail before constructing PdfRenderer.
            if (registry != null && registry.isClosed()) {
                try {
                    pfd.close()
                } catch (_: Exception) {
                }
                throw PdfSourceException("vault is locked; refusing to open PDF viewer")
            }
            try {
                val renderer = PdfRenderer(pfd)
                return PdfViewerSession(pfd, renderer, registry)
            } catch (e: Exception) {
                try {
                    pfd.close()
                } catch (_: Exception) {
                }
                throw if (e is PdfSourceException) e else PdfSourceException("failed to open PdfRenderer", e)
            }
        }

        /** Stages plaintext from [openPlaintext] into memfd and opens the renderer. */
        fun openFromEncrypted(
            openPlaintext: () -> InputStream,
            registry: VaultFdRegistry? = null,
            source: MemfdPdfSource = MemfdPdfSource(),
        ): PdfViewerSession {
            val pfd = openPlaintext().use { source.writeFrom(it) }
            return open(pfd, registry)
        }
    }
}
