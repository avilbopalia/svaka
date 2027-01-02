package com.svaka.messenger.vault.media

import android.net.Uri
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import java.io.IOException
import java.io.InputStream

/**
 * Media3 custom decrypting `DataSource` over a StreamingAead plaintext stream (FF-10, Proof E).
 *
 * ExoPlayer performs seeks by calling `close()` then `open(DataSpec)` with a new position, so each
 * `open` opens a fresh authenticated decrypting stream and skips forward to `dataSpec.position`
 * using a bounded buffer. No decrypted media bytes are ever written to a file.
 */
@UnstableApi
class VaultDecryptingDataSource(
    private val openPlaintext: (blobId: String) -> InputStream,
    private val blobIdFromSpec: (DataSpec) -> String = { spec ->
        val path = spec.uri.path ?: throw IOException("DataSpec URI missing blob path")
        path.trim('/')
    },
    private val registry: VaultDataSourceRegistry? = null,
) : BaseDataSource(true), AutoCloseable {
    private var input: InputStream? = null
    private var currentBlobId: String? = null
    private var opened = false
    private var bytesRemaining = C.LENGTH_UNSET.toLong()
    private val skipBuffer = ByteArray(SKIP_BUFFER_SIZE)
    private var closedByLock = false

    override fun open(dataSpec: DataSpec): Long {
        if (closedByLock) throw IOException("vault is locked; cannot open decrypted stream")
        closeStreamQuietly()
        val blobId = try {
            blobIdFromSpec(dataSpec)
        } catch (e: Exception) {
            throw IOException("invalid blob DataSpec", e)
        }
        val stream = try {
            openPlaintext(blobId)
        } catch (e: Exception) {
            throw IOException("failed to open decrypting stream for blob", e)
        }
        try {
            var position = dataSpec.position
            if (position < 0) throw IOException("negative DataSpec position")
            while (position > 0) {
                val n = stream.read(skipBuffer, 0, minOf(skipBuffer.size.toLong(), position).toInt())
                if (n < 0) throw IOException("position $position past end of decrypted stream")
                position -= n
            }
            input = stream
            currentBlobId = blobId
            bytesRemaining = dataSpec.length
            skipBuffer.fill(0)
            opened = true
            registry?.register(this)
            transferStarted(dataSpec)
            return dataSpec.length
        } catch (e: Exception) {
            try {
                stream.close()
            } catch (_: Exception) {
            }
            throw e
        }
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        val stream = input ?: throw IOException("DataSource is not open")
        if (length == 0) return 0
        if (bytesRemaining == 0L) return C.RESULT_END_OF_INPUT
        val toRead = if (bytesRemaining != C.LENGTH_UNSET.toLong()) minOf(length.toLong(), bytesRemaining).toInt() else length
        val n = try {
            stream.read(buffer, offset, toRead)
        } catch (e: Exception) {
            throw IOException("decrypting stream read failed", e)
        }
        if (n < 0) return C.RESULT_END_OF_INPUT
        if (bytesRemaining != C.LENGTH_UNSET.toLong()) bytesRemaining -= n
        return n
    }

    override fun getUri(): Uri? = null

    override fun close() {
        closeStreamQuietly()
        if (opened) {
            opened = false
            registry?.unregister(this)
            transferEnded()
        }
        skipBuffer.fill(0)
    }

    private fun closeStreamQuietly() {
        try {
            input?.close()
        } catch (_: Exception) {
        } finally {
            input = null
            currentBlobId = null
        }
    }

    internal fun onClosedByRegistry() {
        closedByLock = true
        close()
    }

    companion object {
        const val SKIP_BUFFER_SIZE = 64 * 1024
        const val FACTORY_BLOB_SCHEME = "svakavault"

        fun factoryFor(
            openPlaintext: (blobId: String) -> InputStream,
            registry: VaultDataSourceRegistry? = null,
        ): DataSource.Factory = DataSource.Factory {
            VaultDecryptingDataSource(openPlaintext, registry = registry)
        }
    }
}

/** Tracks open Media3 decrypting streams so vault/app lock closes all of them synchronously. */
@androidx.annotation.OptIn(markerClass = [UnstableApi::class])
class VaultDataSourceRegistry(
    private val isUnlocked: () -> Boolean = { true },
) {
    private val sources = LinkedHashSet<VaultDecryptingDataSource>()
    private var closedByLock = false

    @Synchronized
    fun register(source: VaultDecryptingDataSource) {
        if (!isUnlocked()) throw IOException("vault is locked; cannot open decrypted stream")
        closedByLock = false
        sources.add(source)
    }

    @Synchronized
    fun unregister(source: VaultDecryptingDataSource) {
        sources.remove(source)
    }

    @Synchronized
    fun openCount(): Int = sources.size

    @Synchronized
    fun closeAllOnLock() {
        closedByLock = true
        val list = sources.toList()
        sources.clear()
        for (s in list) {
            try {
                s.onClosedByRegistry()
            } catch (_: Exception) {
            }
        }
    }
}
