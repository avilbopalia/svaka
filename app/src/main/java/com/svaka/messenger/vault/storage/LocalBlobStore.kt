package com.svaka.messenger.vault.storage

import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.StreamingAead
import com.svaka.messenger.data.db.BlobEntity
import com.svaka.messenger.data.db.BlobReferenceEntity
import com.svaka.messenger.data.db.PartialBlobEntity
import com.svaka.messenger.data.db.PartialBlobIntervalEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.VaultDao
import com.svaka.messenger.vault.crypto.BlobAAD
import com.svaka.messenger.vault.crypto.VaultCrypto
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.UUID

class BlobStoreException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Local `.svblob` store under app-private `files/blobs/{committed,partial}` (productmap 8.4, 8.6G).
 * Plaintext is never written to disk: only Tink StreamingAead ciphertext reaches these files.
 */
class LocalBlobStore(
    private val rootDir: File,
    private val database: SvakaDatabase,
    private val clock: () -> Long = System::currentTimeMillis,
    private val syncFile: (java.io.FileDescriptor) -> Unit = { it.sync() },
) {
    private val dao: VaultDao get() = database.vaultDao()
    val committedDir: File = File(rootDir, "committed")
    val partialDir: File = File(rootDir, "partial")

    init {
        committedDir.mkdirs()
        partialDir.mkdirs()
    }

    private fun committedFile(blobId: String): File {
        validateBlobId(blobId)
        return File(committedDir, "$blobId.svblob")
    }

    private fun partialFile(tempName: String): File {
        require(UUID_PATTERN.matches(tempName)) { "invalid partial temp name" }
        return File(partialDir, "$tempName.part")
    }

    /**
     * Encrypts [source] into a new committed `.svblob`, then records the blob row and the first
     * owner reference in one SQL transaction. If plaintext exceeds [plainSize] or the DB transaction
     * fails, the temporary ciphertext file is removed and nothing is linked.
     */
    fun commitPlaintext(
        blobId: String,
        source: InputStream,
        plainSize: Long,
        mimeType: String,
        streamingKey: KeysetHandle,
        ownerKind: Int,
        ownerId: ByteArray,
        creatorDeviceId: ByteArray,
    ): BlobEntity {
        require(plainSize >= 0) { "plainSize must be non-negative" }
        require(mimeType.isNotBlank()) { "mimeType must not be blank" }
        val target = committedFile(blobId)
        require(!target.exists()) { "blob $blobId already exists" }
        val tmp = File(committedDir, ".$blobId.tmp")
        // Canonical BlobAAD (productmap §8.3.10): the exact bytes persisted in
        // sealed_dek_envelopes.aad_bytes by AttachmentImportService / SealedDekIntake.
        val aad = BlobAAD(blobId = blobId, creatorDeviceId = creatorDeviceId).encode()
        val digest = MessageDigest.getInstance("SHA-256")
        var cipherSize = 0L
        var plainWritten = 0L
        try {
            FileOutputStream(tmp).use { fos ->
                val counting = object : java.io.OutputStream() {
                    override fun write(b: Int) {
                        fos.write(b)
                        digest.update(b.toByte())
                        cipherSize++
                    }

                    override fun write(b: ByteArray, off: Int, len: Int) {
                        fos.write(b, off, len)
                        digest.update(b, off, len)
                        cipherSize += len
                    }

                    override fun flush() = fos.flush()

                    override fun close() = fos.close()
                }
                val primitive: StreamingAead = VaultCrypto.streamingPrimitive(streamingKey)
                val bounded = object : InputStream() {
                    private var remaining = plainSize

                    override fun read(): Int {
                        if (remaining <= 0) return -1
                        val b = source.read()
                        if (b < 0) throw BlobStoreException("plaintext ended before declared plainSize")
                        remaining--
                        plainWritten++
                        return b
                    }

                    override fun read(b: ByteArray, off: Int, len: Int): Int {
                        if (remaining <= 0) return -1
                        val want = minOf(len.toLong(), remaining).toInt()
                        val n = source.read(b, off, want)
                        if (n < 0) throw BlobStoreException("plaintext ended before declared plainSize")
                        remaining -= n
                        plainWritten += n
                        return n
                    }
                }
                // Tink closes the stream it wraps on close(); keep the FileOutputStream open so
                // the descriptor can still be fsynced below before the atomic rename.
                val nonClosing = object : java.io.FilterOutputStream(counting) {
                    override fun close() = flush()
                }
                primitive.newEncryptingStream(nonClosing, aad).use { enc ->
                    bounded.copyTo(enc, 64 * 1024)
                }
                if (source.read() >= 0) throw BlobStoreException("plaintext longer than declared plainSize")
                fos.flush()
                syncFile(fos.fd)
            }
            val digestBytes = digest.digest()
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
            fsyncDirectory(committedDir)
            val entity = BlobEntity(blobId, digestBytes, cipherSize, clock())
            try {
                database.runInTransaction {
                    database.vaultDao().insertBlob(entity)
                    database.vaultDao().insertBlobReferenceIfAbsent(
                        BlobReferenceEntity(ownerKind, ownerId, blobId, entity.committedAtMs),
                    )
                }
            } catch (e: Exception) {
                target.delete()
                throw e
            }
            return entity
        } catch (e: Exception) {
            tmp.delete()
            target.delete()
            throw if (e is BlobStoreException) e else BlobStoreException("failed to commit blob $blobId", e)
        }
    }

    /** Opens the authenticated decrypting stream. Caller closes it; nothing is persisted. */
    fun openDecrypted(blobId: String, streamingKey: KeysetHandle): InputStream {
        val blob = dao.blob(blobId) ?: throw BlobStoreException("unknown committed blob $blobId")
        val file = committedFile(blobId)
        if (!file.isFile) throw BlobStoreException("missing committed blob file for $blobId")
        val sealed = dao.sealedDek(blobId) ?: throw BlobStoreException("missing AAD envelope for $blobId")
        return try {
            VaultCrypto.streamingPrimitive(streamingKey)
                .newDecryptingStream(FileInputStream(file), sealed.aadBytes)
                .also { _ -> check(blob.sizeBytes > 0) }
        } catch (e: Exception) {
            throw BlobStoreException("failed to open blob $blobId", e)
        }
    }

    /** Copies decrypted plaintext directly to [sink]; no temp files are created. */
    fun decryptTo(blobId: String, streamingKey: KeysetHandle, sink: java.io.OutputStream) {
        openDecrypted(blobId, streamingKey).use { plain -> plain.copyTo(sink, 64 * 1024) }
    }

    /** Registers an incoming partial transfer. [blobId] and [tempFileName] must be UUIDs. */
    fun createPartial(blobId: String, expectedCipherSha256: ByteArray, expectedCipherSize: Long, tempFileName: String): PartialBlobEntity {
        validateBlobId(blobId)
        require(expectedCipherSha256.size == 32) { "expected ciphertext SHA-256 must be 32 bytes" }
        require(expectedCipherSize > 0) { "expected ciphertext size must be positive" }
        val temp = partialFile(tempFileName)
        if (!temp.exists()) temp.createNewFile()
        java.io.RandomAccessFile(temp, "rw").use { it.setLength(expectedCipherSize) }
        val row = PartialBlobEntity(blobId, expectedCipherSha256, expectedCipherSize, tempFileName, clock())
        dao.upsertPartialBlob(row)
        return row
    }

    /**
     * Writes one verified byte range `[offset, offset+data.size)` and merges interval coverage.
     * File data is fsynced before interval rows are committed so recorded ranges never exceed durable bytes.
     */
    fun writePartialRange(blobId: String, offset: Long, data: ByteArray) {
        val partial = dao.partialBlob(blobId) ?: throw BlobStoreException("unknown partial blob $blobId")
        val end = offset + data.size
        if (offset < 0 || data.isEmpty() || end > partial.expectedCipherSize) {
            throw BlobStoreException("range [$offset,$end) outside [0,${partial.expectedCipherSize})")
        }
        val file = partialFile(partial.tempFileName)
        val channel = FileChannel.open(file.toPath(), StandardOpenOption.WRITE)
        channel.use {
            channel.position(offset)
            val buf = ByteBuffer.wrap(data)
            while (buf.hasRemaining()) channel.write(buf)
            channel.force(true)
        }
        database.runInTransaction {
            val vd = database.vaultDao()
            val existing = vd.partialIntervals(blobId)
            var start = offset
            var stop = end
            for (iv in existing) {
                if (iv.endOffsetExclusive < start || iv.startOffset > stop) continue
                start = minOf(start, iv.startOffset)
                stop = maxOf(stop, iv.endOffsetExclusive)
            }
            val merged = existing
                .filter { it.endOffsetExclusive < start || it.startOffset > stop }
                .map { PartialBlobIntervalEntity(blobId, it.startOffset, it.endOffsetExclusive) } +
                PartialBlobIntervalEntity(blobId, start, stop)
            vd.deletePartialIntervals(blobId)
            for (iv in merged.sortedBy { it.startOffset }) vd.insertPartialInterval(iv)
            vd.upsertPartialBlob(partial.copy(lastActiveMs = clock()))
        }
    }

    /** Verifies complete coverage + SHA-256, atomically promotes to committed, and updates SQL. */
    fun completePartial(blobId: String): BlobEntity {
        val partial = dao.partialBlob(blobId) ?: throw BlobStoreException("unknown partial blob $blobId")
        val intervals = dao.partialIntervals(blobId)
        if (intervals.size != 1 || intervals[0].startOffset != 0L || intervals[0].endOffsetExclusive != partial.expectedCipherSize) {
            throw BlobStoreException("partial blob $blobId is not completely covered")
        }
        val file = partialFile(partial.tempFileName)
        val digest = sha256File(file)
        if (!MessageDigest.isEqual(digest, partial.expectedCipherSha256)) {
            resetPartial(blobId)
            throw BlobStoreException("ciphertext SHA-256 mismatch for $blobId")
        }
        val target = committedFile(blobId)
        Files.move(file.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        fsyncDirectory(committedDir)
        val entity = BlobEntity(blobId, partial.expectedCipherSha256.copyOf(), partial.expectedCipherSize, clock())
        try {
            database.runInTransaction {
                val vd = database.vaultDao()
                vd.insertBlob(entity)
                vd.deletePartialBlob(blobId)
            }
        } catch (e: Exception) {
            target.delete()
            throw e
        }
        return entity
    }

    /** Hash mismatch recovery: truncate partial bytes and clear interval rows, keeping manifest intent. */
    fun resetPartial(blobId: String) {
        val partial = dao.partialBlob(blobId) ?: return
        database.runInTransaction {
            database.vaultDao().deletePartialIntervals(blobId)
        }
        val file = partialFile(partial.tempFileName)
        if (file.exists()) {
            FileOutputStream(file, false).use { syncFile(it.fd) }
        }
    }

    /** Deletes partial transfers older than [olderThanMs]; returns removed blob ids. */
    fun gcStalePartials(olderThanMs: Long): List<String> {
        val stale = dao.stalePartialBlobs(olderThanMs)
        val removed = mutableListOf<String>()
        for (p in stale) {
            database.runInTransaction {
                database.vaultDao().deletePartialIntervals(p.blobId)
                database.vaultDao().deletePartialBlob(p.blobId)
            }
            partialFile(p.tempFileName).delete()
            removed += p.blobId
        }
        return removed
    }

    /**
     * Two-phase GC (productmap 8.6): deletes zero-reference blobs committed before [olderThanMs],
     * their sealed DEK envelope and ciphertext file. Callers run this after the reference grace window.
     */
    fun gcUnreferencedBlobs(olderThanMs: Long): List<String> {
        val candidates = dao.unreferencedBlobsOlderThan(olderThanMs)
        val deleted = mutableListOf<String>()
        for (blob in candidates) {
            val file = committedFile(blob.blobId)
            var removedRow = false
            database.runInTransaction {
                val vd = database.vaultDao()
                if (vd.referenceCount(blob.blobId) == 0 && vd.partialBlob(blob.blobId) == null) {
                    vd.deleteSealedDek(blob.blobId)
                    vd.deleteBlob(blob.blobId)
                    removedRow = true
                }
            }
            if (removedRow) {
                file.delete()
                deleted += blob.blobId
            }
        }
        return deleted
    }

    private fun validateBlobId(blobId: String) {
        require(UUID_PATTERN.matches(blobId)) { "blobId must be a lowercase canonical UUID" }
    }

    companion object {
        private val UUID_PATTERN = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

        fun newBlobId(): String = UUID.randomUUID().toString().lowercase()

        fun newTempName(): String = UUID.randomUUID().toString().lowercase()

        fun sha256File(file: File): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    md.update(buf, 0, n)
                }
            }
            return md.digest()
        }

        fun fsyncDirectory(dir: File) {
            try {
                FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
            } catch (_: Exception) {
                // Some filesystems disallow fsync on a directory; file fsync already happened.
            }
        }
    }
}
