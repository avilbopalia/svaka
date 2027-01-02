package com.svaka.messenger.backup

import com.google.crypto.tink.CleartextKeysetHandle
import com.google.crypto.tink.HybridEncrypt
import com.svaka.messenger.data.db.BlobEntity
import com.svaka.messenger.data.db.BlobReferenceEntity
import com.svaka.messenger.data.db.SealedDekEnvelopeEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.VaultManifestEntity
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.vault.crypto.SealedDekIntake
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.storage.LocalBlobStore
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.array
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.nullableBytes
import com.svaka.messenger.wire.text
import com.svaka.messenger.wire.uint
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Live `.svbackup` wiring over the encrypted [BackupContainer]:
 *
 * - Write: vault manifests (personal/shared), sealed DEK envelopes, committed blob ciphertext
 *   (8 MiB chunks behind a per-blob meta record), lock/settings preferences, and a roster
 *   snapshot marker. Signing uses the device transport (Ed25519) seed supplied by the caller.
 * - Restore: records stream into [StagingSink] only; the live DB is touched exclusively in
 *   `commitRestore()` after [BackupContainer] has authenticated the whole stream (trailer,
 *   record hashes, AEAD EOF). The roster snapshot is never applied over live revocations.
 */
class BackupService(
    private val database: SvakaDatabase,
    private val blobStore: LocalBlobStore,
    private val container: BackupContainer = BackupContainer(),
    private val clock: () -> Long = System::currentTimeMillis,
) {
    fun collectRecords(
        settings: Map<String, String>,
        rosterMarker: ByteArray?,
        envelopeKeysetBytes: ByteArray? = null,
    ): List<BackupRecordSource> {
        val dao = database.vaultDao()
        val records = ArrayList<BackupRecordSource>()

        for (manifest in dao.allManifests().filter { it.tombstone == 0 }) {
            val payload = manifest.manifestCbor.copyOf()
            val type = if (manifest.scopeType == 2) {
                BackupRecordType.PERSONAL_VAULT_MANIFEST
            } else {
                BackupRecordType.SHARED_VAULT_MANIFEST
            }
            records += BackupRecordSource(
                type = type,
                itemId = manifest.manifestHash.copyOf(),
                sizeBytes = payload.size.toLong(),
                openPayload = { ByteArrayInputStream(payload) },
            )
        }

        for (sealed in dao.allSealedDeks()) {
            val payload = CanonicalCbor.encode(
                CborMapBuilder()
                    .put(1, sealed.blobId)
                    .put(2, sealed.sealedDek)
                    .put(3, sealed.aadBytes)
                    .put(4, sealed.sealedAtMs)
                    .build(),
            )
            records += BackupRecordSource(
                type = BackupRecordType.SEALED_DEK_ENVELOPE,
                itemId = sha256("sealed-dek:${sealed.blobId}".toByteArray(Charsets.UTF_8)),
                sizeBytes = payload.size.toLong(),
                openPayload = { ByteArrayInputStream(payload) },
            )
        }

        for (blob in dao.allBlobs()) {
            val file = File(blobStore.committedDir, "${blob.blobId}.svblob")
            if (!file.isFile) continue
            val chunks = (file.length() + CHUNK_BYTES - 1) / CHUNK_BYTES
            val metaPayload = CanonicalCbor.encode(
                CborMapBuilder()
                    .put(1, blob.blobId)
                    .put(2, blob.cipherSha256)
                    .put(3, blob.sizeBytes)
                    .put(4, chunks)
                    .put(5, blob.committedAtMs)
                    .build(),
            )
            records += BackupRecordSource(
                type = BackupRecordType.BLOB_CHUNK,
                itemId = sha256("blob-meta:${blob.blobId}".toByteArray(Charsets.UTF_8)),
                sizeBytes = metaPayload.size.toLong(),
                openPayload = { ByteArrayInputStream(metaPayload) },
            )
            for (index in 0 until chunks) {
                val start = index * CHUNK_BYTES
                val length = minOf(CHUNK_BYTES, file.length() - start)
                records += BackupRecordSource(
                    type = BackupRecordType.BLOB_CHUNK,
                    itemId = sha256(chunkIdBytes(blob.blobId, index)),
                    sizeBytes = length,
                    openPayload = { ChunkInput(file, start, length) },
                )
            }
        }

        val settingsPayload = CanonicalCbor.encode(
            CborMapBuilder()
                .put(
                    1,
                    com.svaka.messenger.wire.CborValue.Arr(
                        settings.entries.sortedBy { it.key }.map { (k, v) ->
                            com.svaka.messenger.wire.CborValue.Arr(
                                listOf(
                                    com.svaka.messenger.wire.CborValue.Text(k),
                                    com.svaka.messenger.wire.CborValue.Text(v),
                                ),
                            )
                        },
                    ),
                )
                .build(),
        )
        records += BackupRecordSource(
            type = BackupRecordType.SETTINGS_SELF_SYNC,
            itemId = sha256("settings:${clock()}".toByteArray(Charsets.UTF_8)),
            sizeBytes = settingsPayload.size.toLong(),
            openPayload = { ByteArrayInputStream(settingsPayload) },
        )

        // Vault envelope private keyset (container is passphrase-encrypted): lets restore
        // re-seal every DEK to the restoring device's envelope public key.
        if (envelopeKeysetBytes != null) {
            val payload = envelopeKeysetBytes.copyOf()
            records += BackupRecordSource(
                type = BackupRecordType.VAULT_ENVELOPE_KEYSET,
                itemId = sha256("envelope-keyset".toByteArray(Charsets.UTF_8)),
                sizeBytes = payload.size.toLong(),
                openPayload = { ByteArrayInputStream(payload) },
            )
        }

        if (rosterMarker != null) {
            val payload = rosterMarker.copyOf()
            records += BackupRecordSource(
                type = BackupRecordType.ROSTER_SNAPSHOT,
                itemId = sha256(payload),
                sizeBytes = payload.size.toLong(),
                openPayload = { ByteArrayInputStream(payload) },
            )
        }
        return records
    }

    fun writeBackup(
        sink: OutputStream,
        passphrase: ByteArray,
        settings: Map<String, String>,
        rosterMarker: ByteArray?,
        transportSign: (ByteArray) -> ByteArray,
        envelopeKeysetBytes: ByteArray? = null,
    ): BackupWriteResult {
        val records = collectRecords(settings, rosterMarker, envelopeKeysetBytes)
        return container.write(
            sink,
            records,
            BackupContainer.WriteOptions(
                passphrase = passphrase,
                scopeFlags = SCOPE_ALL,
                transportSign = transportSign,
            ),
        )
    }

    fun restoreBackup(
        source: InputStream,
        passphrase: ByteArray,
        expectedTransportPub: ByteArray? = null,
        allowUnknownSigner: Boolean = true,
        applySettings: (Map<String, String>) -> Unit = {},
        restoreEnvelopePublic: (() -> HybridEncrypt)? = null,
        onEnvelopeKeysetRestored: ((ByteArray) -> Unit)? = null,
    ): BackupRestoreReport {
        val staging = StagingSink(database, blobStore, applySettings, restoreEnvelopePublic, onEnvelopeKeysetRestored)
        return container.verifyBackup(source, passphrase, staging, expectedTransportPub, allowUnknownSigner)
    }

    companion object {
        const val SCOPE_ALL = 0x0003
        const val CHUNK_BYTES = 8L * 1024 * 1024
        const val MAX_STAGED_BYTES = 512L * 1024 * 1024
        private const val MAX_CHUNK_LOOKAHEAD = 64L

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        fun chunkIdBytes(blobId: String, index: Long): ByteArray {
            val prefix = "blob-chunk:$blobId:".toByteArray(Charsets.UTF_8)
            return prefix + ByteBuffer.allocate(8).putLong(index).array()
        }

        /** Rebuilds a manifest entity from the CBOR written by VaultImportService.buildManifest. */
        fun manifestFromCbor(cbor: ByteArray): VaultManifestEntity {
            val map = CanonicalCbor.decodeCanonical(cbor).asMap()
            return VaultManifestEntity(
                fileVersionId = map.bytes(3),
                fileId = map.bytes(2),
                parentVersionHash = null,
                scopeType = map.uint(10).toInt(),
                scopeOwnerMemberId = map.nullableBytes(14),
                folderPath = map.text(11),
                filename = map.text(5),
                mimeType = map.text(6),
                plainSizeBytes = map.uint(7).toLong(),
                cipherSizeBytes = map.uint(8).toLong(),
                cipherSha256 = map.bytes(9),
                blobId = map.text(4),
                writerDeviceId = map.bytes(12),
                createdAtMs = map.uint(13).toLong(),
                tombstone = 0,
                purgeAfterMs = null,
                manifestCbor = cbor.copyOf(),
                manifestHash = sha256(cbor),
            )
        }

        fun sealedDekFromPayload(payload: ByteArray): SealedDekEnvelopeEntity {
            val map = CanonicalCbor.decodeCanonical(payload).asMap()
            return SealedDekEnvelopeEntity(
                blobId = map.text(1),
                sealedDek = map.bytes(2),
                aadBytes = map.bytes(3),
                sealedAtMs = map.uint(4).toLong(),
            )
        }

        fun settingsFromPayload(payload: ByteArray): Map<String, String> {
            val map = CanonicalCbor.decodeCanonical(payload).asMap()
            val arr = map.array(1)
            val out = LinkedHashMap<String, String>()
            for (item in arr) {
                val pair = (item as com.svaka.messenger.wire.CborValue.Arr).items
                require(pair.size == 2) { "settings pair must have 2 entries" }
                val k = (pair[0] as com.svaka.messenger.wire.CborValue.Text).value
                val v = (pair[1] as com.svaka.messenger.wire.CborValue.Text).value
                out[k] = v
            }
            return out
        }
    }

    /** Bounded file-range stream for one blob chunk record. */
    private class ChunkInput(private val file: File, private val start: Long, private val length: Long) : InputStream() {
        private val delegate = FileInputStream(file).also { it.channel.position(start) }
        private var remaining = length

        override fun read(): Int {
            if (remaining <= 0) return -1
            val b = delegate.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val n = delegate.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n > 0) remaining -= n
            return n
        }

        override fun close() = delegate.close()
    }

    /**
     * Restore staging sink: nothing reaches the live DB until [commitRestore], which first
     * writes + hash-verifies blob files, then applies rows in one SQL transaction.
     * ROSTER_SNAPSHOT records are counted but deliberately never applied (live revocations win).
     */
    class StagingSink(
        private val database: SvakaDatabase,
        private val blobStore: LocalBlobStore,
        private val applySettings: (Map<String, String>) -> Unit,
        private val restoreEnvelopePublic: (() -> HybridEncrypt)? = null,
        private val onEnvelopeKeysetRestored: ((ByteArray) -> Unit)? = null,
    ) : BackupRestoreSink {
        private val manifests = ArrayList<VaultManifestEntity>()
        private val sealedDeks = ArrayList<SealedDekEnvelopeEntity>()
        private val blobMetas = LinkedHashMap<String, BlobEntity>()
        private val blobChunks = HashMap<String, MutableMap<Long, ByteArray>>()
        private var settings: Map<String, String> = emptyMap()
        private var envelopeKeysetBytes: ByteArray? = null
        private var stagedBytes = 0L
        private var rosterSnapshotsSeen = 0

        override fun beginRestore(header: BackupHeader) = Unit

        override fun writeRecord(type: BackupRecordType, itemId: ByteArray, payload: ByteArray, recordIndex: Long) {
            stagedBytes += payload.size
            check(stagedBytes <= MAX_STAGED_BYTES) { "backup staging exceeds ${MAX_STAGED_BYTES} bytes" }
            when (type) {
                BackupRecordType.PERSONAL_VAULT_MANIFEST, BackupRecordType.SHARED_VAULT_MANIFEST ->
                    manifests += manifestFromCbor(payload)

                BackupRecordType.SEALED_DEK_ENVELOPE -> sealedDeks += sealedDekFromPayload(payload)

                BackupRecordType.SETTINGS_SELF_SYNC -> settings = settingsFromPayload(payload)

                BackupRecordType.VAULT_ENVELOPE_KEYSET -> {
                    envelopeKeysetBytes?.fill(0)
                    envelopeKeysetBytes = payload.copyOf()
                }

                BackupRecordType.BLOB_CHUNK -> {
                    val meta = runCatching {
                        val map = CanonicalCbor.decodeCanonical(payload).asMap()
                        val blobId = map.text(1)
                        require(itemIdMatchesMeta(itemId, blobId)) { "blob meta itemId mismatch" }
                        BlobEntity(
                            blobId = blobId,
                            cipherSha256 = map.bytes(2),
                            sizeBytes = map.uint(3).toLong(),
                            committedAtMs = map.uint(5).toLong(),
                        )
                    }.getOrNull()
                    if (meta != null) {
                        blobMetas[meta.blobId] = meta
                        blobChunks.getOrPut(meta.blobId) { HashMap() }
                    } else {
                        // Data chunk: sequential expectedIndex first, bounded lookahead <= 64 (no brute-force DoS).
                        var matchedOwner: String? = null
                        var matchedIndex = -1L
                        for (blobId in blobMetas.keys) {
                            val idx = findChunkIndex(itemId, blobId)
                            if (idx != null) {
                                matchedOwner = blobId
                                matchedIndex = idx
                                break
                            }
                        }
                        val owner = matchedOwner ?: throw BackupException(ErrorCode.WIRE_MALFORMED, "blob chunk without meta")
                        val chunks = blobChunks.getOrPut(owner) { HashMap() }
                        check(!chunks.containsKey(matchedIndex)) { "duplicate blob chunk index $matchedIndex" }
                        chunks[matchedIndex] = payload.copyOf()
                    }
                }

                BackupRecordType.ROSTER_SNAPSHOT -> rosterSnapshotsSeen++

                BackupRecordType.MESSAGE_HISTORY -> Unit // authenticated/staged; not applied by this sink
            }
        }

        private fun itemIdMatchesMeta(itemId: ByteArray, blobId: String): Boolean =
            sha256("blob-meta:$blobId".toByteArray(Charsets.UTF_8)).contentEquals(itemId)

        private var chunkOwnerCache: HashMap<String, Pair<String, Long>>? = null
        private var chunkOwnerCacheBlobCount: Int = 0

        private fun rebuildChunkOwnerCache() {
            val cache = HashMap<String, Pair<String, Long>>()
            for (blobId in blobMetas.keys) {
                val base = blobChunks[blobId]?.size?.toLong() ?: 0L
                for (delta in 0L..MAX_CHUNK_LOOKAHEAD) {
                    val idx = base + delta
                    val id = sha256(chunkIdBytes(blobId, idx))
                    cache[id.joinToString("") { "%02x".format(it.toInt() and 0xff) }] = blobId to idx
                }
            }
            chunkOwnerCache = cache
            chunkOwnerCacheBlobCount = blobMetas.size
        }

        private fun findChunkIndex(itemId: ByteArray, blobId: String): Long? {
            val cache = chunkOwnerCache
            if (cache == null || chunkOwnerCacheBlobCount != blobMetas.size) rebuildChunkOwnerCache()
            val key = itemId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
            val cached = chunkOwnerCache!![key] ?: return null
            if (cached.first != blobId) return null
            return cached.second
        }

        override fun commitRestore() {
            try {
                // 1) Write + verify blob files before any DB mutation.
                val written = ArrayList<File>()
                try {
                    for ((blobId, entity) in blobMetas) {
                        require(!blobId.contains('/') && !blobId.contains('\\') && !blobId.contains("..") && blobId.isNotBlank()) { "invalid blobId" }
                        val chunks = blobChunks[blobId] ?: throw BackupException(ErrorCode.WIRE_MALFORMED, "blob $blobId has no chunks")
                        val ordered = chunks.entries.sortedBy { it.key }
                        require(ordered.map { it.key } == (0 until ordered.size).map { it.toLong() }) { "blob $blobId chunk gap" }
                        val target = File(blobStore.committedDir, "$blobId.svblob")
                        require(!target.exists()) { "committed blob already exists: $blobId" }
                        written += target
                        val digest = MessageDigest.getInstance("SHA-256")
                        var total = 0L
                        target.outputStream().use { out ->
                            for ((_, bytes) in ordered) {
                                out.write(bytes)
                                digest.update(bytes)
                                total += bytes.size
                            }
                        }
                        require(total == entity.sizeBytes) { "blob $blobId size mismatch" }
                        require(digest.digest().contentEquals(entity.cipherSha256)) { "blob $blobId SHA-256 mismatch" }
                    }
                } catch (e: Exception) {
                    written.forEach { runCatching { it.delete() } }
                    throw e
                }
                try {
                    // 1b) Re-seal DEKs to the restoring device's envelope public key, using the
                    // backed-up envelope private keyset (present only inside the authenticated
                    // container). On fresh install without a local keypair yet, hand keysetBytes
                    // to the caller callback before zeroizing.
                    val keysetBytes = envelopeKeysetBytes
                    val newEnvelopePublic = restoreEnvelopePublic?.invoke()
                    if (keysetBytes != null && newEnvelopePublic != null && sealedDeks.isNotEmpty()) {
                        val oldPrivate = CleartextKeysetHandle.parseFrom(keysetBytes)
                        val oldDecrypt = VaultCrypto.hybridDecrypt(oldPrivate)
                        val resealed = sealedDeks.map { sealed ->
                            val dek = VaultCrypto.openDek(oldDecrypt, sealed.blobId, sealed.sealedDek)
                            try {
                                val newSealed = VaultCrypto.sealDek(newEnvelopePublic, sealed.blobId, dek)
                                sealed.copy(sealedDek = newSealed)
                            } finally {
                                dek.fill(0)
                            }
                        }
                        sealedDeks.clear()
                        sealedDeks.addAll(resealed)
                    } else if (keysetBytes != null && newEnvelopePublic == null) {
                        onEnvelopeKeysetRestored?.invoke(keysetBytes.copyOf())
                    }
                    // 2) One SQL transaction for all rows.
                    database.runInTransaction {
                        val dao = database.vaultDao()
                        for (entity in blobMetas.values) dao.insertBlobIfAbsent(entity)
                        for (sealed in sealedDeks) dao.upsertSealedDek(sealed)
                        for (manifest in manifests) {
                            if (manifest.scopeType != 1 && manifest.scopeType != 2) continue
                            if (manifest.scopeType == 2 && (manifest.scopeOwnerMemberId == null || manifest.scopeOwnerMemberId.size != 16)) continue
                            if (database.rosterDao().device(manifest.writerDeviceId)?.status != 1) continue
                            dao.insertManifestIfAbsent(manifest)
                            dao.insertBlobReferenceIfAbsent(
                                BlobReferenceEntity(
                                    SealedDekIntake.OWNER_VAULT_MANIFEST,
                                    manifest.fileId,
                                    manifest.blobId,
                                    manifest.createdAtMs,
                                ),
                            )
                        }
                    }
                    if (settings.isNotEmpty()) applySettings(settings)
                } catch (e: Exception) {
                    written.forEach { runCatching { it.delete() } }
                    throw e
                }
            } finally {
                envelopeKeysetBytes?.fill(0)
                envelopeKeysetBytes = null
            }
        }

        override fun abortRestore() {
            manifests.clear()
            sealedDeks.clear()
            blobMetas.clear()
            blobChunks.clear()
            settings = emptyMap()
            envelopeKeysetBytes?.fill(0)
            envelopeKeysetBytes = null
        }
    }
}
