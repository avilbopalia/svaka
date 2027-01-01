package com.svaka.messenger.backup

import android.content.Context
import android.net.Uri
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.security.kdf.Argon2idKdf
import com.svaka.messenger.security.kdf.KdfParamsUnsafeException
import com.svaka.messenger.vault.crypto.VaultCrypto
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom

class BackupException(
    val code: ErrorCode,
    message: String,
    cause: Throwable? = null,
) : RuntimeException("${code.symbol} $message", cause)

enum class BackupRecordType(val code: Int) {
    SETTINGS_SELF_SYNC(1),
    PERSONAL_VAULT_MANIFEST(2),
    SHARED_VAULT_MANIFEST(3),
    MESSAGE_HISTORY(4),
    ROSTER_SNAPSHOT(5),
    BLOB_CHUNK(6),
    SEALED_DEK_ENVELOPE(7),
    VAULT_ENVELOPE_KEYSET(8),
    ;

    companion object {
        fun fromCode(code: Int): BackupRecordType? = entries.firstOrNull { it.code == code }
    }
}

data class BackupRecordSource(
    val type: BackupRecordType,
    val itemId: ByteArray,
    val sizeBytes: Long,
    val openPayload: () -> InputStream,
) {
    init {
        require(itemId.size == 32) { "itemId must be 32 bytes" }
        require(sizeBytes in 0..BackupContainer.MAX_RECORD_BYTES) { "record sizeBytes exceeds per-record cap" }
    }
}

data class BackupHeader(
    val argon2Salt: ByteArray,
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int,
    val scopeFlags: Int,
    val recordCount: Long,
    val plaintextLength: Long,
    val signature: ByteArray,
) {
    fun unsignedBytes(): ByteArray {
        val buf = ByteBufferHolder.allocate(HEADER_UNSIGNED_BYTES)
        return buf.put(MAGIC).putShort(FORMAT_VERSION.toShort()).put(argon2Salt).putInt(memoryKiB)
            .putInt(iterations).put(parallelism.toByte()).putShort(scopeFlags.toShort()).putInt(recordCount.toInt())
            .putLong(plaintextLength).array()
    }

    fun encode(): ByteArray = unsignedBytes() + signature

    fun associatedData(): ByteArray = MessageDigest.getInstance("SHA-256").digest(encode())

    companion object {
        val MAGIC: ByteArray = "SVABKP10".toByteArray(Charsets.US_ASCII)
        const val FORMAT_VERSION: Int = 1
        const val HEADER_UNSIGNED_BYTES = 49 // 8+2+16+4+4+1+2+4+8
        const val HEADER_BYTES = 113 // +64 signature
        const val SALT_BYTES = 16

        private object ByteBufferHolder {
            fun allocate(size: Int): java.nio.ByteBuffer = java.nio.ByteBuffer.allocate(size)
        }
    }
}

/** Source-staging destination for restore; caller commits staging into live DB only after success. */
interface BackupRestoreSink {
    fun beginRestore(header: BackupHeader)

    fun writeRecord(type: BackupRecordType, itemId: ByteArray, payload: ByteArray, recordIndex: Long)

    fun commitRestore()

    fun abortRestore()
}

data class BackupWriteResult(
    val bytesWritten: Long,
    val recordCount: Long,
    val plaintextBytes: Long,
    val sha256: ByteArray?,
)

data class BackupRestoreReport(
    val recordCount: Long,
    val totalPlaintextBytes: Long,
    val headerSignerKnown: Boolean,
    val warnings: List<String>,
)

/**
 * `.svbackup` encrypted container (productmap §8.3.10 exact byte layout + streaming restore).
 *
 * Outer 113-byte clear header (Ed25519 signed over first 49 bytes) → Tink `StreamingAead`
 * body (AAD = SHA-256(all 113 header bytes)) containing per-record framed
 * `type(2) || payloadLen(4) || itemId(32) || payload || recordSha256(32)` and a final
 * trailer record (`type = 0xFFFF`, `itemId = SHA-256(concat(recordSha256_i))`, payload =
 * `recordCount u64BE(8) || totalPlaintextBytes u64BE(8)`).
 *
 * KDF parameters are checked before Argon2id runs (`E-5006`). Restore never touches the live
 * DB directly: records stream one at a time into [BackupRestoreSink] staging and
 * `commitRestore()` is invoked only after authenticated EOF + trailer + hash + signature verify.
 */
class BackupContainer(
    private val kdf: (ByteArray, ByteArray, Argon2Params, Int) -> ByteArray = { p, s, prm, o ->
        Argon2idKdf.derive(p, s, prm, o)
    },
    private val random: SecureRandom = SecureRandom(),
    private val maxRecordBytes: Long = MAX_RECORD_BYTES,
) {
    data class WriteOptions(
        val passphrase: ByteArray,
        val scopeFlags: Int,
        val memoryKiB: Int = DEFAULT_MEMORY_KIB,
        val iterations: Int = DEFAULT_ITERATIONS,
        val transportSign: (ByteArray) -> ByteArray,
        val computeFileSha256: Boolean = false,
        val onProgress: (recordsDone: Long, plaintextBytesDone: Long) -> Boolean = { _, _ -> true },
    )

    fun write(file: File, records: List<BackupRecordSource>, options: WriteOptions): BackupWriteResult {
        var result: BackupWriteResult? = null
        FileOutputStream(file).use { fos ->
            result = write(fos, records, options)
        }
        return result!!
    }

    fun write(
        sink: OutputStream,
        records: List<BackupRecordSource>,
        options: WriteOptions,
    ): BackupWriteResult {
        require(records.size.toLong() <= MAX_RECORD_COUNT) { "too many backup records" }
        if (options.passphrase.size !in MIN_PASSPHRASE_BYTES..MAX_PASSPHRASE_BYTES) {
            throw BackupException(ErrorCode.WIRE_MALFORMED, "backup passphrase length out of bounds")
        }
        try {
            Argon2Params.forBackupHeader(options.memoryKiB, options.iterations, 1)
        } catch (e: KdfParamsUnsafeException) {
            throw BackupException(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, e.message ?: "unsafe KDF params", e)
        }
        // Count & expected plaintext bytes computed from source metadata without reading payloads.
        var expectedPlaintext = TRAILER_FRAME_BYTES
        var recordCount = 0L
        for (r in records) {
            if (r.sizeBytes > maxRecordBytes) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "record exceeds cap")
            expectedPlaintext += RECORD_FIXED_BYTES + r.sizeBytes
            recordCount++
        }
        require(expectedPlaintext > 0)
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val unsignedHeader = run {
            val bb = java.nio.ByteBuffer.allocate(BackupHeader.HEADER_UNSIGNED_BYTES)
            bb.put(BackupHeader.MAGIC).putShort(BackupHeader.FORMAT_VERSION.toShort()).put(salt)
                .putInt(options.memoryKiB).putInt(options.iterations).put(1.toByte())
                .putShort(options.scopeFlags.toShort()).putInt(recordCount.toInt()).putLong(expectedPlaintext)
            bb.array()
        }
        val sig = options.transportSign(unsignedHeader)
        if (sig.size != 64) throw BackupException(ErrorCode.WIRE_MALFORMED, "header signature must be 64B Ed25519")
        val header = BackupHeader(
            salt, options.memoryKiB, options.iterations, 1, options.scopeFlags, recordCount, expectedPlaintext, sig,
        )
        val headerBytes = header.encode()
        val counting = object : java.io.FilterOutputStream(sink) {
            var count = 0L

            override fun write(b: Int) {
                out.write(b)
                count++
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                out.write(b, off, len)
                count += len
            }

            override fun close() {
                flush()
            }
        }
        val digestOut = java.security.DigestOutputStream(counting, MessageDigest.getInstance("SHA-256"))
        digestOut.write(headerBytes)
        val aad = header.associatedData()
        val keyset = PassphraseStreamingKeys.deriveKeyset(
            options.passphrase, salt, Argon2Params(options.memoryKiB, options.iterations, 1), kdf,
        )
        val primitive = VaultCrypto.streamingPrimitive(keyset)
        val stream = try {
            primitive.newEncryptingStream(digestOut, aad)
        } catch (e: Exception) {
            throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "failed to open encryption stream", e)
        }
        var totalPlain = 0L
        var done = 0L
        val recordHashes = MessageDigest.getInstance("SHA-256")
        try {
            for (r in records) {
                val (_, payloadHash) = writeRecordToStream(stream, r)
                recordHashes.update(payloadHash)
                totalPlain += RECORD_FIXED_BYTES + r.sizeBytes
                done++
                if (!options.onProgress(done, totalPlain)) {
                    throw BackupException(ErrorCode.STORAGE_TX_ABORTED, "backup cancelled by user")
                }
            }
            // Trailer: itemId = SHA-256(concat(recordSha256_i)).
            val chainHash = recordHashes.digest()
            val trailerPayload = java.nio.ByteBuffer.allocate(16).putLong(done).putLong(expectedPlaintext).array()
            writeRawRecord(stream, TRAILER_TYPE, trailerPayload, chainHash)
            totalPlain += TRAILER_FRAME_BYTES
            if (totalPlain != expectedPlaintext) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "plaintext byte count mismatch")
            stream.close()
        } catch (e: Exception) {
            runCatching { stream.close() }
            throw if (e is BackupException) e else BackupException(ErrorCode.BACKUP_AUTH_FAILED, "backup write failed", e)
        }
        digestOut.flush()
        return BackupWriteResult(counting.count, done, totalPlain, null)
    }

    /** Post-write verification pass on disk; only commits staging if every check passes. */
    fun writeAndVerifyPostPass(
        file: File,
        records: List<BackupRecordSource>,
        options: WriteOptions,
        expectedTransportPub: ByteArray?,
        staging: BackupRestoreSink,
    ): BackupRestoreReport {
        write(file, records, options)
        val report = verifyBackup(file, options.passphrase, staging, expectedTransportPub)
        require(report.recordCount == optionsExpectedCount(records)) { "post-pass record count mismatch" }
        return report
    }

    private fun optionsExpectedCount(records: List<BackupRecordSource>): Long = records.size.toLong()

    fun verifyBackup(
        file: File,
        passphrase: ByteArray,
        sink: BackupRestoreSink,
        expectedTransportPub: ByteArray? = null,
        allowUnknownSigner: Boolean = true,
    ): BackupRestoreReport {
        if (file.length() > MAX_BACKUP_FILE_BYTES) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "backup file exceeds 2 GB cap")
        FileInputStream(file).use { fis -> return verifyBackup(fis, passphrase, sink, expectedTransportPub, allowUnknownSigner) }
    }

    fun verifyBackup(
        source: InputStream,
        passphrase: ByteArray,
        sink: BackupRestoreSink,
        expectedTransportPub: ByteArray? = null,
        allowUnknownSigner: Boolean = true,
    ): BackupRestoreReport {
        val header = readHeader(source)
        val warnings = ArrayList<String>()
        val headerSignerKnown = if (expectedTransportPub != null) {
            val ok = Ed25519Transport.verify(expectedTransportPub, header.unsignedBytes(), header.signature)
            if (!ok) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "header signature verification failed")
            true
        } else {
            false
        }
        if (!headerSignerKnown) {
            if (!allowUnknownSigner) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "header signer unknown and not allowed")
            warnings.add("headerSignature unverified (unknown exporting transport key); content still authenticated by passphrase AEAD")
        }

        var sinkStarted = false
        try {
            val keyset = PassphraseStreamingKeys.deriveKeyset(
                passphrase, header.argon2Salt, Argon2Params(header.memoryKiB, header.iterations, 1), kdf,
            )
            val primitive = VaultCrypto.streamingPrimitive(keyset)
            val dec = try {
                primitive.newDecryptingStream(source, header.associatedData())
            } catch (e: Exception) {
                throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "backup stream authentication failed", e)
            }
            sink.beginRestore(header)
            sinkStarted = true
            val data = ExactDataInput(dec)
            val recordHashes = MessageDigest.getInstance("SHA-256")
            var seenRecords = 0L
            var totalPlain = 0L
            var trailerSeen = false

            while (!trailerSeen) {
                val typeCode = data.readU16()
                val payloadLen = data.readU32()
                val itemId = data.readN(32)
                if (payloadLen > maxRecordBytes || payloadLen < 0) {
                    throw BackupException(ErrorCode.FRAME_TOO_LARGE, "record length $payloadLen exceeds cap")
                }
                val payload = data.readN(payloadLen.toInt())
                val expectedHash = data.readN(32)
                val computedHash = computeRecordHash(typeCode, payloadLen, itemId, payload)
                if (!MessageDigest.isEqual(computedHash, expectedHash)) {
                    throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "record $seenRecords SHA-256 mismatch")
                }
                if (typeCode == TRAILER_TYPE) {
                    if (payloadLen != 16L) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "bad trailer length")
                    val bb = java.nio.ByteBuffer.wrap(payload)
                    val countInTrailer = bb.long
                    val plainInTrailer = bb.long
                    if (countInTrailer != seenRecords || countInTrailer != header.recordCount) {
                        throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "trailer recordCount mismatch")
                    }
                    val totalFramed = totalPlain + TRAILER_FRAME_BYTES
                    if (plainInTrailer != totalFramed || header.plaintextLength != totalFramed) {
                        throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "trailer plaintextLength mismatch")
                    }
                    if (!MessageDigest.isEqual(itemId, recordHashes.digest())) {
                        throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "canonical record hash chain mismatch")
                    }
                    trailerSeen = true
                } else {
                    val type = BackupRecordType.fromCode(typeCode)
                        ?: throw BackupException(ErrorCode.WIRE_MALFORMED, "unknown record type $typeCode")
                    if (itemId.contentEquals(ZERO32)) throw BackupException(ErrorCode.WIRE_MALFORMED, "zero itemId on data record")
                    recordHashes.update(expectedHash)
                    totalPlain += RECORD_FIXED_BYTES + payloadLen
                    sink.writeRecord(type, itemId, payload, seenRecords)
                    seenRecords++
                    if (seenRecords > MAX_RECORD_COUNT) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "record count cap exceeded")
                }
                // Ownership of freshly allocated `payload` passes to BackupRestoreSink.writeRecord.
            }
            // Must be authenticated EOF right after trailer — no trailing plaintext/ciphertext.
            if (data.readByteOrMinusOne() != -1) {
                throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "trailing plaintext after trailer")
            }

            runCatching { dec.close() }
            sink.commitRestore()
            return BackupRestoreReport(seenRecords, totalPlain, headerSignerKnown, warnings)
        } catch (e: Exception) {
            if (sinkStarted) runCatching { sink.abortRestore() }
            throw when (e) {
                is BackupException -> e
                else -> BackupException(ErrorCode.BACKUP_AUTH_FAILED, "backup restore failed authentication: ${e.message}", e)
            }
        }
    }

    fun readHeader(source: InputStream): BackupHeader {
        val head = ByteArray(BackupHeader.HEADER_BYTES)
        readFully(source, head)
        val bb = java.nio.ByteBuffer.wrap(head)
        val magic = ByteArray(8).also { bb.get(it) }
        if (!magic.contentEquals(BackupHeader.MAGIC)) throw BackupException(ErrorCode.WIRE_MALFORMED, "bad .svbackup magic")
        val ver = bb.short.toInt() and 0xffff
        if (ver != BackupHeader.FORMAT_VERSION) throw BackupException(ErrorCode.PROTOCOL_VERSION_UNSUPPORTED, "unsupported backup format $ver")
        val salt = ByteArray(16).also { bb.get(it) }
        val memKiB = bb.int
        val iterations = bb.int
        val parallelism = bb.get().toInt() and 0xff
        val scopeFlags = bb.short.toInt() and 0xffff
        val recordCount = bb.int.toLong() and 0xffffffffL
        val plainLength = bb.long
        val sig = ByteArray(64).also { bb.get(it) }
        // Safety bounds checked BEFORE running Argon2id (anti-OOM).
        try {
            Argon2Params.forBackupHeader(memKiB, iterations, parallelism)
        } catch (e: KdfParamsUnsafeException) {
            throw BackupException(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, e.message ?: "unsafe KDF params", e)
        }
        if (recordCount > MAX_RECORD_COUNT || plainLength < TRAILER_FRAME_BYTES || plainLength > MAX_BACKUP_FILE_BYTES * 2) {
            throw BackupException(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, "unsafe recordCount/plaintextLength bounds in header")
        }
        return BackupHeader(salt, memKiB, iterations, parallelism, scopeFlags, recordCount, plainLength, sig)
    }

    fun writeToSaf(context: Context, uri: Uri, records: List<BackupRecordSource>, options: WriteOptions): BackupWriteResult {
        val out = context.contentResolver.openOutputStream(uri, "w")
            ?: throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "cannot open SAF destination")
        out.use { return write(it, records, options) }
    }

    private fun writeRecordToStream(stream: OutputStream, r: BackupRecordSource): Pair<ByteArray, ByteArray> {
        val input = r.openPayload()
        val payloadBuf = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var readTotal = 0L
        try {
            input.use { src ->
                while (true) {
                    val n = src.read(buf)
                    if (n < 0) break
                    readTotal += n
                    if (readTotal > r.sizeBytes || readTotal > maxRecordBytes) {
                        throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "record source exceeded declared size")
                    }
                    payloadBuf.write(buf, 0, n)
                }
            }
            if (readTotal != r.sizeBytes) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "record source size mismatch")
        } finally {
            buf.fill(0)
        }
        val payload = payloadBuf.toByteArray()
        val header = java.nio.ByteBuffer.allocate(6).putShort(r.type.code.toShort()).putInt(payload.size).array()
        val hash = computeRecordHash(r.type.code, payload.size.toLong(), r.itemId, payload)
        stream.write(header)
        stream.write(r.itemId)
        stream.write(payload)
        stream.write(hash)
        payload.fill(0)
        return header to hash
    }

    private fun writeRawRecord(stream: OutputStream, typeCode: Int, payload: ByteArray, itemId: ByteArray) {
        stream.write(java.nio.ByteBuffer.allocate(6).putShort(typeCode.toShort()).putInt(payload.size).array())
        stream.write(itemId)
        stream.write(payload)
        stream.write(computeRecordHash(typeCode, payload.size.toLong(), itemId, payload))
    }

    companion object {
        const val TRAILER_TYPE = 0xFFFF
        const val RECORD_FIXED_BYTES = 70L // 2 + 4 + 32 + 32
        const val TRAILER_FRAME_BYTES = 86L // RECORD_FIXED_BYTES + 16
        const val MAX_RECORD_BYTES = 64L * 1024 * 1024
        const val MAX_RECORD_COUNT = 2_000_000L
        const val MAX_BACKUP_FILE_BYTES = 2L * 1024 * 1024 * 1024
        const val MIN_PASSPHRASE_BYTES = 12
        const val MAX_PASSPHRASE_BYTES = 1024
        const val DEFAULT_MEMORY_KIB = 64 * 1024
        const val DEFAULT_ITERATIONS = 3
        private val ZERO32 = ByteArray(32)

        private fun computeRecordHash(typeCode: Int, len: Long, itemId: ByteArray, payload: ByteArray): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(java.nio.ByteBuffer.allocate(6).putShort(typeCode.toShort()).putInt(len.toInt()).array())
            md.update(itemId)
            md.update(payload)
            return md.digest()
        }

        internal fun readFully(source: InputStream, target: ByteArray) {
            var off = 0
            while (off < target.size) {
                val n = source.read(target, off, target.size - off)
                if (n < 0) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "unexpected end of backup stream")
                off += n
            }
        }
    }

    private class ExactDataInput(private val input: InputStream) {
        fun readU16(): Int {
            val b = ByteArray(2)
            readFully(input, b)
            return ((b[0].toInt() and 0xff) shl 8) or (b[1].toInt() and 0xff)
        }

        fun readU32(): Long {
            val b = ByteArray(4)
            readFully(input, b)
            return java.nio.ByteBuffer.wrap(b).int.toLong() and 0xffffffffL
        }

        fun readN(n: Int): ByteArray {
            if (n < 0 || n.toLong() > MAX_RECORD_BYTES) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "bad read size $n")
            val out = ByteArray(n)
            readFully(input, out)
            return out
        }

        fun readByteOrMinusOne(): Int = input.read()
    }
}
