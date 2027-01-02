package com.svaka.messenger.sync

import com.svaka.messenger.backup.BackupException
import com.svaka.messenger.backup.PassphraseStreamingKeys
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.security.kdf.Argon2idKdf
import com.svaka.messenger.vault.crypto.VaultCrypto
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom

data class UsbSyncBundleStats(val envelopeCount: Long, val plaintextBytes: Long, val fileBytes: Long)

/**
 * `.svsync` offline USB bundle (productmap §8.3.10 exact format):
 *
 * ```
 * magic[6]="SVSYN1" || flags[1] (bit0 = passphraseEncrypted) || headerLength[2] BE
 * || envelopeCount[4] BE || manifestHash[32]
 * || [salt(16) || memoryKiB(4) || iterations(4) || parallelism(1)=1]  // only when flag0 set
 * ```
 * `headerLength` counts bytes following the `headerLength` field (36 or 61).
 * `manifestHash = SHA-256(concat(SHA-256(recordBytes_i)))`.
 * Records are length-prefixed (`u32 BE length + bytes`). KDF params are checked before Argon2id
 * runs; Argon2 salt input = `"SVAKA/v1/svsync-kdf\0" || salt16` (domain-separated label).
 */
class UsbSyncBundle(
    private val kdf: (ByteArray, ByteArray, Argon2Params, Int) -> ByteArray = { p, s, prm, o ->
        Argon2idKdf.derive(p, s, prm, o)
    },
    private val random: SecureRandom = SecureRandom(),
    private val maxRecordBytes: Int = DEFAULT_MAX_RECORD_BYTES,
) {
    fun write(
        sink: OutputStream,
        encryptedWithPassphrase: ByteArray?,
        envelopes: List<ByteArray>,
        memoryKiB: Int = DEFAULT_MEMORY_KIB,
        iterations: Int = DEFAULT_ITERATIONS,
    ): UsbSyncBundleStats {
        if (envelopes.size > MAX_ENVELOPE_COUNT) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "bundle envelope count exceeds cap")
        for (e in envelopes) {
            if (e.isEmpty() || e.size > maxRecordBytes) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "bundle record size out of range")
        }
        val encrypted = encryptedWithPassphrase != null
        val flags = if (encrypted) 1 else 0
        val headerFieldsLen = 36 + (if (encrypted) KDF_BLOCK_BYTES else 0)
        val salt = if (encrypted) ByteArray(16).also { random.nextBytes(it) } else ByteArray(0)
        val headerNoSig = java.nio.ByteBuffer.allocate(9 + headerFieldsLen)
            .put(MAGIC).put(flags.toByte()).putShort(headerFieldsLen.toShort())
            .array()
        val bb = java.nio.ByteBuffer.wrap(headerNoSig)
        bb.position(9)
        bb.putInt(envelopes.size)
        bb.put(manifestHash(envelopes))
        if (encrypted) {
            bb.put(salt)
            bb.putInt(memoryKiB)
            bb.putInt(iterations)
            bb.put(1.toByte())
        }
        val headerBytes = bb.array()
        sink.write(headerBytes)

        val plainTotal = envelopes.sumOf { 4L + it.size }
        if (encrypted) {
            if (encryptedWithPassphrase!!.size !in 8..1024) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "invalid passphrase length")
            validateSyncKdfBounds(memoryKiB, iterations, 1)
            val stream = openEncryptStream(sink, headerBytes, passphrase = encryptedWithPassphrase, salt16 = salt, memoryKiB = memoryKiB, iterations = iterations)
            try {
                writeRecordsTo(stream, envelopes)
                stream.close()
            } catch (e: Exception) {
                runCatching { stream.close() }
                throw if (e is BackupException) e else BackupException(ErrorCode.BACKUP_AUTH_FAILED, "bundle encryption failed", e)
            }
        } else {
            writeRecordsTo(sink, envelopes)
        }
        sink.flush()
        return UsbSyncBundleStats(envelopes.size.toLong(), plainTotal, headerBytes.size.toLong())
    }

    fun writeFile(file: File, passphrase: ByteArray?, envelopes: List<ByteArray>, memoryKiB: Int = DEFAULT_MEMORY_KIB, iterations: Int = DEFAULT_ITERATIONS): UsbSyncBundleStats {
        var stats: UsbSyncBundleStats? = null
        FileOutputStream(file).use { fos ->
            stats = write(fos, passphrase, envelopes, memoryKiB, iterations)
        }
        return stats!!.copy(fileBytes = file.length())
    }

    fun read(
        source: InputStream,
        passphrase: ByteArray?,
        expectedSourceLength: Long? = null,
        onRecord: (index: Int, envelopeBytes: ByteArray) -> Unit,
    ): UsbSyncBundleStats {
        if (expectedSourceLength != null && expectedSourceLength > MAX_BUNDLE_BYTES) {
            throw BackupException(ErrorCode.FRAME_TOO_LARGE, "bundle exceeds 2 GB hard cap")
        }
        val prefix = ByteArray(9)
        readFully(source, prefix)
        if (!prefix.copyOfRange(0, 6).contentEquals(MAGIC)) throw BackupException(ErrorCode.WIRE_MALFORMED, "bad .svsync magic")
        val flags = prefix[6].toInt() and 0xff
        val encrypted = (flags and 1) != 0
        if (flags and 0xFE != 0) throw BackupException(ErrorCode.WIRE_MALFORMED, "unsupported bundle flags $flags")
        val headerFieldsLen = ((prefix[7].toInt() and 0xff) shl 8) or (prefix[8].toInt() and 0xff)
        val expectedLen = 36 + (if (encrypted) KDF_BLOCK_BYTES else 0)
        if (headerFieldsLen != expectedLen) throw BackupException(ErrorCode.WIRE_MALFORMED, "headerLength $headerFieldsLen != $expectedLen")
        val fields = ByteArray(headerFieldsLen)
        readFully(source, fields)
        val fb = java.nio.ByteBuffer.wrap(fields)
        val countUnsigned = fb.int.toLong() and 0xffffffffL
        val manifestHash = ByteArray(32).also { fb.get(it) }
        if (countUnsigned > MAX_ENVELOPE_COUNT) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "envelopeCount exceeds 50,000 cap")

        var memKiB = 0
        var iterations = 0
        var salt16: ByteArray? = null
        if (encrypted) {
            val salt = ByteArray(16).also { fb.get(it) }
            memKiB = fb.int
            iterations = fb.int
            val p = fb.get().toInt() and 0xff
            validateSyncKdfBounds(memKiB, iterations, p)
            salt16 = salt
        }
        val fullHeader = prefix + fields

        val recordIn: InputStream = if (encrypted) {
            if (passphrase == null) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "passphrase required for encrypted bundle")
            val keyset = PassphraseStreamingKeys.deriveKeyset(
                passphrase, syncSaltInput(salt16!!), Argon2Params(memKiB, iterations, 1), kdf,
            )
            try {
                VaultCrypto.streamingPrimitive(keyset).newDecryptingStream(source, sha256(fullHeader))
            } catch (e: Exception) {
                throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "bundle payload decryption failed (wrong passphrase or tampered header)", e)
            }
        } else {
            source
        }

        val digestOfDigests = MessageDigest.getInstance("SHA-256")
        var readCount = 0L
        var plainBytes = 0L
        val lenBuf = ByteArray(4)
        try {
            while (readCount < countUnsigned) {
                readFully(recordIn, lenBuf)
                val len = ((lenBuf[0].toInt() and 0xff) shl 24) or ((lenBuf[1].toInt() and 0xff) shl 16) or
                    ((lenBuf[2].toInt() and 0xff) shl 8) or (lenBuf[3].toInt() and 0xff)
                if (len <= 0 || len > maxRecordBytes) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "record length $len out of bounds")
                val rec = ByteArray(len)
                readFully(recordIn, rec)
                plainBytes += 4L + len
                if (plainBytes > MAX_BUNDLE_BYTES) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "bundle exceeds 2 GB cap")
                digestOfDigests.update(sha256(rec))
                onRecord(readCount.toInt(), rec)
                readCount++
            }
            // No extra record bytes beyond declared count.
            if (recordIn.read() != -1) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "extra bytes after declared envelopeCount")
        } catch (e: Exception) {
            throw if (e is BackupException) e else BackupException(ErrorCode.BACKUP_AUTH_FAILED, "bundle read/auth failed: ${e.message}", e)
        } finally {
            if (encrypted) runCatching { recordIn.close() }
        }
        if (!MessageDigest.isEqual(digestOfDigests.digest(), manifestHash)) {
            throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "bundle manifestHash mismatch")
        }
        return UsbSyncBundleStats(readCount, plainBytes, if (expectedSourceLength != null) expectedSourceLength else -1L)
    }

    fun readFile(file: File, passphrase: ByteArray?, onRecord: (index: Int, envelopeBytes: ByteArray) -> Unit): UsbSyncBundleStats {
        if (file.length() > MAX_BUNDLE_BYTES) throw BackupException(ErrorCode.FRAME_TOO_LARGE, "bundle exceeds 2 GB cap")
        FileInputStream(file).use { return read(it, passphrase, file.length(), onRecord) }
    }

    private fun openEncryptStream(sink: OutputStream, headerBytes: ByteArray, passphrase: ByteArray, salt16: ByteArray, memoryKiB: Int, iterations: Int): OutputStream {
        val keyset = PassphraseStreamingKeys.deriveKeyset(
            passphrase, syncSaltInput(salt16), Argon2Params(memoryKiB, iterations, 1), kdf,
        )
        return try {
            VaultCrypto.streamingPrimitive(keyset).newEncryptingStream(sink, sha256(headerBytes))
        } catch (e: Exception) {
            throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "bundle stream init failed", e)
        }
    }

    private fun writeRecordsTo(out: OutputStream, envelopes: List<ByteArray>) {
        for (e in envelopes) {
            out.write(
                byteArrayOf(
                    ((e.size ushr 24) and 0xff).toByte(), ((e.size ushr 16) and 0xff).toByte(),
                    ((e.size ushr 8) and 0xff).toByte(), (e.size and 0xff).toByte(),
                )
            )
            out.write(e)
        }
    }

    private fun manifestHash(envelopes: List<ByteArray>): ByteArray {
        val outer = MessageDigest.getInstance("SHA-256")
        val inner = MessageDigest.getInstance("SHA-256")
        for (e in envelopes) outer.update(inner.digest(e))
        return outer.digest()
    }

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    companion object {
        val MAGIC: ByteArray = "SVSYN1".toByteArray(Charsets.US_ASCII)
        const val KDF_BLOCK_BYTES = 25
        const val MAX_ENVELOPE_COUNT = 50_000L
        const val MAX_BUNDLE_BYTES = 2L * 1024 * 1024 * 1024
        const val DEFAULT_MAX_RECORD_BYTES = 2 * 1024 * 1024
        const val SYNC_MIN_MEMORY_KIB = 8 * 1024
        const val SYNC_MAX_MEMORY_KIB = 256 * 1024
        const val SYNC_MIN_ITERATIONS = 2
        const val SYNC_MAX_ITERATIONS = 10
        const val DEFAULT_MEMORY_KIB = 32 * 1024
        const val DEFAULT_ITERATIONS = 3
        val KDF_SALT_LABEL: ByteArray = "SVAKA/v1/svsync-kdf\u0000".toByteArray(Charsets.US_ASCII)

        fun syncSaltInput(salt16: ByteArray): ByteArray {
            require(salt16.size == 16) { "bundle salt16 must be 16 bytes" }
            return KDF_SALT_LABEL + salt16
        }

        fun validateSyncKdfBounds(memoryKiB: Int, iterations: Int, parallelism: Int) {
            if (memoryKiB !in SYNC_MIN_MEMORY_KIB..SYNC_MAX_MEMORY_KIB ||
                iterations !in SYNC_MIN_ITERATIONS..SYNC_MAX_ITERATIONS || parallelism != 1
            ) {
                throw BackupException(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, "E-5006 .svsync Argon2 params out of safe bounds")
            }
        }

        private fun readFully(input: InputStream, out: ByteArray) {
            var off = 0
            while (off < out.size) {
                val n = input.read(out, off, out.size - off)
                if (n < 0) throw BackupException(ErrorCode.BACKUP_AUTH_FAILED, "unexpected EOF in bundle")
                off += n
            }
        }
    }
}
