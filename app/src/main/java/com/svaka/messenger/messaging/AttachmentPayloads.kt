package com.svaka.messenger.messaging

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.vault.crypto.BlobAAD
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.textMax
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn

/** Canonical `FILE_META` body (kind = 2): fields 1..7. Cipher sizes are ciphertext lengths (§8.3.10). */
data class FileMetaPayload(
    val blobId: String,
    val filename: String,
    val mimeType: String,
    val plainSizeBytes: Long,
    val cipherSizeBytes: Long,
    val cipherSha256: ByteArray,
) {
    init {
        require(BlobAAD.BLOB_ID_PATTERN.matches(blobId)) { "blobId must be canonical UUID" }
        require(filename.toByteArray(Charsets.UTF_8).size in 1..256) { "filename length invalid" }
        require(mimeType.toByteArray(Charsets.UTF_8).size in 1..128) { "mimeType length invalid" }
        require(plainSizeBytes >= 0 && cipherSizeBytes > 0) { "invalid sizes" }
        require(cipherSha256.size == 32) { "cipherSha256 must be 32 bytes" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, blobId)
            .put(3, filename)
            .put(4, mimeType)
            .put(5, plainSizeBytes.toULong())
            .put(6, cipherSizeBytes.toULong())
            .put(7, cipherSha256)
            .build(),
    )

    companion object {
        const val VERSION = 1
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7)

        fun decode(bytes: ByteArray): FileMetaPayload {
            if (bytes.size > 4096) throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "FileMetaPayload too large")
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "FileMeta CBOR invalid", e)
            }
            map.requireFields(FIELDS)
            map.uintIn(1, 1u, 1u)
            val plain = map.uint(5)
            val cipher = map.uint(6)
            if (plain > Long.MAX_VALUE.toULong() || cipher == 0UL || cipher > Long.MAX_VALUE.toULong()) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "FileMeta size overflow")
            }
            return try {
                FileMetaPayload(
                    blobId = map.textMax(2, 36),
                    filename = map.textMax(3, 256),
                    mimeType = map.textMax(4, 128),
                    plainSizeBytes = plain.toLong(),
                    cipherSizeBytes = cipher.toLong(),
                    cipherSha256 = map.bytesExact(7, 32),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid FileMeta fields: ${e.message}", e)
            }
        }
    }
}

/** Canonical `VOICE_NOTE_META` body (kind = 4): fields 1..9. AAC-LC baseline codec profile. */
data class VoiceNoteMetaPayload(
    val blobId: String,
    val durationMs: Long,
    val mimeType: String,
    val plainSizeBytes: Long,
    val cipherSizeBytes: Long,
    val cipherSha256: ByteArray,
    val sampleRateHz: Long,
    val channels: Long,
) {
    init {
        require(BlobAAD.BLOB_ID_PATTERN.matches(blobId)) { "blobId must be canonical UUID" }
        require(durationMs in 1..3_600_000L) { "durationMs out of bounds (max 1h)" }
        require(mimeType.toByteArray(Charsets.UTF_8).size in 1..128) { "mimeType length invalid" }
        require(plainSizeBytes > 0 && cipherSizeBytes > 0) { "invalid sizes" }
        require(cipherSha256.size == 32) { "cipherSha256 must be 32 bytes" }
        require(sampleRateHz == SAMPLE_RATE_HZ) { "voice codec profile is AAC 44.1kHz mono" }
        require(channels == CHANNELS_MONO) { "voice codec profile is mono" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, blobId)
            .put(3, durationMs.toULong())
            .put(4, mimeType)
            .put(5, plainSizeBytes.toULong())
            .put(6, cipherSizeBytes.toULong())
            .put(7, cipherSha256)
            .put(8, sampleRateHz.toULong())
            .put(9, channels.toULong())
            .build(),
    )

    companion object {
        const val VERSION = 1
        const val SAMPLE_RATE_HZ = 44_100L
        const val CHANNELS_MONO = 1L
        const val VOICE_MIME_TYPE = "audio/mp4"
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8, 9)

        fun decode(bytes: ByteArray): VoiceNoteMetaPayload {
            if (bytes.size > 4096) throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "VoiceNoteMeta too large")
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "VoiceNoteMeta CBOR invalid", e)
            }
            map.requireFields(FIELDS)
            map.uintIn(1, 1u, 1u)

            fun u64(f: Int): Long {
                val u = map.uint(f)
                if (u > Long.MAX_VALUE.toULong()) throw ProtocolException(ErrorCode.WIRE_MALFORMED, "field $f overflow")
                return u.toLong()
            }
            return try {
                VoiceNoteMetaPayload(
                    blobId = map.textMax(2, 36),
                    durationMs = u64(3),
                    mimeType = map.textMax(4, 128),
                    plainSizeBytes = u64(5),
                    cipherSizeBytes = u64(6),
                    cipherSha256 = map.bytesExact(7, 32),
                    sampleRateHz = u64(8),
                    channels = u64(9),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid VoiceNoteMeta fields: ${e.message}", e)
            }
        }
    }
}
