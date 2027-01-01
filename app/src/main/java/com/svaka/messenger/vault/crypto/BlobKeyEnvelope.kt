package com.svaka.messenger.vault.crypto

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.text
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn

/**
 * Canonical `BlobAAD { domainTag, blobId, creatorDeviceId, formatVersion }` (§8.3.10).
 * Encoded once at encryption time and persisted verbatim in `sealed_dek_envelopes.aad_bytes`;
 * every file stream encryption/decryption uses those exact stored bytes as StreamingAead AAD.
 */
data class BlobAAD(
    val domainTag: String = DOMAIN_TAG_TEXT,
    val blobId: String,
    val creatorDeviceId: ByteArray,
    val formatVersion: Long = 1L,
) {
    init {
        require(domainTag == DOMAIN_TAG_TEXT) { "unsupported blob AAD domainTag" }
        require(BLOB_ID_PATTERN.matches(blobId)) { "blobId must be lowercase canonical UUID (36 chars)" }
        require(creatorDeviceId.size == 32) { "creatorDeviceId must be 32 bytes" }
        require(formatVersion == 1L) { "unsupported blob AAD formatVersion" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, domainTag)
            .put(2, blobId)
            .put(3, creatorDeviceId)
            .put(4, formatVersion)
            .build(),
    )

    companion object {
        const val DOMAIN_TAG_TEXT = "SVAKA/v1/blob-aad"
        private val FIELDS = setOf(1, 2, 3, 4)
        val BLOB_ID_PATTERN = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

        fun decode(bytes: ByteArray): BlobAAD {
            val map = decodeCanonicalMap(bytes)
            map.requireFields(FIELDS)
            return BlobAAD(
                domainTag = map.text(1),
                blobId = map.text(2),
                creatorDeviceId = map.bytesExact(3, 32),
                formatVersion = map.uintIn(4, 1u, 1u).toLong(),
            )
        }
    }
}

/**
 * `VaultFileKey` (MLS `AppEnvelope.kind = 16`) and `AttachmentKey` (`kind = 3`) share the exact
 * canonical payload (productmap §8.3.10):
 * `{blobId: String(36), dekBytes: ByteArray(32), aadBytes: ByteArray, cipherSha256: ByteArray(32), cipherSizeBytes: ULong}`.
 *
 * Canonical CBOR fields: `1 version, 2 blobId(text), 3 dekBytes, 4 aadBytes, 5 cipherSha256, 6 cipherSizeBytes`.
 * [dekBytes] is sensitive: callers transferring this object to sealed-DEK intake give up ownership
 * of the array, which is zeroized immediately after sealing.
 */
data class BlobKeyEnvelope(
    val blobId: String,
    val dekBytes: ByteArray,
    val aadBytes: ByteArray,
    val cipherSha256: ByteArray,
    val cipherSizeBytes: Long,
) {
    init {
        require(BlobAAD.BLOB_ID_PATTERN.matches(blobId)) { "blobId must be lowercase canonical 36-char UUID" }
        require(dekBytes.size == 32) { "DEK must be 32 bytes" }
        require(cipherSha256.size == 32) { "cipherSha256 must be 32 bytes" }
        require(cipherSizeBytes > 0) { "cipherSizeBytes must be positive (ciphertext length, never plaintext)" }
        // AAD must be canonical BlobAAD bytes for this blob (or non-empty explicit AAD matching blob).
        require(aadBytes.isNotEmpty() && aadBytes.size <= 512) { "aadBytes length invalid" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, blobId)
            .put(3, dekBytes)
            .put(4, aadBytes)
            .put(5, cipherSha256)
            .put(6, cipherSizeBytes)
            .build(),
    )

    fun aadDescriptor(): BlobAAD = BlobAAD.decode(aadBytes)

    fun wipeDek() {
        dekBytes.fill(0)
    }

    override fun equals(other: Any?): Boolean = other is BlobKeyEnvelope &&
        blobId == other.blobId && dekBytes.contentEquals(other.dekBytes) &&
        aadBytes.contentEquals(other.aadBytes) && cipherSha256.contentEquals(other.cipherSha256) &&
        cipherSizeBytes == other.cipherSizeBytes

    override fun hashCode(): Int = blobId.hashCode() + dekBytes.contentHashCode() * 31

    companion object {
        const val VERSION = 1
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6)

        fun create(
            blobId: String,
            dekBytes: ByteArray,
            creatorDeviceId: ByteArray,
            cipherSha256: ByteArray,
            cipherSizeBytes: Long,
        ): BlobKeyEnvelope = BlobKeyEnvelope(
            blobId = blobId,
            dekBytes = dekBytes,
            aadBytes = BlobAAD(blobId = blobId, creatorDeviceId = creatorDeviceId).encode(),
            cipherSha256 = cipherSha256,
            cipherSizeBytes = cipherSizeBytes,
        )

        fun decode(bytes: ByteArray): BlobKeyEnvelope {
            if (bytes.size > 8192) throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "BlobKeyEnvelope too large")
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "BlobKeyEnvelope CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                map.uintIn(1, 1u, 1u)
                val cipherSize = map.uint(6)
                if (cipherSize == 0UL || cipherSize > Long.MAX_VALUE.toULong()) throw IllegalArgumentException("cipherSize out of range")
                val aad = map.bytes(4)
                // Enforce canonical BlobAAD binding this blobId so AAD can never be swapped to another blob.
                val blobId = map.text(2)
                val aadObj = BlobAAD.decode(aad)
                if (aadObj.blobId != blobId) throw IllegalArgumentException("BlobAAD blobId mismatch")
                return BlobKeyEnvelope(
                    blobId = blobId,
                    dekBytes = map.bytesExact(3, 32),
                    aadBytes = aad,
                    cipherSha256 = map.bytesExact(5, 32),
                    cipherSizeBytes = cipherSize.toLong(),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid BlobKeyEnvelope: ${e.message}", e)
            }
        }
    }
}
