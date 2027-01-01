package com.svaka.messenger.roster

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uintIn
import java.security.MessageDigest

/**
 * `SignedKeyPackage` cross-signed wrapper (productmap §8.3.5):
 * fields 1..5 signed by `keystoreDevicePrivateKey` (low-S raw 64B ECDSA P-256) over
 * `DomainTags.KEYPACKAGE_WRAP || canonical(fields 1..5)`, signature stored as field 6.
 * `keyPackageHash = SHA-256(canonical full wrapper)` (pool PK).
 */
data class SignedKeyPackage(
    val mlsKeyPackageTls: ByteArray,
    val keystoreDevicePubSec1: ByteArray,
    val deviceId: ByteArray,
    val memberId: ByteArray,
    val deviceSignature: ByteArray,
) {
    init {
        require(mlsKeyPackageTls.isNotEmpty() && mlsKeyPackageTls.size <= MAX_KP_BYTES) {
            "mlsKeyPackageTls length out of bounds"
        }
        require(keystoreDevicePubSec1.size == P256.UNCOMPRESSED_LENGTH && keystoreDevicePubSec1[0] == 0x04.toByte()) {
            "keystoreDevicePubSec1 must be 65-byte uncompressed SEC1"
        }
        P256.parseUncompressed(keystoreDevicePubSec1)
        require(deviceId.size == 32 && P256.deviceId(keystoreDevicePubSec1).contentEquals(deviceId)) {
            "deviceId must equal SHA-256(keystoreDevicePubSec1)"
        }
        require(memberId.size == 16) { "memberId must be 16 bytes" }
        require(deviceSignature.size == 64 && P256.wellFormedLowS(deviceSignature)) {
            "deviceSignature must be low-S 64B"
        }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, mlsKeyPackageTls)
            .put(3, keystoreDevicePubSec1)
            .put(4, deviceId)
            .put(5, memberId)
            .build(),
    )

    fun signingBytes(): ByteArray = DomainTags.KEYPACKAGE_WRAP + encodeUnsigned()

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, mlsKeyPackageTls)
            .put(3, keystoreDevicePubSec1)
            .put(4, deviceId)
            .put(5, memberId)
            .put(6, deviceSignature)
            .build(),
    )

    fun keyPackageHash(): ByteArray = MessageDigest.getInstance("SHA-256").digest(encode())

    fun verifySignature(): Boolean = P256.verifyRaw(keystoreDevicePubSec1, signingBytes(), deviceSignature)

    /** Expected MLS identity / device owner binding check (prevents cross-device KeyPackage theft). */
    fun verifyFor(expectedMemberId: ByteArray, expectedDeviceId: ByteArray? = null): Boolean {
        if (!memberId.contentEquals(expectedMemberId)) return false
        if (expectedDeviceId != null && !deviceId.contentEquals(expectedDeviceId)) return false
        return verifySignature()
    }

    companion object {
        const val VERSION = 1
        const val MAX_KP_BYTES = 64 * 1024
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6)

        fun create(
            mlsKeyPackageTls: ByteArray,
            keystoreDevicePubSec1: ByteArray,
            memberId: ByteArray,
            sign: (ByteArray) -> ByteArray,
        ): SignedKeyPackage {
            val deviceId = P256.deviceId(keystoreDevicePubSec1)
            val unsigned = SignedKeyPackage(
                mlsKeyPackageTls, keystoreDevicePubSec1, deviceId, memberId, ByteArray(64) { 1 },
            )
            return unsigned.copyWithSignature(sign(unsigned.signingBytes()))
        }

        private fun SignedKeyPackage.copyWithSignature(sig: ByteArray): SignedKeyPackage =
            SignedKeyPackage(mlsKeyPackageTls, keystoreDevicePubSec1, deviceId, memberId, sig)

        fun decodeAndVerify(bytes: ByteArray): SignedKeyPackage {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "KeyPackage CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                map.uintIn(1, 1u, 1u)
                val mlsBytes = map.bytes(2)
                if (mlsBytes.isEmpty() || mlsBytes.size > MAX_KP_BYTES) {
                    throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "KeyPackage size out of bounds")
                }
                val wrapper = SignedKeyPackage(
                    mlsKeyPackageTls = mlsBytes,
                    keystoreDevicePubSec1 = map.bytesExact(3, P256.UNCOMPRESSED_LENGTH),
                    deviceId = map.bytesExact(4, 32),
                    memberId = map.bytesExact(5, 16),
                    deviceSignature = map.bytesExact(6, 64),
                )
                if (!wrapper.verifySignature()) {
                    throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "KeyPackage device signature invalid")
                }
                return wrapper
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "KeyPackage fields invalid: ${e.message}", e)
            }
        }
    }
}
