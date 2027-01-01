package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.SafetyVerificationEntity
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.UnsignedBytes
import java.security.MessageDigest

/**
 * Per-device fingerprints and Member Safety Numbers (productmap FF-04, §8.3.1 rule 5):
 * - Per-device fingerprint = `SHA-256(uncompressed 65B keystore public key)` (= `deviceId`).
 * - Member Safety Number = `SHA-256("SVAKA/v1/safety-number\0" || memberId || canonicalCbor(sortedPubKeys))`
 *   where `sortedPubKeys` is the unsigned-lexicographically sorted list of ACTIVE uncompressed
 *   device public keys for that `memberId`. Changes whenever any active device is added/removed.
 */
object SafetyNumbers {
    private val SAFETY_TAG = "SVAKA/v1/safety-number\u0000".toByteArray(Charsets.US_ASCII)
    const val MAX_DEVICES_PER_MEMBER = 64

    fun deviceFingerprint(keystorePubSec1: ByteArray): ByteArray = P256.deviceId(keystorePubSec1)

    /** Unsigned-lexicographically sorted, de-duplicated (strict: duplicates rejected) sorted array CBOR. */
    fun sortedPubKeysEncoding(activePubSec1: List<ByteArray>): Pair<ByteArray, List<ByteArray>> {
        require(activePubSec1.size <= MAX_DEVICES_PER_MEMBER) { "too many devices for member" }
        for (pub in activePubSec1) {
            require(pub.size == P256.UNCOMPRESSED_LENGTH) { "pub must be 65-byte uncompressed SEC1" }
            P256.parseUncompressed(pub)
        }
        val sorted = activePubSec1.sortedWith(UnsignedBytes.COMPARATOR)
        for (i in 1 until sorted.size) {
            require(!sorted[i].contentEquals(sorted[i - 1])) { "duplicate active device public key" }
        }
        val cbor = CanonicalCbor.encode(CborValue.Arr(sorted.map { CborValue.Bytes(it) }))
        return cbor to sorted
    }

    /** Canonical set-hash persisted in `safety_verifications.pubkeys_set_hash`. */
    fun pubkeysSetHash(activePubSec1: List<ByteArray>): ByteArray {
        val (cbor, _) = sortedPubKeysEncoding(activePubSec1)
        return MessageDigest.getInstance("SHA-256").digest(cbor)
    }

    fun memberSafetyNumber(memberId: ByteArray, activePubSec1: List<ByteArray>): ByteArray {
        require(memberId.size == 16) { "memberId must be 16 bytes" }
        val (cbor, _) = sortedPubKeysEncoding(activePubSec1)
        val md = MessageDigest.getInstance("SHA-256")
        md.update(SAFETY_TAG)
        md.update(memberId)
        md.update(cbor)
        return md.digest()
    }

    /** Groups 32-byte digest as 8 groups of 8 uppercase hex digits for display/QR compare. */
    fun formatSafetyNumber(number32: ByteArray): String {
        require(number32.size == 32)
        return number32.joinToString("") { "%02X".format(it.toInt() and 0xff) }.chunked(8).joinToString(" ")
    }

    fun toSafetyQrPayload(memberId: ByteArray, number32: ByteArray): String {
        require(memberId.size == 16 && number32.size == 32)
        val b64 = java.util.Base64.getUrlEncoder().withoutPadding()
        return "SVAKA-SN1:" + b64.encodeToString(memberId) + ":" + b64.encodeToString(number32)
    }

    fun parseSafetyQrPayload(text: String): Pair<ByteArray, ByteArray>? {
        if (!text.startsWith("SVAKA-SN1:")) return null
        val parts = text.removePrefix("SVAKA-SN1:").split(':')
        if (parts.size != 2) return null
        return try {
            val m = java.util.Base64.getUrlDecoder().decode(parts[0])
            val n = java.util.Base64.getUrlDecoder().decode(parts[1])
            if (m.size != 16 || n.size != 32) null else m to n
        } catch (_: Exception) {
            null
        }
    }
}

enum class SafetyBannerState {
    VERIFIED,
    UNVERIFIED_NEW_KEYS,
    KEY_CHANGED,
}

/** Pure state computation driving persistent key-change / unverified-device banners (FF-04). */
object SafetyBannerPolicy {
    /**
     * @param verifiedSetHashes set of `pubkeys_set_hash` values the local user explicitly verified
     *   and persisted in `safety_verifications` (never auto-cleared on app restart).
     */
    fun evaluate(memberId: ByteArray, currentActivePubSec1: List<ByteArray>, verifiedSetHashes: List<ByteArray>): SafetyBannerState {
        require(memberId.size == 16)
        val currentHash = SafetyNumbers.pubkeysSetHash(currentActivePubSec1)
        return when {
            verifiedSetHashes.any { MessageDigest.isEqual(it, currentHash) } -> SafetyBannerState.VERIFIED
            verifiedSetHashes.isEmpty() -> SafetyBannerState.UNVERIFIED_NEW_KEYS
            else -> SafetyBannerState.KEY_CHANGED
        }
    }

    fun shouldShowBanner(state: SafetyBannerState): Boolean = state != SafetyBannerState.VERIFIED

    fun markVerified(memberId: ByteArray, currentActivePubSec1: List<ByteArray>, nowMs: Long): SafetyVerificationEntity =
        SafetyVerificationEntity(
            memberId = memberId.copyOf(),
            pubkeysSetHash = SafetyNumbers.pubkeysSetHash(currentActivePubSec1),
            verifiedAtMs = nowMs,
        )
}
