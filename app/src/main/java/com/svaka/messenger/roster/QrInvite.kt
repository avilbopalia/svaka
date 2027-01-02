package com.svaka.messenger.roster

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.WireFormatException
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.nullableBytes
import com.svaka.messenger.wire.nullableText
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.security.MessageDigest

/** Explicit invite modes (productmap §8.3.2 field 2). */
enum class InviteMode(val wire: Int) {
    NEW_MEMBER(1),
    ADD_DEVICE_FOR_MEMBER(2),
    ;

    companion object {
        fun fromWire(value: Int): InviteMode = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "unknown invite mode $value")
    }
}

/** Invite nonce state machine states (`invite_nonces.state`, §8.4). */
enum class InviteState(val wire: Int) {
    ACTIVE(1),
    CONSUMED(2),
    BURNED(3),
    EXPIRED(4),
    ;

    val isTerminal: Boolean get() = this != ACTIVE

    companion object {
        fun fromWire(value: Int): InviteState = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown invite state $value")
    }
}

/**
 * Single-use QR invite payload (productmap §8.3.2) in canonical CBOR.
 *
 * Fields 1..14 are signed with low-S raw ECDSA P-256 over
 * `"SVAKA/v1/invite\0" || canonical(fields 1..14)`; signature is field 15.
 * Lifetime is capped at 300 seconds and verifiers enforce `expiry - issuedAt <= 300`.
 */
data class QrInvite(
    val mode: InviteMode,
    val familyGenesisHash: ByteArray,
    val inviteId: ByteArray,
    val inviteSecret: ByteArray,
    val targetMemberId: ByteArray?,
    val role: MemberRole,
    val adminDeviceId: ByteArray,
    val adminPublicKeySec1: ByteArray,
    val bootstrapTlsPubKeySec1: ByteArray,
    val bootstrapHostHint: String?,
    val bootstrapPort: Int,
    val issuedAtUnixSec: Long,
    val expiryUnixSec: Long,
    val adminSignature: ByteArray,
) {
    init {
        require(familyGenesisHash.size == 32) { "familyGenesisHash must be 32 bytes" }
        require(inviteId.size == 16) { "inviteId must be 16 bytes" }
        require(inviteSecret.size == 32) { "inviteSecret must be 32 bytes" }
        require(adminDeviceId.size == 32) { "adminDeviceId must be 32 bytes" }
        require(role == MemberRole.MEMBER || role == MemberRole.CO_ADMIN) { "invite role must be MEMBER or CO_ADMIN" }
        require(mode == InviteMode.ADD_DEVICE_FOR_MEMBER == (targetMemberId != null)) {
            "targetMemberId is required for ADD_DEVICE_FOR_MEMBER and forbidden for NEW_MEMBER"
        }
        targetMemberId?.let { require(it.size == 16) { "targetMemberId must be 16 bytes" } }
        require(bootstrapPort in 1024..65535) { "bootstrapPort out of range" }
        require(issuedAtUnixSec >= 0 && expiryUnixSec > issuedAtUnixSec) { "invalid invite timestamps" }
        require(expiryUnixSec - issuedAtUnixSec <= MAX_LIFETIME_SEC) {
            "invite lifetime exceeds $MAX_LIFETIME_SEC seconds"
        }
        require(bootstrapHostHint == null || HOST_HINT_PATTERN.matches(bootstrapHostHint)) { "invalid host hint" }
        require(adminSignature.size == P256.SIGNATURE_LENGTH) { "adminSignature must be 64 bytes" }
        require(P256.wellFormedLowS(adminSignature)) { "adminSignature must be low-S" }
        val admin = P256.parseCompressed(adminPublicKeySec1)
        require(adminPublicKeySec1.size == P256.COMPRESSED_LENGTH) { "adminPublicKeySec1 must be compressed" }
        require(P256.deviceId(admin.uncompressed).contentEquals(adminDeviceId)) { "adminDeviceId mismatch" }
        require(bootstrapTlsPubKeySec1.size == P256.COMPRESSED_LENGTH) { "TLS pubkey must be compressed" }
        P256.parseCompressed(bootstrapTlsPubKeySec1)
    }

    /** Canonical CBOR of signed fields 1..14. */
    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(unsignedMap().build())

    private fun unsignedMap(): CborMapBuilder = CborMapBuilder()
        .put(1, VERSION)
        .put(2, mode.wire)
        .put(3, familyGenesisHash)
        .put(4, inviteId)
        .put(5, inviteSecret)
        .put(6, targetMemberId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
        .put(7, role.wire)
        .put(8, adminDeviceId)
        .put(9, adminPublicKeySec1)
        .put(10, bootstrapTlsPubKeySec1)
        .put(11, bootstrapHostHint?.let { CborValue.Text(it) } ?: CborValue.Null)
        .put(12, bootstrapPort)
        .put(13, issuedAtUnixSec)
        .put(14, expiryUnixSec)

    /** Bytes signed by admin: `DomainTags.INVITE || canonical(fields 1..14)`. */
    fun signingBytes(): ByteArray = DomainTags.INVITE + encodeUnsigned()

    /** Full canonical QR bytes including field 15 signature. */
    fun encode(): ByteArray = CanonicalCbor.encode(
        unsignedMap().put(15, adminSignature).build(),
    )

    /** Verifies the admin signature (low-S enforced) against embedded admin public key. */
    fun verifySignature(): Boolean = P256.verifyRaw(adminPublicKeySec1, signingBytes(), adminSignature)

    /** True when invite has passed expiry beyond the allowed clock skew. */
    fun isExpiredAt(nowUnixSec: Long, skewSec: Long = MAX_CLOCK_SKEW_SEC): Boolean =
        nowUnixSec > expiryUnixSec + skewSec

    companion object {
        const val VERSION = 1
        const val MAX_LIFETIME_SEC = 300L
        const val MAX_CLOCK_SKEW_SEC = 60L
        const val MAX_HOST_HINT_BYTES = 64
        private val HOST_HINT_PATTERN = Regex("[A-Za-z0-9.:-]{1,64}")
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)

        /**
         * Creates a signed invite (admin passes `sign(signingBytes) -> raw low-S 64B`).
         */
        fun create(
            mode: InviteMode,
            familyGenesisHash: ByteArray,
            inviteId: ByteArray,
            inviteSecret: ByteArray,
            targetMemberId: ByteArray?,
            role: MemberRole,
            adminDeviceId: ByteArray,
            adminPublicKeySec1: ByteArray,
            bootstrapTlsPubKeySec1: ByteArray,
            bootstrapHostHint: String?,
            bootstrapPort: Int,
            issuedAtUnixSec: Long,
            expiryUnixSec: Long,
            sign: (ByteArray) -> ByteArray,
        ): QrInvite {
            val unsigned = QrInvite(
                mode = mode,
                familyGenesisHash = familyGenesisHash,
                inviteId = inviteId,
                inviteSecret = inviteSecret,
                targetMemberId = targetMemberId,
                role = role,
                adminDeviceId = adminDeviceId,
                adminPublicKeySec1 = adminPublicKeySec1,
                bootstrapTlsPubKeySec1 = bootstrapTlsPubKeySec1,
                bootstrapHostHint = bootstrapHostHint,
                bootstrapPort = bootstrapPort,
                issuedAtUnixSec = issuedAtUnixSec,
                expiryUnixSec = expiryUnixSec,
                adminSignature = ByteArray(P256.SIGNATURE_LENGTH) { 1 },
            )
            val signature = sign(unsigned.signingBytes())
            require(signature.size == P256.SIGNATURE_LENGTH && P256.wellFormedLowS(signature)) {
                "admin signer must emit low-S 64-byte P1363 signature"
            }
            return unsigned.copy(adminSignature = signature.copyOf())
        }

        /**
         * Parses and verifies a QR invite against the pinned genesis hash and optional expected
         * admin device id. Rejects non-canonical CBOR (E-1001), forged/tampered invites (E-2001),
         * and expired invites beyond 60s skew (E-2002).
         */
        fun decodeAndVerify(
            bytes: ByteArray,
            expectedGenesisHash: ByteArray? = null,
            nowUnixSec: Long,
            expectedAdminDeviceId: ByteArray? = null,
            skewSec: Long = MAX_CLOCK_SKEW_SEC,
        ): QrInvite {
            if (expectedGenesisHash != null) require(expectedGenesisHash.size == 32) { "expectedGenesisHash must be 32 bytes" }
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: WireFormatException) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invite CBOR: ${e.message}", e)
            }
            try {
                map.requireFields(FIELDS)
                if (map.uintIn(1, 1u, 1u) != VERSION.toULong()) {
                    throw ProtocolException(ErrorCode.PROTOCOL_VERSION_UNSUPPORTED, "unsupported invite version")
                }
                val mode = try {
                    InviteMode.fromWire(map.uint(2).toInt())
                } catch (e: Exception) {
                    throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "invalid invite mode", e)
                }
                val target = map.nullableBytes(6)
                val roleWire = map.uint(7).toInt()
                val role = when (roleWire) {
                    MemberRole.MEMBER.wire -> MemberRole.MEMBER
                    MemberRole.CO_ADMIN.wire -> MemberRole.CO_ADMIN
                    else -> throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "invalid invite role")
                }
                val issued = map.uint(13)
                val expiry = map.uint(14)
                if (issued > Long.MAX_VALUE.toULong() || expiry > Long.MAX_VALUE.toULong()) {
                    throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "invite timestamp overflow")
                }
                val host = map.nullableText(11, MAX_HOST_HINT_BYTES)
                val invite = QrInvite(
                    mode = mode,
                    familyGenesisHash = map.bytesExact(3, 32),
                    inviteId = map.bytesExact(4, 16),
                    inviteSecret = map.bytesExact(5, 32),
                    targetMemberId = target,
                    role = role,
                    adminDeviceId = map.bytesExact(8, 32),
                    adminPublicKeySec1 = map.bytesExact(9, P256.COMPRESSED_LENGTH),
                    bootstrapTlsPubKeySec1 = map.bytesExact(10, P256.COMPRESSED_LENGTH),
                    bootstrapHostHint = host,
                    bootstrapPort = map.uint(12).toInt(),
                    issuedAtUnixSec = issued.toLong(),
                    expiryUnixSec = expiry.toLong(),
                    adminSignature = map.bytesExact(15, P256.SIGNATURE_LENGTH),
                )
                if (!invite.verifySignature()) {
                    throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "admin signature invalid")
                }
                expectedGenesisHash?.let {
                    if (!MessageDigest.isEqual(invite.familyGenesisHash, it)) {
                        throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "genesis hash mismatch")
                    }
                }
                expectedAdminDeviceId?.let {
                    if (!MessageDigest.isEqual(invite.adminDeviceId, it)) {
                        throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "unexpected admin device")
                    }
                }
                if (invite.isExpiredAt(nowUnixSec, skewSec)) {
                    throw ProtocolException(ErrorCode.INVITE_EXPIRED, "invite expired")
                }
                if (invite.issuedAtUnixSec > nowUnixSec + skewSec) {
                    throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "invite issued in the future")
                }
                return invite
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                // Length/range/curve failures on signed fields indicate a forged or corrupted QR.
                throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "invalid invite fields: ${e.message}", e)
            }
        }
    }
}
