package com.svaka.messenger.roster

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.UnsignedBytes
import com.svaka.messenger.wire.WireFormatException
import com.svaka.messenger.wire.array
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.nullableBytes
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.security.MessageDigest

internal fun hexKey(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

sealed interface AuthorityVerdict {
    data object Allowed : AuthorityVerdict

    data class Denied(val code: ErrorCode, val detail: String) : AuthorityVerdict
}

enum class ConversationType(val wire: Int) {
    FAMILY(1),
    DIRECT(2),
    SELF_SYNC(3),
    ;

    companion object {
        fun fromWire(value: Int): ConversationType = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown conversation type $value")
    }
}

data class RosterDeviceView(
    val deviceId: ByteArray,
    val memberId: ByteArray,
    val keystorePubSec1: ByteArray,
    val status: DeviceStatus,
) {
    init {
        require(deviceId.size == 32) { "deviceId must be 32 bytes" }
        require(memberId.size == 16) { "memberId must be 16 bytes" }
        require(keystorePubSec1.size == P256.UNCOMPRESSED_LENGTH) { "device pub must be 65-byte SEC1" }
        P256.parseUncompressed(keystorePubSec1)
        require(P256.deviceId(keystorePubSec1).contentEquals(deviceId)) { "deviceId must hash keystore pubkey" }
    }
}

data class RosterMemberView(
    val memberId: ByteArray,
    val role: MemberRole,
    val status: MemberStatus,
) {
    init {
        require(memberId.size == 16) { "memberId must be 16 bytes" }
    }
}

/** Pure in-memory view of active roster used by quorum/delegation/policy verifiers. */
class RosterStateView(
    members: List<RosterMemberView>,
    devices: List<RosterDeviceView>,
    val policy: FamilyPolicy,
    val genesisHash: ByteArray,
    val recoveryAuthorityPubSec1: ByteArray? = null,
) {
    private val membersByKey: Map<String, RosterMemberView> = members.associateBy { hexKey(it.memberId) }
    private val devicesByKey: Map<String, RosterDeviceView> = devices.associateBy { hexKey(it.deviceId) }

    init {
        require(genesisHash.size == 32) { "genesisHash must be 32 bytes" }
        require(membersByKey.size == members.size) { "duplicate member in state view" }
        require(devicesByKey.size == devices.size) { "duplicate device in state view" }
        for (d in devices) require(membersByKey.containsKey(hexKey(d.memberId))) { "device owner missing from members" }
        recoveryAuthorityPubSec1?.let { P256.parseUncompressed(it) }
    }

    fun member(memberId: ByteArray): RosterMemberView? = membersByKey[hexKey(memberId)]

    fun device(deviceId: ByteArray): RosterDeviceView? = devicesByKey[hexKey(deviceId)]

    fun isActiveDevice(deviceId: ByteArray): Boolean {
        val d = device(deviceId) ?: return false
        val m = member(d.memberId) ?: return false
        return d.status == DeviceStatus.ACTIVE && m.status == MemberStatus.ACTIVE
    }

    fun isActiveAdminDevice(deviceId: ByteArray): Boolean {
        val d = device(deviceId) ?: return false
        if (d.status != DeviceStatus.ACTIVE) return false
        val m = member(d.memberId) ?: return false
        return m.status == MemberStatus.ACTIVE && m.role.isAdmin
    }

    fun activeDevices(): List<RosterDeviceView> = devicesByKey.values.filter {
        it.status == DeviceStatus.ACTIVE && member(it.memberId)?.status == MemberStatus.ACTIVE
    }.sortedBy { hexKey(it.deviceId) }

    fun activeDevicesOf(memberId: ByteArray): List<RosterDeviceView> = devicesByKey.values.filter {
        it.status == DeviceStatus.ACTIVE && MessageDigest.isEqual(it.memberId, memberId) &&
            member(it.memberId)?.status == MemberStatus.ACTIVE
    }.sortedBy { hexKey(it.deviceId) }

    fun activeAdminMemberIds(): List<ByteArray> = membersByKey.values
        .filter { it.status == MemberStatus.ACTIVE && it.role.isAdmin }
        .map { it.memberId }
        .sortedWith(UnsignedBytes.COMPARATOR)

    fun activeAdminMemberCount(): Int = activeAdminMemberIds().size

    fun activeDeviceCount(): Int = devicesByKey.values.count { isActiveDevice(it.deviceId) }
}

enum class GovernanceAction(val code: Int, val tag: ByteArray) {
    PROMOTE_CO_ADMIN(1, DomainTags.ROLE_DELEGATION),
    DEMOTE_CO_ADMIN(2, DomainTags.ROLE_DELEGATION),
    REMOVE_MEMBER(3, DomainTags.REVOCATION),
    REVOKE_DEVICE(4, DomainTags.REVOCATION),
    CHANGE_QUORUM_POLICY(5, DomainTags.ROLE_DELEGATION),
    CHANGE_ROOT_POLICY(6, DomainTags.ROLE_DELEGATION),
    SELF_LEAVE_MEMBER(7, DomainTags.REVOCATION),
    SELF_LEAVE_DEVICE(8, DomainTags.REVOCATION),
    ADMIN_RECOVERY_SUCCESSION(9, DomainTags.ROLE_DELEGATION),
    ;

    companion object {
        fun fromCode(code: Int): GovernanceAction = entries.firstOrNull { it.code == code }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown governance action $code")
    }
}

/** Canonical signed-by-signers governance action record (fields 1..10 unsigned). */
data class GovernanceRecord(
    val action: GovernanceAction,
    val familyGenesisHash: ByteArray,
    val actorDeviceId: ByteArray,
    val targetMemberId: ByteArray?,
    val targetDeviceId: ByteArray?,
    val newRole: MemberRole?,
    val quorumParameter: Int,
    val issuedAtMs: Long,
    val nonce: ByteArray,
) {
    init {
        require(familyGenesisHash.size == 32) { "familyGenesisHash must be 32 bytes" }
        require(actorDeviceId.size == 32) { "actorDeviceId must be 32 bytes" }
        targetMemberId?.let { require(it.size == 16) { "targetMemberId must be 16 bytes" } }
        targetDeviceId?.let { require(it.size == 32) { "targetDeviceId must be 32 bytes" } }
        require(quorumParameter in 0..1024) { "quorumParameter out of range" }
        require(issuedAtMs >= 0) { "issuedAtMs must be >= 0" }
        require(nonce.size == 16) { "nonce must be 16 bytes" }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, VERSION)
            .put(2, action.code)
            .put(3, familyGenesisHash)
            .put(4, actorDeviceId)
            .put(5, targetMemberId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(6, targetDeviceId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(7, newRole?.wire ?: 0)
            .put(8, quorumParameter)
            .put(9, issuedAtMs)
            .put(10, nonce)
            .build(),
    )

    fun signingBytes(): ByteArray = action.tag + encodeUnsigned()

    companion object {
        const val VERSION = 1
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)

        fun decode(bytes: ByteArray): GovernanceRecord {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "governance CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                map.uintIn(1, 1u, 1u)
                val action = GovernanceAction.fromCode(map.uintIn(2, 1u, 32u).toInt())
                val roleWire = map.uintIn(7, 0u, 3u).toInt()
                val role = if (roleWire == 0) null else MemberRole.fromWire(roleWire)
                val issued = map.uint(9)
                if (issued > Long.MAX_VALUE.toULong()) throw WireFormatException("issuedAtMs overflow")
                val qp = map.uintIn(8, 0u, 1024u).toInt()
                return GovernanceRecord(
                    action = action,
                    familyGenesisHash = map.bytesExact(3, 32),
                    actorDeviceId = map.bytesExact(4, 32),
                    targetMemberId = map.nullableBytes(5),
                    targetDeviceId = map.nullableBytes(6),
                    newRole = role,
                    quorumParameter = qp,
                    issuedAtMs = issued.toLong(),
                    nonce = map.bytesExact(10, 16),
                )
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "governance fields invalid: ${e.message}", e)
            }
        }
    }
}

/** Governance record plus sorted unique signer signatures (`signerId` = deviceId or recovery key hash). */
data class GovernanceEnvelope(
    val record: GovernanceRecord,
    val signatures: List<Pair<ByteArray, ByteArray>>,
) {
    val sortedSignatures: List<Pair<ByteArray, ByteArray>>

    init {
        require(signatures.isNotEmpty() && signatures.size <= 64) { "signatures count 1..64 required" }
        val sorted = signatures.sortedWith { a, b -> UnsignedBytes.COMPARATOR.compare(a.first, b.first) }
        for (i in sorted.indices) {
            require(sorted[i].first.size == 32 && sorted[i].second.size == P256.SIGNATURE_LENGTH) {
                "signer id must be 32B and signature 64B"
            }
            require(P256.wellFormedLowS(sorted[i].second)) { "signature must be low-S" }
            if (i > 0) require(!sorted[i].first.contentEquals(sorted[i - 1].first)) { "duplicate signerId" }
        }
        sortedSignatures = sorted.map { it.first.copyOf() to it.second.copyOf() }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1)
            .put(2, record.encodeUnsigned())
            .put(
                3,
                CborValue.Arr(
                    sortedSignatures.map { (id, sig) ->
                        CborMapBuilder().put(1, id).put(2, sig).build()
                    },
                ),
            )
            .build(),
    )

    companion object {
        private val FIELDS = setOf(1, 2, 3)
        private val SIG_FIELDS = setOf(1, 2)

        fun decode(bytes: ByteArray): GovernanceEnvelope {
            val map = try {
                decodeCanonicalMap(bytes)
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "envelope CBOR invalid", e)
            }
            try {
                map.requireFields(FIELDS)
                map.uintIn(1, 1u, 1u)
                val record = GovernanceRecord.decode(map.bytes(2))
                val sigs = map.array(3).map { item ->
                    val m = item.asMap()
                    m.requireFields(SIG_FIELDS)
                    m.bytesExact(1, 32) to m.bytesExact(2, 64)
                }
                return GovernanceEnvelope(record, sigs)
            } catch (e: ProtocolException) {
                throw e
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "envelope fields invalid: ${e.message}", e)
            }
        }
    }
}

/**
 * Pure deterministic M-of-N authority verifier (productmap §8.1.2, Algorithm B, FF-05).
 * Quorum counts **distinct active admin `memberId` signers**, never device count (anti-Sybil).
 * Shared by local admin UI and remote MLS staged-diff policy checks so both agree.
 */
object GovernanceVerifier {
    fun recoverySignerId(recoveryPubSec1: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(recoveryPubSec1)

    fun verifyAction(envelope: GovernanceEnvelope, state: RosterStateView): AuthorityVerdict {
        val record = envelope.record
        if (!MessageDigest.isEqual(record.familyGenesisHash, state.genesisHash)) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "genesis hash mismatch")
        }
        return when (record.action) {
            GovernanceAction.ADMIN_RECOVERY_SUCCESSION -> verifyRecoverySuccession(envelope, state)
            GovernanceAction.SELF_LEAVE_MEMBER,
            GovernanceAction.SELF_LEAVE_DEVICE,
            -> verifySelfLeave(envelope, state)

            else -> verifyAdminAction(envelope, state)
        }
    }

    private fun verifyRecoverySuccession(envelope: GovernanceEnvelope, state: RosterStateView): AuthorityVerdict {
        val record = envelope.record
        val recoveryPub = state.recoveryAuthorityPubSec1
            ?: return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "genesis has no recovery authority")
        val tm = record.targetMemberId
        val td = record.targetDeviceId
        if (tm == null || td == null) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "succession requires target member and device")
        }
        if (!MessageDigest.isEqual(record.actorDeviceId, td)) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "succession actor must be successor device")
        }
        if (envelope.sortedSignatures.size != 1) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "succession requires single recovery signature")
        }
        val (signerId, sig) = envelope.sortedSignatures[0]
        if (!MessageDigest.isEqual(signerId, recoverySignerId(recoveryPub))) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "succession signer is not genesis recovery key")
        }
        if (!P256.verifyRaw(recoveryPub, record.signingBytes(), sig)) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "recovery authority signature invalid")
        }
        // Successor target member must exist and be ACTIVE in the family.
        val targetMember = state.member(tm)
        if (targetMember == null || targetMember.status != MemberStatus.ACTIVE) {
            return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "successor member must be active in roster")
        }
        return AuthorityVerdict.Allowed
    }

    private fun verifySelfLeave(envelope: GovernanceEnvelope, state: RosterStateView): AuthorityVerdict {
        val record = envelope.record
        val tm = record.targetMemberId
            ?: return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "self-leave requires targetMemberId")
        val member = state.member(tm)
        if (member == null || member.status != MemberStatus.ACTIVE) {
            return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "self-leave target member not active")
        }
        if (envelope.sortedSignatures.size != 1) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "self-leave requires single owner signature")
        }
        val (signerDeviceId, sig) = envelope.sortedSignatures[0]
        if (!MessageDigest.isEqual(signerDeviceId, record.actorDeviceId) || !state.isActiveDevice(signerDeviceId)) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "self-leave signer device not active or not actor")
        }
        val signerDevice = state.device(signerDeviceId)!!
        if (!MessageDigest.isEqual(signerDevice.memberId, tm)) {
            return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "self-leave device belongs to another member")
        }
        if (record.action == GovernanceAction.SELF_LEAVE_DEVICE) {
            if (record.targetDeviceId == null || !MessageDigest.isEqual(record.targetDeviceId, signerDeviceId)) {
                return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "device self-leave target must be signer device")
            }
        }
        val ok = P256.verifyRaw(signerDevice.keystorePubSec1, record.signingBytes(), sig)
        return if (ok) {
            AuthorityVerdict.Allowed
        } else {
            AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "self-leave signature invalid")
        }
    }

    private fun verifyAdminAction(envelope: GovernanceEnvelope, state: RosterStateView): AuthorityVerdict {
        val record = envelope.record
        val activeAdminCount = state.activeAdminMemberCount()
        val targetMember = record.targetMemberId?.let { state.member(it) }

        // Action-specific target/precondition checks and required threshold.
        val requiredThreshold: Int = when (record.action) {
            GovernanceAction.PROMOTE_CO_ADMIN -> {
                if (targetMember == null || targetMember.status != MemberStatus.ACTIVE) {
                    return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "promote target must be active member")
                }
                if (targetMember.role != MemberRole.MEMBER || record.newRole != MemberRole.CO_ADMIN) {
                    return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "promote expects MEMBER -> CO_ADMIN")
                }
                state.policy.routineQuorum
            }

            GovernanceAction.DEMOTE_CO_ADMIN -> {
                if (targetMember == null || targetMember.status != MemberStatus.ACTIVE || targetMember.role != MemberRole.CO_ADMIN) {
                    return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "demote target must be active co-admin")
                }
                if (record.newRole != MemberRole.MEMBER) {
                    return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "demote must set role MEMBER")
                }
                // Demoting must not leave zero active admins.
                val adminsAfter = state.activeAdminMemberIds().count {
                    !MessageDigest.isEqual(it, targetMember.memberId)
                }
                if (adminsAfter < 1) {
                    return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "cannot demote last active admin")
                }
                state.policy.criticalQuorum
            }

            GovernanceAction.REMOVE_MEMBER -> {
                if (targetMember == null || targetMember.status != MemberStatus.ACTIVE) {
                    return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "remove target must be active member")
                }
                if (targetMember.role.isAdmin) {
                    val adminsAfter = activeAdminCount - 1
                    if (adminsAfter < 1) {
                        return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "cannot remove last active admin")
                    }
                    state.policy.criticalQuorum
                } else {
                    state.policy.routineQuorum
                }
            }

            GovernanceAction.REVOKE_DEVICE -> {
                val td = record.targetDeviceId
                val device = td?.let { state.device(it) }
                if (td == null || device == null || !state.isActiveDevice(td)) {
                    return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "revoke target device must be active")
                }
                if (record.targetMemberId != null && !MessageDigest.isEqual(record.targetMemberId, device.memberId)) {
                    return AuthorityVerdict.Denied(ErrorCode.TARGET_MEMBER_MISMATCH, "revoke target member mismatch")
                }
                // Keep at least one active admin device available after revocation.
                val adminDevicesAfter = state.activeAdminMemberIds().any { adminMemberId ->
                    state.activeDevicesOf(adminMemberId).count { active ->
                        !MessageDigest.isEqual(active.deviceId, td)
                    } > 0
                }
                if (!adminDevicesAfter) {
                    return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "cannot revoke last active admin device")
                }
                state.policy.routineQuorum
            }

            GovernanceAction.CHANGE_QUORUM_POLICY -> {
                if (record.quorumParameter !in 1..maxOf(1, activeAdminCount)) {
                    return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "new quorum outside 1..activeAdminMembers")
                }
                state.policy.criticalQuorum
            }

            GovernanceAction.CHANGE_ROOT_POLICY -> state.policy.criticalQuorum
            else -> return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "unsupported admin action")
        }

        if (envelope.sortedSignatures.size < requiredThreshold) {
            return AuthorityVerdict.Denied(
                ErrorCode.QUORUM_INSUFFICIENT,
                "need $requiredThreshold admin member signatures, got ${envelope.sortedSignatures.size}",
            )
        }

        val distinctAdminMembers = LinkedHashSet<String>()
        for ((signerDeviceId, sig) in envelope.sortedSignatures) {
            if (!state.isActiveAdminDevice(signerDeviceId)) {
                return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "signer is not an active admin device")
            }
            val device = state.device(signerDeviceId)!!
            if (!P256.verifyRaw(device.keystorePubSec1, record.signingBytes(), sig)) {
                return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "admin signature invalid")
            }
            distinctAdminMembers.add(hexKey(device.memberId))
        }
        if (distinctAdminMembers.size < requiredThreshold) {
            return AuthorityVerdict.Denied(
                ErrorCode.QUORUM_INSUFFICIENT,
                "only ${distinctAdminMembers.size} distinct admin members (need $requiredThreshold)",
            )
        }
        return AuthorityVerdict.Allowed
    }

    /** Signs a record with an admin device key; `sign` maps signing bytes to low-S raw 64B. */
    fun signWithDevice(
        record: GovernanceRecord,
        signerDeviceId: ByteArray,
        sign: (ByteArray) -> ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val sig = sign(record.signingBytes())
        require(P256.wellFormedLowS(sig)) { "signer must return low-S 64-byte signature" }
        return signerDeviceId.copyOf() to sig
    }

    fun recoverySignaturePair(recoveryPubSec1: ByteArray, sig: ByteArray): Pair<ByteArray, ByteArray> =
        recoverySignerId(recoveryPubSec1) to sig
}
