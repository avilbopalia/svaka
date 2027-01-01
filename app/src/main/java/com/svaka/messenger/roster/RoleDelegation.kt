package com.svaka.messenger.roster

import com.svaka.messenger.crypto.DomainTags
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.WireFormatException
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.nullableBytes
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn

/**
 * Signed role/admin delegation record chaining to founding genesis keys
 * (productmap FF-05, domain tag `"SVAKA/v1/role-delegation\0"`).
 */
data class RoleDelegation(
    val delegationId: ByteArray,
    val issuerDeviceId: ByteArray,
    val issuerMemberId: ByteArray,
    val subjectMemberId: ByteArray,
    val role: MemberRole,
    val familyGenesisHash: ByteArray,
    val parentDelegationId: ByteArray?,
    val issuedAtMs: Long,
    val nonce: ByteArray,
    val signature: ByteArray,
) {
    init {
        require(delegationId.size == 16) { "delegationId must be 16 bytes" }
        require(issuerDeviceId.size == 32) { "issuerDeviceId must be 32 bytes" }
        require(issuerMemberId.size == 16 && subjectMemberId.size == 16) { "memberId must be 16 bytes" }
        require(familyGenesisHash.size == 32) { "familyGenesisHash must be 32 bytes" }
        parentDelegationId?.let { require(it.size == 16) { "parentDelegationId must be 16 bytes" } }
        require(issuedAtMs >= 0 && nonce.size == 16) { "invalid issuedAtMs or nonce" }
        require(signature.size == 64 && P256.wellFormedLowS(signature)) { "signature must be low-S 64B" }
    }

    fun encodeUnsigned(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1)
            .put(2, delegationId)
            .put(3, issuerDeviceId)
            .put(4, issuerMemberId)
            .put(5, subjectMemberId)
            .put(6, role.wire)
            .put(7, familyGenesisHash)
            .put(8, parentDelegationId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(9, issuedAtMs)
            .put(10, nonce)
            .build(),
    )

    fun signingBytes(): ByteArray = DomainTags.ROLE_DELEGATION + encodeUnsigned()

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder()
            .put(1, 1)
            .put(2, delegationId)
            .put(3, issuerDeviceId)
            .put(4, issuerMemberId)
            .put(5, subjectMemberId)
            .put(6, role.wire)
            .put(7, familyGenesisHash)
            .put(8, parentDelegationId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
            .put(9, issuedAtMs)
            .put(10, nonce)
            .put(11, signature)
            .build(),
    )

    fun verifySignatureWith(issuerPubSec1: ByteArray): Boolean =
        P256.verifyRaw(issuerPubSec1, signingBytes(), signature)

    companion object {
        private val UNSIGNED_FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
        private val ALL_FIELDS = UNSIGNED_FIELDS + 11

        fun create(
            delegationId: ByteArray,
            issuerDeviceId: ByteArray,
            issuerMemberId: ByteArray,
            subjectMemberId: ByteArray,
            role: MemberRole,
            familyGenesisHash: ByteArray,
            parentDelegationId: ByteArray?,
            issuedAtMs: Long,
            nonce: ByteArray,
            sign: (ByteArray) -> ByteArray,
        ): RoleDelegation {
            val unsigned = RoleDelegation(
                delegationId, issuerDeviceId, issuerMemberId, subjectMemberId, role,
                familyGenesisHash, parentDelegationId, issuedAtMs, nonce, ByteArray(64) { 1 },
            )
            return unsigned.copy(signature = sign(unsigned.signingBytes()))
        }

        fun decode(bytes: ByteArray): RoleDelegation {
            val map = decodeCanonicalMap(bytes)
            map.requireFields(ALL_FIELDS)
            val roleWire = map.uintIn(6, 1u, 3u).toInt()
            val issued = map.uint(9)
            require(issued <= Long.MAX_VALUE.toULong()) { "issuedAtMs overflow" }
            val d = RoleDelegation(
                delegationId = map.bytesExact(2, 16),
                issuerDeviceId = map.bytesExact(3, 32),
                issuerMemberId = map.bytesExact(4, 16),
                subjectMemberId = map.bytesExact(5, 16),
                role = MemberRole.fromWire(roleWire),
                familyGenesisHash = map.bytesExact(7, 32),
                parentDelegationId = map.nullableBytes(8),
                issuedAtMs = issued.toLong(),
                nonce = map.bytesExact(10, 16),
                signature = map.bytesExact(11, 64),
            )
            val rebuilt = CborMapBuilder()
                .put(1, 1).put(2, d.delegationId).put(3, d.issuerDeviceId).put(4, d.issuerMemberId)
                .put(5, d.subjectMemberId).put(6, d.role.wire).put(7, d.familyGenesisHash)
                .put(8, d.parentDelegationId?.let { CborValue.Bytes(it) } ?: CborValue.Null)
                .put(9, d.issuedAtMs).put(10, d.nonce).put(11, d.signature).build()
            if (!CanonicalCbor.encode(rebuilt).contentEquals(bytes)) throw WireFormatException("non-canonical delegation")
            return d
        }
    }
}

/** Verifies delegation chains to founding genesis devices without cycles or temporal inversion. */
object DelegationChainVerifier {
    const val MAX_DEPTH = 8

    fun verify(
        delegation: RoleDelegation,
        genesis: FamilyGenesis,
        state: RosterStateView,
        lookupParent: (ByteArray) -> RoleDelegation?,
    ): Boolean = verifyInternal(delegation, genesis, state, lookupParent, HashSet(), 0)

    private fun verifyInternal(
        d: RoleDelegation,
        genesis: FamilyGenesis,
        state: RosterStateView,
        lookupParent: (ByteArray) -> RoleDelegation?,
        visited: MutableSet<String>,
        depth: Int,
    ): Boolean {
        if (depth >= MAX_DEPTH) return false
        if (!MessageDigestHolder.isEqual(d.familyGenesisHash, genesis.familyGenesisHash())) return false
        val idKey = hexKey(d.delegationId)
        if (!visited.add(idKey)) return false
        return try {
            // Issuer must be an active device belonging to issuerMemberId in the roster.
            if (!state.isActiveDevice(d.issuerDeviceId)) return false
            val device = state.device(d.issuerDeviceId) ?: return false
            if (!device.memberId.contentEquals(d.issuerMemberId)) return false
            val issuerMember = state.member(d.issuerMemberId) ?: return false
            if (issuerMember.status != MemberStatus.ACTIVE || (d.role.isAdmin && !issuerMember.role.isAdmin)) return false
            if (!d.verifySignatureWith(device.keystorePubSec1)) return false

            val parentId = d.parentDelegationId
            if (parentId == null) {
                // Root delegation must come from a founding hardware device embedded in signed genesis.
                return genesis.isFoundingAdminDevice(d.issuerDeviceId)
            }
            val parent = lookupParent(parentId) ?: return false
            if (!parent.subjectMemberId.contentEquals(d.issuerMemberId)) return false
            if (!parent.role.isAdmin) return false
            if (d.issuedAtMs < parent.issuedAtMs) return false
            // Delegated subject role cannot exceed parent's granted role level.
            if (d.role.ordinal > parent.role.ordinal) return false
            verifyInternal(parent, genesis, state, lookupParent, visited, depth + 1)
        } finally {
            visited.remove(idKey)
        }
    }

    private object MessageDigestHolder {
        fun isEqual(a: ByteArray, b: ByteArray) = java.security.MessageDigest.isEqual(a, b)
    }
}
