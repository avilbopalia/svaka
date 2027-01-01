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
import com.svaka.messenger.wire.textMax
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.security.MessageDigest

/** Member roles (DB `members.role` wire values, §8.4). */
enum class MemberRole(val wire: Int) {
    MEMBER(1),
    CO_ADMIN(2),
    FOUNDING_ADMIN(3),
    ;

    val isAdmin: Boolean get() = this == CO_ADMIN || this == FOUNDING_ADMIN

    companion object {
        fun fromWire(value: Int): MemberRole = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown member role $value")
    }
}

enum class MemberStatus(val wire: Int) {
    ACTIVE(1),
    REMOVED(2),
    ;

    companion object {
        fun fromWire(value: Int): MemberStatus = entries.firstOrNull { it.wire == value }
            ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "unknown member status $value")
    }
}

enum class DeviceStatus(val wire: Int) {
    ACTIVE(1),
    REVOKED(2),
}

/** Short alias used by the protocol spec for a member's role. */
typealias Role = MemberRole

/**
 * One founding admin hardware device embedded in the signed Genesis document.
 * `deviceId` must equal `SHA-256(uncompressed keystorePubSec1)`.
 */
data class Founder(
    val deviceId: ByteArray,
    val memberId: ByteArray,
    val keystorePubSec1: ByteArray,
    val displayName: String,
) {
    init {
        require(deviceId.size == P256.DEVICE_ID_LENGTH) { "founder deviceId must be 32 bytes" }
        require(memberId.size == MEMBER_ID_LENGTH) { "founder memberId must be 16 bytes" }
        require(keystorePubSec1.size == P256.UNCOMPRESSED_LENGTH && keystorePubSec1[0] == 0x04.toByte()) {
            "founder keystorePubSec1 must be 65-byte uncompressed SEC1"
        }
        require(displayName.toByteArray(Charsets.UTF_8).size in 1..MAX_NAME_BYTES) { "invalid founder display name" }
        require(P256.deviceId(keystorePubSec1).contentEquals(deviceId)) { "founder deviceId mismatch" }
        P256.parseUncompressed(keystorePubSec1)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Founder) return false
        return deviceId.contentEquals(other.deviceId) && memberId.contentEquals(other.memberId) &&
            keystorePubSec1.contentEquals(other.keystorePubSec1) && displayName == other.displayName
    }

    override fun hashCode(): Int {
        var r = deviceId.contentHashCode()
        r = 31 * r + memberId.contentHashCode()
        r = 31 * r + keystorePubSec1.contentHashCode()
        r = 31 * r + displayName.hashCode()
        return r
    }

    fun encode(): CborValue.Map = CborMapBuilder()
        .put(1, deviceId)
        .put(2, memberId)
        .put(3, keystorePubSec1)
        .put(4, displayName)
        .build()

    companion object {
        const val MEMBER_ID_LENGTH = 16
        const val MAX_NAME_BYTES = 64
        private val FIELDS = setOf(1, 2, 3, 4)

        fun decode(value: CborValue): Founder {
            val map = value.asMap()
            map.requireFields(FIELDS)
            return Founder(
                deviceId = map.bytesExact(1, P256.DEVICE_ID_LENGTH),
                memberId = map.bytesExact(2, MEMBER_ID_LENGTH),
                keystorePubSec1 = map.bytesExact(3, P256.UNCOMPRESSED_LENGTH),
                displayName = map.textMax(4, MAX_NAME_BYTES),
            )
        }
    }
}

/** Initial family policy embedded in Genesis (§FF-01, FF-05). */
data class FamilyPolicy(
    val criticalQuorum: Int,
    val routineQuorum: Int,
    /** Deterministic sequencer preference order (subset of founder deviceIds, unique). */
    val sequencerPriority: List<ByteArray>,
) {
    init {
        require(criticalQuorum >= 1) { "criticalQuorum must be >= 1" }
        require(routineQuorum >= 1 && routineQuorum <= criticalQuorum) { "routineQuorum must be in 1..criticalQuorum" }
        require(sequencerPriority.isNotEmpty()) { "sequencerPriority must not be empty" }
        for (i in 1 until sequencerPriority.size) {
            require(UnsignedBytes.COMPARATOR.compare(sequencerPriority[i - 1], sequencerPriority[i]) != 0) {
                "duplicate sequencer priority device"
            }
        }
        sequencerPriority.forEach { require(it.size == P256.DEVICE_ID_LENGTH) { "sequencer deviceId must be 32 bytes" } }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FamilyPolicy) return false
        if (criticalQuorum != other.criticalQuorum || routineQuorum != other.routineQuorum) return false
        if (sequencerPriority.size != other.sequencerPriority.size) return false
        return sequencerPriority.indices.all { sequencerPriority[it].contentEquals(other.sequencerPriority[it]) }
    }

    override fun hashCode(): Int {
        var r = criticalQuorum
        r = 31 * r + routineQuorum
        r = 31 * r + sequencerPriority.fold(0) { acc, b -> 31 * acc + b.contentHashCode() }
        return r
    }

    fun encode(): CborValue.Map = CborMapBuilder()
        .put(1, criticalQuorum)
        .put(2, routineQuorum)
        .put(
            3,
            CborValue.Arr(
                sequencerPriority.sortedWith(UnsignedBytes.COMPARATOR).map { CborValue.Bytes(it) },
            ),
        )
        .build()

    companion object {
        private val FIELDS = setOf(1, 2, 3)

        fun decode(value: CborValue): FamilyPolicy {
            val map = value.asMap()
            map.requireFields(FIELDS)
            val critical = map.uintIn(1, 1u, 32u).toInt()
            val routine = map.uintIn(2, 1u, 32u).toInt()
            val devices = map.array(3)
            require(devices.size <= 32) { "sequencerPriority too long" }
            val list = devices.map { item ->
                val b = (item as? CborValue.Bytes)?.value ?: throw WireFormatException("sequencer id must be bytes")
                if (b.size != P256.DEVICE_ID_LENGTH) throw WireFormatException("sequencer id must be 32 bytes")
                b
            }
            // Canonical encoding sorts the array, so accept only sorted unique ids.
            if (list.zipWithNext().any { (a, b) -> UnsignedBytes.COMPARATOR.compare(a, b) >= 0 }) {
                throw WireFormatException("sequencerPriority must be sorted and unique")
            }
            return try {
                FamilyPolicy(critical, routine, list)
            } catch (e: IllegalArgumentException) {
                throw WireFormatException("invalid family policy: ${e.message}", e)
            }
        }
    }
}

/** Unsigned Genesis body (fields 1..8) covered by founder signatures. */
data class GenesisBody(
    val familyId: ByteArray,
    val createdAtMs: Long,
    val protocolVersion: Int,
    val familyLabel: String,
    val founders: List<Founder>,
    val policy: FamilyPolicy,
    val recoveryAuthorityPubSec1: ByteArray?,
) {
    init {
        require(familyId.size == FAMILY_ID_LENGTH) { "familyId must be 16 bytes" }
        require(createdAtMs >= 0) { "createdAtMs must be non-negative" }
        require(protocolVersion == PROTOCOL_VERSION) { "unsupported protocolVersion $protocolVersion" }
        require(familyLabel.toByteArray(Charsets.UTF_8).size in 1..MAX_LABEL_BYTES) { "invalid family label" }
        require(founders.size in 1..MAX_FOUNDERS) { "genesis requires 1..$MAX_FOUNDERS founders" }
        val sortedFounders = founders.sortedWith { a, b -> UnsignedBytes.COMPARATOR.compare(a.deviceId, b.deviceId) }
        require(founders.indices.all { founders[it].deviceId.contentEquals(sortedFounders[it].deviceId) }) {
            "founders must be sorted by deviceId"
        }
        require(founders.map { it.deviceId.toList() }.toSet().size == founders.size) { "duplicate founder deviceId" }
        require(founders.map { it.memberId.toList() }.toSet().size == founders.size) { "duplicate founder memberId" }
        require(policy.criticalQuorum <= founders.size) { "criticalQuorum exceeds founder count" }
        require(policy.routineQuorum <= founders.size) { "routineQuorum exceeds founder count" }
        val founderIds = founders.map { it.deviceId.toList() }.toSet()
        require(policy.sequencerPriority.all { it.toList() in founderIds }) {
            "sequencerPriority must reference founder devices"
        }
        recoveryAuthorityPubSec1?.let { key ->
            require(key.size == P256.UNCOMPRESSED_LENGTH && key[0] == 0x04.toByte()) {
                "recoveryAuthorityPubSec1 must be 65-byte uncompressed SEC1"
            }
            P256.parseUncompressed(key)
        }
    }

    fun encode(): CborValue.Map = CborMapBuilder()
        .put(1, 1)
        .put(2, familyId)
        .put(3, createdAtMs)
        .put(4, protocolVersion)
        .put(5, familyLabel)
        .put(6, CborValue.Arr(founders.map { it.encode() }))
        .put(7, policy.encode())
        .put(8, recoveryAuthorityPubSec1?.let { CborValue.Bytes(it) } ?: CborValue.Null)
        .build()

    /** Exact bytes a founder device signs: `"SVAKA/v1/genesis\0" || canonical(body)`. */
    fun signingBytes(): ByteArray = DomainTags.GENESIS + CanonicalCbor.encode(encode())

    companion object {
        const val FAMILY_ID_LENGTH = 16
        const val MAX_FOUNDERS = 2
        const val MAX_LABEL_BYTES = 64
        const val PROTOCOL_VERSION = 1
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8)

        fun decodeMap(map: CborValue.Map): GenesisBody {
            map.requireFields(FIELDS)
            val version = map.uintIn(1, 1u, 1u)
            require(version == 1UL)
            val familyId = map.bytesExact(2, FAMILY_ID_LENGTH)
            val createdAt = map.uint(3)
            require(createdAt <= Long.MAX_VALUE.toULong()) { "createdAtMs overflow" }
            val protocolVersion = map.uintIn(4, 1u, 1u).toInt()
            val label = map.textMax(5, MAX_LABEL_BYTES)
            val founderItems = map.array(6)
            require(founderItems.size in 1..MAX_FOUNDERS) { "invalid founder count" }
            val founders = founderItems.map { Founder.decode(it) }
            val policy = FamilyPolicy.decode(map.get(7.toULong()) ?: throw WireFormatException("missing policy"))
            val recovery = map.nullableBytes(8)
            return try {
                GenesisBody(familyId, createdAt.toLong(), protocolVersion, label, founders, policy, recovery)
            } catch (e: IllegalArgumentException) {
                throw WireFormatException("invalid genesis body: ${e.message}", e)
            }
        }
    }
}

/**
 * Signed canonical Genesis document (productmap FF-01 / §8.3.1 domain tag
 * `"SVAKA/v1/genesis\0"`). Each founder device signs the exact canonical body bytes
 * with low-S ECDSA P-256; `familyGenesisHash = SHA-256(canonicalGenesisBytes)`.
 */
class FamilyGenesis(
    val body: GenesisBody,
    signatures: Map<ByteArray, ByteArray>,
) {
    /** Founder signatures sorted by deviceId (unsigned lexicographic order). */
    val signatures: List<Pair<ByteArray, ByteArray>>

    init {
        val normalized = signatures.entries
            .map { (k, v) -> k.copyOf() to v.copyOf() }
            .sortedWith { a, b -> UnsignedBytes.COMPARATOR.compare(a.first, b.first) }
        require(normalized.size == body.founders.size) { "every founder must sign genesis" }
        require(normalized.map { it.first.toList() }.toSet() == body.founders.map { it.deviceId.toList() }.toSet()) {
            "signature set must match founder devices"
        }
        val signingBytes = body.signingBytes()
        for ((deviceId, sig) in normalized) {
            val founder = body.founders.first { it.deviceId.contentEquals(deviceId) }
            require(P256.wellFormedLowS(sig) && sig.size == P256.SIGNATURE_LENGTH) {
                "genesis signature must be low-S 64-byte P1363"
            }
            if (!P256.verifyRaw(founder.keystorePubSec1, signingBytes, sig)) {
                throw ProtocolException(ErrorCode.INVITE_SIGNATURE_INVALID, "genesis founder signature invalid")
            }
        }
        this.signatures = normalized
    }

    val familyId: ByteArray get() = body.familyId
    val createdAtMs: Long get() = body.createdAtMs
    val founders: List<Founder> get() = body.founders
    val policy: FamilyPolicy get() = body.policy

    private val encodedCache: ByteArray by lazy {
        CanonicalCbor.encode(
            CborMapBuilder()
                .put(1, 1)
                .put(2, body.familyId)
                .put(3, body.createdAtMs)
                .put(4, body.protocolVersion)
                .put(5, body.familyLabel)
                .put(6, CborValue.Arr(body.founders.map { it.encode() }))
                .put(7, body.policy.encode())
                .put(8, body.recoveryAuthorityPubSec1?.let { CborValue.Bytes(it) } ?: CborValue.Null)
                .put(
                    9,
                    CborValue.Arr(
                        signatures.map { (deviceId, sig) ->
                            CborMapBuilder().put(1, deviceId).put(2, sig).build()
                        },
                    ),
                )
                .build(),
        )
    }

    /** Canonical signed Genesis bytes stored in `family_meta.genesis_cbor`. */
    fun encode(): ByteArray = encodedCache.copyOf()

    /** `familyGenesisHash = SHA-256(canonicalGenesisBytes)`. */
    fun familyGenesisHash(): ByteArray = MessageDigest.getInstance("SHA-256").digest(encodedCache)

    /** Out-of-band fingerprint: uppercase hex in 8 groups of 8 digits. */
    fun fingerprint(): String {
        val hex = familyGenesisHash().joinToString("") { "%02X".format(it.toInt() and 0xff) }
        return hex.chunked(8).joinToString(" ")
    }

    fun founderByDeviceId(deviceId: ByteArray): Founder? =
        body.founders.firstOrNull { it.deviceId.contentEquals(deviceId) }

    fun isFoundingAdminDevice(deviceId: ByteArray): Boolean = founderByDeviceId(deviceId) != null

    companion object {
        const val GENESIS_VERSION = 1
        private val FIELDS = setOf(1, 2, 3, 4, 5, 6, 7, 8, 9)
        private val SIG_FIELDS = setOf(1, 2)

        /** Builds and signs Genesis from sorted founders; [sign] signs the signing bytes. */
        fun sign(body: GenesisBody, sign: (deviceId: ByteArray, signingBytes: ByteArray) -> ByteArray): FamilyGenesis {
            val message = body.signingBytes()
            val sigs = body.founders.associate { founder ->
                founder.deviceId.copyOf() to sign(founder.deviceId, message)
            }
            return FamilyGenesis(body, sigs)
        }

        /** Strict decode + canonical re-encode check + full signature verification. */
        fun decode(bytes: ByteArray): FamilyGenesis {
            val map = decodeCanonicalMap(bytes)
            map.requireFields(FIELDS)
            if (map.uintIn(1, 1u, 1u) != 1UL) throw WireFormatException("unsupported genesis version")
            val body = GenesisBody.decodeMap(
                CborValue.Map(map.entries.filter { (k, _) -> (k as CborValue.UInt).value <= 8UL }),
            )
            val sigItems = map.array(9)
            if (sigItems.size != body.founders.size) throw WireFormatException("signature count mismatch")
            val sigs = LinkedHashMap<ByteArray, ByteArray>()
            var previous: ByteArray? = null
            for (item in sigItems) {
                val sigMap = item.asMap()
                sigMap.requireFields(SIG_FIELDS)
                val deviceId = sigMap.bytesExact(1, P256.DEVICE_ID_LENGTH)
                val sig = sigMap.bytesExact(2, P256.SIGNATURE_LENGTH)
                val prev = previous
                if (prev != null && UnsignedBytes.COMPARATOR.compare(prev, deviceId) >= 0) {
                    throw WireFormatException("signature entries must be strictly sorted by deviceId")
                }
                previous = deviceId
                sigs[deviceId] = sig
            }
            val genesis = try {
                FamilyGenesis(body, sigs)
            } catch (e: ProtocolException) {
                throw e
            } catch (e: IllegalArgumentException) {
                throw WireFormatException(e.message ?: "invalid genesis", e)
            }
            if (!genesis.encode().contentEquals(bytes)) throw WireFormatException("non-canonical genesis encoding")
            return genesis
        }
    }
}
