package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.vault.keys.RecoveryPassphraseException
import com.svaka.messenger.vault.keys.RecoveryPassphraseWrapper
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.uintIn
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Arrays
import java.util.Base64

/**
 * Software Family Recovery Authority key material (ECDSA P-256). Private PKCS#8 bytes exist
 * only transiently during guided setup/export or recovery import; call [wipe] immediately after.
 */
class RecoveryAuthorityMaterial(
    val publicSec1: ByteArray,
    private val privatePkcs8Storage: ByteArray,
) {
    private var wiped = false

    val privatePkcs8: ByteArray
        get() {
            check(!wiped) { "recovery authority material already wiped" }
            return privatePkcs8Storage.copyOf()
        }

    fun wipe() {
        if (!wiped) {
            Arrays.fill(privatePkcs8Storage, 0)
            wiped = true
        }
    }

    companion object {
        fun generate(): RecoveryAuthorityMaterial {
            val kp = P256.generateKeyPair()
            return RecoveryAuthorityMaterial(
                publicSec1 = P256.encode(kp.public).uncompressed,
                privatePkcs8Storage = kp.private.encoded,
            )
        }
    }
}

data class RecoveryKitExport(
    val kitBytes: ByteArray,
    val recoveryPubSec1: ByteArray,
    val recoveryCode: String,
)

/** Opened kit — holds PKCS#8 private bytes in memory until [close] is called. */
class OpenedRecoveryKit(
    val recoveryPubSec1: ByteArray,
    private val pkcs8Storage: ByteArray,
    val privateKey: PrivateKey,
) : AutoCloseable {
    val privatePkcs8: ByteArray get() = pkcs8Storage.copyOf()

    override fun close() {
        Arrays.fill(pkcs8Storage, 0)
    }
}

data class RecoverySuccessionBundle(
    val envelope: GovernanceEnvelope,
    val auditEvent: SecurityAuditRecord,
)

/**
 * Family Recovery Kit export/import and Admin Succession issuance (FF-05, UC-14).
 *
 * Trust anchor: `genesis.body.recoveryAuthorityPubSec1`, cross-signed inside Genesis by founding
 * hardware admin keys. Kit payload is Argon2id + AES-256-GCM sealed by [RecoveryPassphraseWrapper];
 * the outer file is `"SVKRECK1"` (8B ASCII) || canonical CBOR sealed envelope.
 */
class RecoveryKitManager(
    private val wrapper: RecoveryPassphraseWrapper = RecoveryPassphraseWrapper(),
    private val random: SecureRandom = SecureRandom(),
) {
    fun export(
        genesis: FamilyGenesis,
        authority: RecoveryAuthorityMaterial,
        passphrase: ByteArray,
        createdAtMs: Long,
    ): RecoveryKitExport {
        val anchored = genesis.body.recoveryAuthorityPubSec1
        require(anchored != null && MessageDigest.isEqual(anchored, authority.publicSec1)) {
            "recovery authority public key is not anchored in genesis"
        }
        val pkcs8 = authority.privatePkcs8
        var payloadBytes: ByteArray? = null
        try {
            val payload = CanonicalCbor.encode(
                CborMapBuilder()
                    .put(1, PAYLOAD_VERSION)
                    .put(2, genesis.familyGenesisHash())
                    .put(3, genesis.familyId)
                    .put(4, authority.publicSec1)
                    .put(5, pkcs8)
                    .put(6, createdAtMs)
                    .build(),
            )
            payloadBytes = payload
            val sealed = wrapper.seal(payload, passphrase)
            val encoded = MAGIC + wrapper.encode(sealed)
            val recoveryCode = RECOVERY_CODE_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(encoded)
            return RecoveryKitExport(encoded, authority.publicSec1.copyOf(), recoveryCode)
        } finally {
            pkcs8.fill(0)
            payloadBytes?.fill(0)
        }
    }

    fun decodeRecoveryCode(code: String): ByteArray {
        val trimmed = code.trim()
        if (!trimmed.startsWith(RECOVERY_CODE_PREFIX)) throw RecoveryPassphraseException("invalid recovery code prefix")
        val raw = try {
            Base64.getUrlDecoder().decode(trimmed.removePrefix(RECOVERY_CODE_PREFIX))
        } catch (e: IllegalArgumentException) {
            throw RecoveryPassphraseException("invalid recovery code base64", e)
        }
        if (raw.size > MAX_KIT_BYTES || !raw.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            throw RecoveryPassphraseException("malformed recovery kit container")
        }
        return raw
    }

    fun import(
        genesis: FamilyGenesis,
        kitBytes: ByteArray,
        passphrase: ByteArray,
    ): OpenedRecoveryKit {
        if (kitBytes.size <= MAGIC.size || kitBytes.size > MAX_KIT_BYTES ||
            !kitBytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)
        ) {
            throw RecoveryPassphraseException("malformed recovery kit magic or size")
        }
        val sealed = wrapper.decode(kitBytes.copyOfRange(MAGIC.size, kitBytes.size))
        var payload: ByteArray? = null
        try {
            payload = wrapper.open(sealed, passphrase)
            val map = try {
                decodeCanonicalMap(payload)
            } catch (e: Exception) {
                throw RecoveryPassphraseException("recovery kit payload not canonical CBOR", e)
            }
            if (map.fieldSet() != PAYLOAD_FIELDS) throw RecoveryPassphraseException("unexpected recovery kit fields")
            if (map.uintIn(1, 1u, 1u) != PAYLOAD_VERSION.toULong()) throw RecoveryPassphraseException("unsupported kit version")
            val kitGenesisHash = map.bytesExact(2, 32)
            if (!MessageDigest.isEqual(kitGenesisHash, genesis.familyGenesisHash())) {
                throw RecoveryPassphraseException("recovery kit belongs to a different genesis")
            }
            if (!map.bytesExact(3, 16).contentEquals(genesis.familyId)) {
                throw RecoveryPassphraseException("recovery kit familyId mismatch")
            }
            val pub = map.bytesExact(4, P256.UNCOMPRESSED_LENGTH)
            val anchored = genesis.body.recoveryAuthorityPubSec1
            if (anchored == null || !MessageDigest.isEqual(pub, anchored)) {
                throw RecoveryPassphraseException("kit recovery key not anchored in genesis")
            }
            val pkcs8 = (map.get(5.toULong()) as CborValue.Bytes).value
            if (pkcs8.size !in PKCS8_MIN..PKCS8_MAX) throw RecoveryPassphraseException("recovery private key size out of bounds")
            val key = try {
                KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            } catch (e: Exception) {
                throw RecoveryPassphraseException("invalid recovery authority private key", e)
            }
            // Prove the PKCS#8 private key corresponds to the anchored public key.
            val probe = ByteArray(32).also { random.nextBytes(it) }
            val sig = P256.signRaw(key, probe)
            if (!P256.verifyRaw(pub, probe, sig)) {
                throw RecoveryPassphraseException("recovery private/public key mismatch")
            }
            return OpenedRecoveryKit(pub, pkcs8.copyOf(), key)
        } finally {
            payload?.fill(0)
        }
    }

    fun issueSuccession(
        genesis: FamilyGenesis,
        opened: OpenedRecoveryKit,
        successorMemberId: ByteArray,
        successorDeviceId: ByteArray,
        issuedAtMs: Long,
        nonce: ByteArray = ByteArray(16).also { random.nextBytes(it) },
    ): RecoverySuccessionBundle {
        require(MessageDigest.isEqual(opened.recoveryPubSec1, genesis.body.recoveryAuthorityPubSec1 ?: ByteArray(0))) {
            "opened kit key does not match genesis recovery anchor"
        }
        val record = GovernanceRecord(
            action = GovernanceAction.ADMIN_RECOVERY_SUCCESSION,
            familyGenesisHash = genesis.familyGenesisHash(),
            actorDeviceId = successorDeviceId,
            targetMemberId = successorMemberId,
            targetDeviceId = successorDeviceId,
            newRole = MemberRole.CO_ADMIN,
            quorumParameter = 0,
            issuedAtMs = issuedAtMs,
            nonce = nonce,
        )
        val sig = P256.signRaw(opened.privateKey, record.signingBytes())
        val envelope = GovernanceEnvelope(
            record,
            listOf(GovernanceVerifier.recoverySignerId(opened.recoveryPubSec1) to sig),
        )
        val recordHash = MessageDigest.getInstance("SHA-256").digest(record.encodeUnsigned())
        val details = CanonicalCbor.encode(
            CborMapBuilder()
                .put(1, successorDeviceId)
                .put(2, MemberRole.CO_ADMIN.wire)
                .put(3, recordHash)
                .build(),
        )
        val eventId = ByteArray(16).also { random.nextBytes(it) }
        val audit = SecurityAuditRecord.create(
            eventId = eventId,
            occurredAtMs = issuedAtMs,
            type = SecurityEventType.ADMIN_RECOVERY_SUCCESSION,
            actorDeviceId = successorDeviceId,
            subjectId = successorMemberId,
            details = details,
            sign = { msg -> P256.signRaw(opened.privateKey, msg) },
        )
        return RecoverySuccessionBundle(envelope, audit)
    }

    /**
     * Verifies a received succession on an active member device and returns the security event
     * to persist unacknowledged (persistent prominent alert until user reviews).
     */
    fun verifyIncomingSuccession(
        envelope: GovernanceEnvelope,
        auditEvent: SecurityAuditRecord,
        state: RosterStateView,
    ): Pair<AuthorityVerdict, SecurityEventEntityHolder?> {
        val verdict = GovernanceVerifier.verifyAction(envelope, state)
        if (verdict != AuthorityVerdict.Allowed) return verdict to null
        val recoveryPub = state.recoveryAuthorityPubSec1
            ?: return (AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "no recovery anchor") to null)
        if (auditEvent.type != SecurityEventType.ADMIN_RECOVERY_SUCCESSION ||
            auditEvent.actorDeviceId == null ||
            !MessageDigest.isEqual(auditEvent.actorDeviceId, envelope.record.targetDeviceId ?: return (AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "missing target device") to null)) ||
            !auditEvent.verifySignatureWith(recoveryPub)
        ) {
            return (AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "succession audit signature invalid") to null)
        }
        val expectedRecordHash = MessageDigest.getInstance("SHA-256").digest(envelope.record.encodeUnsigned())
        val details = try {
            decodeCanonicalMap(auditEvent.details)
        } catch (_: Exception) {
            return AuthorityVerdict.Denied(ErrorCode.WIRE_MALFORMED, "succession details malformed") to null
        }
        if (!MessageDigest.isEqual(details.bytes(3), expectedRecordHash)) {
            return AuthorityVerdict.Denied(ErrorCode.QUORUM_INSUFFICIENT, "audit details not bound to succession record") to null
        }
        val entity = auditEvent.toEntity()
        // Explicit check: recovery events MUST remain unacknowledged until user reviews.
        require(entity.acknowledgedAtMs == null)
        return AuthorityVerdict.Allowed to SecurityEventEntityHolder(entity)
    }

    data class SecurityEventEntityHolder(val entity: com.svaka.messenger.data.db.SecurityEventEntity)

    private fun CborValue.Map.fieldSet(): Set<Int> = entries.map { ((it.first as CborValue.UInt).value).toInt() }.toSet()

    companion object {
        val MAGIC: ByteArray = "SVKRECK1".toByteArray(Charsets.US_ASCII)
        const val RECOVERY_CODE_PREFIX = "SVAKA-KIT1:"
        const val MAX_KIT_BYTES = 64 * 1024
        const val PAYLOAD_VERSION = 1
        private val PAYLOAD_FIELDS = setOf(1, 2, 3, 4, 5, 6)
        private const val PKCS8_MIN = 32
        private const val PKCS8_MAX = 4096
    }
}
