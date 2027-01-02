package com.svaka.messenger.security.attestation

import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Android Key Attestation extension OID (KeyDescription). */
const val KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

enum class AttestationSecurityLevel(val wireValue: Int, val label: String) {
    SOFTWARE(0, "Software"),
    TEE(1, "TEE"),
    STRONGBOX(2, "StrongBox"),
    ;

    companion object {
        fun fromWire(value: Int): AttestationSecurityLevel =
            entries.firstOrNull { it.wireValue == value }
                ?: throw DerFormatException("unknown attestation security level $value")
    }
}

enum class VerifiedBootState(val wireValue: Int, val label: String) {
    VERIFIED(0, "Verified"),
    SELF_SIGNED(1, "Self-signed"),
    UNVERIFIED(2, "Unverified"),
    FAILED(3, "Failed"),
    ;

    companion object {
        fun fromWire(value: Int): VerifiedBootState =
            entries.firstOrNull { it.wireValue == value }
                ?: throw DerFormatException("unknown verified boot state $value")
    }
}

data class RootOfTrust(
    val verifiedBootKey: ByteArray,
    val deviceLocked: Boolean,
    val verifiedBootState: VerifiedBootState,
    val verifiedBootHash: ByteArray?,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RootOfTrust) return false
        return verifiedBootKey.contentEquals(other.verifiedBootKey) &&
            deviceLocked == other.deviceLocked &&
            verifiedBootState == other.verifiedBootState &&
            verifiedBootHash.contentEqualsNullable(other.verifiedBootHash)
    }

    override fun hashCode(): Int {
        var r = verifiedBootKey.contentHashCode()
        r = 31 * r + deviceLocked.hashCode()
        r = 31 * r + verifiedBootState.hashCode()
        r = 31 * r + (verifiedBootHash?.contentHashCode() ?: 0)
        return r
    }
}

private fun ByteArray?.contentEqualsNullable(other: ByteArray?): Boolean {
    if (this == null || other == null) return this == null && other == null
    return contentEquals(other)
}

data class AuthorizationList(
    val purpose: Set<Int> = emptySet(),
    val algorithm: Int? = null,
    val keySize: Int? = null,
    val digests: Set<Int> = emptySet(),
    val ecCurve: Int? = null,
    val origin: Int? = null,
    val noAuthRequired: Boolean? = null,
    val userAuthType: Int? = null,
    val rollbackResistance: Boolean? = null,
    val rootOfTrust: RootOfTrust? = null,
    val osVersion: Int? = null,
    val osPatchLevel: Int? = null,
    val vendorPatchLevel: Int? = null,
    val bootPatchLevel: Int? = null,
    val creationDateTime: Long? = null,
    val attestationApplicationId: ByteArray? = null,
    val allTags: Set<Int> = emptySet(),
)

data class KeyDescription(
    val attestationVersion: Int,
    val attestationSecurityLevel: AttestationSecurityLevel,
    val keymasterVersion: Int,
    val keymasterSecurityLevel: AttestationSecurityLevel,
    val attestationChallenge: ByteArray,
    val uniqueId: ByteArray,
    val softwareEnforced: AuthorizationList,
    val teeEnforced: AuthorizationList,
) {
    val effectiveSecurityLevel: AttestationSecurityLevel
        get() = if (attestationSecurityLevel.wireValue <= keymasterSecurityLevel.wireValue) {
            attestationSecurityLevel
        } else {
            keymasterSecurityLevel
        }

    val rootOfTrust: RootOfTrust?
        get() = teeEnforced.rootOfTrust ?: softwareEnforced.rootOfTrust

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyDescription) return false
        return attestationVersion == other.attestationVersion &&
            attestationSecurityLevel == other.attestationSecurityLevel &&
            keymasterVersion == other.keymasterVersion &&
            keymasterSecurityLevel == other.keymasterSecurityLevel &&
            attestationChallenge.contentEquals(other.attestationChallenge) &&
            uniqueId.contentEquals(other.uniqueId) &&
            softwareEnforced == other.softwareEnforced &&
            teeEnforced == other.teeEnforced
    }

    override fun hashCode(): Int {
        var r = attestationVersion
        r = 31 * r + attestationSecurityLevel.hashCode()
        r = 31 * r + keymasterVersion
        r = 31 * r + keymasterSecurityLevel.hashCode()
        r = 31 * r + attestationChallenge.contentHashCode()
        r = 31 * r + uniqueId.contentHashCode()
        r = 31 * r + softwareEnforced.hashCode()
        r = 31 * r + teeEnforced.hashCode()
        return r
    }
}

object KeyDescriptionParser {
    private const val TAG_PURPOSE = 1
    private const val TAG_ALGORITHM = 2
    private const val TAG_KEY_SIZE = 3
    private const val TAG_DIGEST = 5
    private const val TAG_EC_CURVE = 10
    private const val TAG_ORIGIN = 702
    private const val TAG_ROLLBACK_RESISTANCE = 303
    private const val TAG_NO_AUTH_REQUIRED = 503
    private const val TAG_USER_AUTH_TYPE = 504
    private const val TAG_CREATION_DATE_TIME = 701
    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_OS_VERSION = 705
    private const val TAG_OS_PATCH_LEVEL = 706
    private const val TAG_VENDOR_PATCH_LEVEL = 707
    private const val TAG_BOOT_PATCH_LEVEL = 708
    private const val TAG_ATTESTATION_APPLICATION_ID = 709

    /** Parses the DER bytes of a KeyDescription SEQUENCE. */
    fun parse(der: ByteArray): KeyDescription {
        val outer = DerReader(der)
        val seq = outer.readSequence()
        outer.assertEnd()
        return parseSequence(seq)
    }

    private fun parseSequence(seq: DerReader): KeyDescription {
        val attestationVersion = seq.readInt()
        val attestationSecurityLevel = AttestationSecurityLevel.fromWire(seq.readEnumerated())
        val keymasterVersion = seq.readInt()
        val keymasterSecurityLevel = AttestationSecurityLevel.fromWire(seq.readEnumerated())
        val attestationChallenge = seq.readOctetString()
        val uniqueId = seq.readOctetString()
        val softwareEnforced = parseAuthorizationList(seq.readSequence())
        val teeEnforced = parseAuthorizationList(seq.readSequence())
        seq.assertEnd()
        return KeyDescription(
            attestationVersion = attestationVersion,
            attestationSecurityLevel = attestationSecurityLevel,
            keymasterVersion = keymasterVersion,
            keymasterSecurityLevel = keymasterSecurityLevel,
            attestationChallenge = attestationChallenge,
            uniqueId = uniqueId,
            softwareEnforced = softwareEnforced,
            teeEnforced = teeEnforced,
        )
    }

    private fun parseAuthorizationList(seq: DerReader): AuthorizationList {
        val tags = HashSet<Int>()
        var purpose = emptySet<Int>()
        var algorithm: Int? = null
        var keySize: Int? = null
        var digests = emptySet<Int>()
        var ecCurve: Int? = null
        var origin: Int? = null
        var noAuthRequired: Boolean? = null
        var userAuthType: Int? = null
        var rollbackResistance: Boolean? = null
        var rootOfTrust: RootOfTrust? = null
        var osVersion: Int? = null
        var osPatchLevel: Int? = null
        var vendorPatchLevel: Int? = null
        var bootPatchLevel: Int? = null
        var creationDateTime: Long? = null
        var attestationApplicationId: ByteArray? = null
        for (element in seq.readAllElements()) {
            if (element.tagClass != DerReader.CLASS_CONTEXT) {
                throw DerFormatException("authorization list entry must be context-specific")
            }
            if (!tags.add(element.tagNumber)) {
                throw DerFormatException("duplicate authorization list tag ${element.tagNumber}")
            }
            // AuthorizationList fields use EXPLICIT tagging: content is a DER-encoded value.
            val value = element.content
            when (element.tagNumber) {
                TAG_PURPOSE -> purpose = readSetOfInts(value)
                TAG_ALGORITHM -> algorithm = DerReader(value).readInt()
                TAG_KEY_SIZE -> keySize = DerReader(value).readInt()
                TAG_DIGEST -> digests = readSetOfInts(value)
                TAG_EC_CURVE -> ecCurve = DerReader(value).readInt()
                TAG_ORIGIN -> origin = DerReader(value).readInt()
                TAG_ROLLBACK_RESISTANCE -> rollbackResistance = DerReader(value).readNull().let { true }
                TAG_NO_AUTH_REQUIRED -> noAuthRequired = DerReader(value).readNull().let { true }
                TAG_USER_AUTH_TYPE -> userAuthType = DerReader(value).readInt()
                TAG_CREATION_DATE_TIME -> creationDateTime = DerReader(value).readInteger().toLong()
                TAG_ROOT_OF_TRUST -> rootOfTrust = parseRootOfTrust(value)
                TAG_OS_VERSION -> osVersion = DerReader(value).readInt()
                TAG_OS_PATCH_LEVEL -> osPatchLevel = DerReader(value).readInt()
                TAG_VENDOR_PATCH_LEVEL -> vendorPatchLevel = DerReader(value).readInt()
                TAG_BOOT_PATCH_LEVEL -> bootPatchLevel = DerReader(value).readInt()
                TAG_ATTESTATION_APPLICATION_ID -> attestationApplicationId = DerReader(value).readOctetString()
                else -> Unit // Unknown/newer tag: retained in allTags for policy inspection, not trusted.
            }
        }
        return AuthorizationList(
            purpose = purpose,
            algorithm = algorithm,
            keySize = keySize,
            digests = digests,
            ecCurve = ecCurve,
            origin = origin,
            noAuthRequired = noAuthRequired,
            userAuthType = userAuthType,
            rollbackResistance = rollbackResistance,
            rootOfTrust = rootOfTrust,
            osVersion = osVersion,
            osPatchLevel = osPatchLevel,
            vendorPatchLevel = vendorPatchLevel,
            bootPatchLevel = bootPatchLevel,
            creationDateTime = creationDateTime,
            attestationApplicationId = attestationApplicationId,
            allTags = tags,
        )
    }

    private fun readSetOfInts(der: ByteArray): Set<Int> {
        val r = DerReader(der)
        val set = r.readExpected(DerReader.CLASS_UNIVERSAL, DerReader.TAG_SET, constructed = true)
        val out = LinkedHashSet<Int>()
        val sr = set.reader()
        while (sr.hasMore()) out += sr.readInt()
        r.assertEnd()
        return out
    }

    private fun parseRootOfTrust(der: ByteArray): RootOfTrust {
        val r = DerReader(der)
        val seq = r.readSequence()
        r.assertEnd()
        val bootKey = seq.readOctetString()
        val locked = seq.readBoolean()
        val bootState = VerifiedBootState.fromWire(seq.readEnumerated())
        val bootHash = if (seq.hasMore()) seq.readOctetString() else null
        seq.assertEnd()
        return RootOfTrust(bootKey, locked, bootState, bootHash)
    }

    /** Extracts KeyDescription from a leaf certificate's attestation extension. */
    fun parseFromCertificate(certificate: X509Certificate): KeyDescription {
        val extension = certificate.getExtensionValue(KEY_ATTESTATION_OID)
            ?: throw DerFormatException("certificate has no key attestation extension")
        val extnValue = DerReader(extension).let {
            val v = it.readOctetString()
            it.assertEnd()
            v
        }
        // Android KeyDescription is a SEQUENCE placed directly as extnValue. Some encoders wrap
        // it in an additional OCTET STRING; accept exactly one such wrapper.
        val payload = if (extnValue.isNotEmpty() && extnValue[0] == 0x04.toByte()) {
            DerReader(extnValue).let {
                val v = it.readOctetString()
                it.assertEnd()
                v
            }
        } else {
            extnValue
        }
        return parse(payload)
    }
}

object AttestationChallenge {
    /** challenge = SHA-256("SVAKA/v1/attest-challenge\0" || inviteId || joinNonce). */
    fun derive(inviteId: ByteArray, joinNonce: ByteArray): ByteArray {
        require(inviteId.isNotEmpty() && inviteId.size <= 64) { "invalid inviteId length" }
        require(joinNonce.isNotEmpty() && joinNonce.size <= 64) { "invalid joinNonce length" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update("SVAKA/v1/attest-challenge\u0000".toByteArray(Charsets.US_ASCII))
        md.update(inviteId)
        md.update(joinNonce)
        return md.digest()
    }
}

enum class CrlStatus(val label: String) {
    GOOD("Not revoked"),
    REVOKED("Revoked"),
    STALE("CRL stale"),
    UNAVAILABLE("CRL unavailable offline"),
}

enum class AttestationFailureCode(val errorCode: String) {
    MALFORMED("E-2006"),
    CHAIN_UNTRUSTED("E-2006"),
    CHAIN_SIGNATURE_INVALID("E-2006"),
    LEAF_EXPIRED("E-2006"),
    LEAF_NOT_YET_VALID("E-2006"),
    SOFTWARE_KEY_BLOCKED("E-2006"),
    STRONGBOX_REQUIRED("E-2006"),
    CHALLENGE_MISMATCH("E-2006"),
    KEY_ALGORITHM_POLICY("E-2006"),
    CRL_REVOKED("E-2006"),
    CRL_STALE_BLOCKED("E-2007"),
    BOOT_STATE_BLOCKED("E-2006"),
    DEVICE_UNLOCKED_BLOCKED("E-2006"),
    MISSING_ROOT_OF_TRUST("E-2006"),
}

class AttestationException(
    val failure: AttestationFailureCode,
    val detail: String,
) : Exception("${failure.errorCode} ${failure.name}: $detail")

data class AttestationPolicy(
    /** DER-encoded Google hardware attestation root certificates provisioned in app assets. */
    val trustedRootsDer: List<ByteArray>,
    val allowTee: Boolean = true,
    val requireStrongBox: Boolean = false,
    val requireHardwareBacked: Boolean = true,
    val allowVerifiedBootStates: Set<VerifiedBootState> = setOf(VerifiedBootState.VERIFIED),
    val requireDeviceLocked: Boolean = true,
    val blockOnStaleCrl: Boolean = true,
    val requireGeneratedKey: Boolean = true,
    val maxCrlAgeHours: Long = 7L * 24L,
    val requiredKeySizeBits: Int = 256,
    val requireAttestationExtension: Boolean = true,
)

data class AttestationVerificationResult(
    val leafCertificate: X509Certificate,
    val keyDescription: KeyDescription,
    val leafPublicKeySha256: ByteArray,
    val securityLevel: AttestationSecurityLevel,
    val bootState: VerifiedBootState,
    val deviceLocked: Boolean,
    val crlStatus: CrlStatus,
    val crlAgeHours: Long?,
    val warnings: List<String>,
    val verifiedAtMs: Long,
)

fun interface CrlStatusProvider {
    /** Returns revocation status for the leaf certificate; [cachedAtMs] null when no cached CRL. */
    fun status(leaf: X509Certificate, nowMs: Long): CrlReport
}

data class CrlReport(val status: CrlStatus, val cachedAtMs: Long? = null)

/**
 * Local Android hardware key attestation verifier (productmap FF-02, NFR-SEC-06, TC-ENR-12).
 *
 * Verifies: chain signatures up to a provisioned trust anchor, certificate validity, attestation
 * extension parse, key algorithm/size, exact challenge, security level, RootOfTrust, and CRL
 * status/freshness policy. Never claims stronger guarantees than the chain proves.
 */
class AttestationVerifier(
    private val crlProvider: CrlStatusProvider = CrlStatusProvider { _, _ -> CrlReport(CrlStatus.UNAVAILABLE, null) },
    private val certificateFactory: CertificateFactory = CertificateFactory.getInstance("X.509"),
) {
    fun verify(
        chainDer: List<ByteArray>,
        expectedChallenge: ByteArray,
        nowMs: Long,
        policy: AttestationPolicy,
    ): AttestationVerificationResult {
        if (chainDer.size < 2 || chainDer.size > 8) {
            throw AttestationException(AttestationFailureCode.CHAIN_UNTRUSTED, "chain must contain 2..8 certificates")
        }
        val certs = try {
            chainDer.map { der ->
                certificateFactory.generateCertificate(der.inputStream()) as X509Certificate
            }
        } catch (e: Exception) {
            throw AttestationException(AttestationFailureCode.MALFORMED, "certificate parse failed")
        }
        val leaf = certs.first()
        verifyChain(certs, policy, nowMs)

        val description = try {
            KeyDescriptionParser.parseFromCertificate(leaf)
        } catch (e: Exception) {
            throw AttestationException(AttestationFailureCode.MALFORMED, "attestation extension malformed or missing")
        }
        if (!MessageDigest.isEqual(description.attestationChallenge, expectedChallenge)) {
            throw AttestationException(AttestationFailureCode.CHALLENGE_MISMATCH, "attestation challenge mismatch")
        }
        val level = description.effectiveSecurityLevel
        if (policy.requireGeneratedKey && description.teeEnforced.origin != 0) {
            throw AttestationException(AttestationFailureCode.SOFTWARE_KEY_BLOCKED, "attestation origin is not generated (origin=${description.teeEnforced.origin})")
        }
        if (policy.requireStrongBox && level != AttestationSecurityLevel.STRONGBOX) {
            throw AttestationException(AttestationFailureCode.STRONGBOX_REQUIRED, "StrongBox attestation required")
        }
        if (!policy.allowTee && level == AttestationSecurityLevel.TEE) {
            throw AttestationException(AttestationFailureCode.SOFTWARE_KEY_BLOCKED, "TEE attestation disallowed by policy")
        }
        val pub = leaf.publicKey as? java.security.interfaces.ECPublicKey
            ?: throw AttestationException(AttestationFailureCode.KEY_ALGORITHM_POLICY, "leaf key is not EC")
        if (pub.params.curve.field.fieldSize != policy.requiredKeySizeBits) {
            throw AttestationException(AttestationFailureCode.KEY_ALGORITHM_POLICY, "leaf key size not P-256")
        }
        if (pub.params.order.bitLength() != 256 || pub.params.curve.field.fieldSize != 256) {
            throw AttestationException(AttestationFailureCode.KEY_ALGORITHM_POLICY, "leaf curve is not P-256")
        }
        val root = description.rootOfTrust
            ?: throw AttestationException(AttestationFailureCode.MISSING_ROOT_OF_TRUST, "RootOfTrust missing")
        if (root.verifiedBootState !in policy.allowVerifiedBootStates) {
            throw AttestationException(
                AttestationFailureCode.BOOT_STATE_BLOCKED,
                "verifiedBootState=${root.verifiedBootState.label} blocked by policy",
            )
        }
        if (policy.requireDeviceLocked && !root.deviceLocked) {
            throw AttestationException(AttestationFailureCode.DEVICE_UNLOCKED_BLOCKED, "device is not locked per attestation")
        }

        val warnings = ArrayList<String>()
        val crl = crlProvider.status(leaf, nowMs)
        val crlAgeHours = crl.cachedAtMs?.let { maxOf(0L, nowMs - it) / 3_600_000L }
        when (crl.status) {
            CrlStatus.REVOKED -> throw AttestationException(AttestationFailureCode.CRL_REVOKED, "leaf serial revoked")
            CrlStatus.STALE -> {
                warnings += "CRL_STALE: cached CRL is older than ${policy.maxCrlAgeHours}h"
                if (policy.blockOnStaleCrl) {
                    throw AttestationException(AttestationFailureCode.CRL_STALE_BLOCKED, "CRL stale and policy blocks")
                }
            }
            CrlStatus.UNAVAILABLE -> {
                warnings += "CRL_UNAVAILABLE: offline enrollment without fresh CRL"
                if (policy.blockOnStaleCrl) {
                    throw AttestationException(AttestationFailureCode.CRL_STALE_BLOCKED, "no CRL and policy blocks")
                }
            }
            CrlStatus.GOOD -> Unit
        }
        if (crlAgeHours != null && crlAgeHours > policy.maxCrlAgeHours) {
            warnings += "CRL_AGE: cached CRL age ${crlAgeHours}h exceeds ${policy.maxCrlAgeHours}h"
        }
        if (root.verifiedBootState != VerifiedBootState.VERIFIED) {
            warnings += "BOOT_STATE: ${root.verifiedBootState.label}"
        }
        val fingerprint = MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded)
        return AttestationVerificationResult(
            leafCertificate = leaf,
            keyDescription = description,
            leafPublicKeySha256 = fingerprint,
            securityLevel = level,
            bootState = root.verifiedBootState,
            deviceLocked = root.deviceLocked,
            crlStatus = crl.status,
            crlAgeHours = crlAgeHours,
            warnings = warnings,
            verifiedAtMs = nowMs,
        )
    }

    private fun verifyChain(certs: List<X509Certificate>, policy: AttestationPolicy, nowMs: Long) {
        val anchors = try {
            policy.trustedRootsDer.map { certificateFactory.generateCertificate(it.inputStream()) as X509Certificate }
        } catch (e: Exception) {
            throw AttestationException(AttestationFailureCode.CHAIN_UNTRUSTED, "trust anchor parse failed")
        }
        if (anchors.isEmpty()) {
            throw AttestationException(AttestationFailureCode.CHAIN_UNTRUSTED, "no attestation trust anchors provisioned")
        }
        val date = java.util.Date(nowMs)
        try {
            certs.first().checkValidity(date)
        } catch (e: java.security.cert.CertificateExpiredException) {
            throw AttestationException(AttestationFailureCode.LEAF_EXPIRED, "leaf certificate expired")
        } catch (e: java.security.cert.CertificateNotYetValidException) {
            throw AttestationException(AttestationFailureCode.LEAF_NOT_YET_VALID, "leaf certificate not yet valid")
        }
        for (i in 0 until certs.size - 1) {
            val child = certs[i]
            val issuer = certs[i + 1]
            try {
                child.verify(issuer.publicKey)
            } catch (e: Exception) {
                throw AttestationException(AttestationFailureCode.CHAIN_SIGNATURE_INVALID, "chain signature invalid at index $i")
            }
            if (child.issuerX500Principal != issuer.subjectX500Principal) {
                throw AttestationException(AttestationFailureCode.CHAIN_SIGNATURE_INVALID, "issuer/subject mismatch at index $i")
            }
        }
        val top = certs.last()
        val anchorMatch = anchors.any { anchor ->
            try {
                top.verify(anchor.publicKey)
                top.issuerX500Principal == anchor.subjectX500Principal
            } catch (e: Exception) {
                false
            }
        }
        // A chain that terminates directly at a pinned root certificate (top itself trusted).
        val topPinned = anchors.any { anchor -> top.encoded.contentEquals(anchor.encoded) }
        if (!anchorMatch && !topPinned) {
            throw AttestationException(AttestationFailureCode.CHAIN_UNTRUSTED, "chain does not terminate at a pinned root")
        }
        // Every issuer certificate in the presented chain must itself be valid at now.
        for (i in 1 until certs.size) {
            try {
                certs[i].checkValidity(date)
            } catch (e: Exception) {
                throw AttestationException(AttestationFailureCode.LEAF_EXPIRED, "issuer certificate invalid at index $i")
            }
        }
        if (certs.any { it.basicConstraints < 0 && certs.indexOf(it) != 0 }) {
            throw AttestationException(AttestationFailureCode.CHAIN_UNTRUSTED, "non-CA certificate in issuer position")
        }
    }
}
