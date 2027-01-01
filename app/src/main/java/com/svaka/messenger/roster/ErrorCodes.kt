package com.svaka.messenger.roster

/** Stable protocol error codes (productmap.md §8.2). Numeric value is persisted in diagnostic logs. */
enum class ErrorCode(val numeric: Int, val symbol: String) {
    WIRE_MALFORMED(1001, "E-1001"),
    FRAME_TOO_LARGE(1002, "E-1002"),
    PROTOCOL_VERSION_UNSUPPORTED(1003, "E-1003"),

    INVITE_SIGNATURE_INVALID(2001, "E-2001"),
    INVITE_EXPIRED(2002, "E-2002"),
    INVITE_ALREADY_USED(2003, "E-2003"),
    INVITE_NONCE_BURNED(2004, "E-2004"),
    BOOTSTRAP_PSK_PROOF_FAILED(2005, "E-2005"),
    ATTESTATION_CHAIN_UNTRUSTED(2006, "E-2006"),
    ATTESTATION_CRL_STALE(2007, "E-2007"),
    SAS_MISMATCH_OR_CANCELLED(2008, "E-2008"),
    TARGET_MEMBER_MISMATCH(2009, "E-2009"),
    QUORUM_INSUFFICIENT(2010, "E-2010"),

    MLS_DECRYPT_AUTH_FAILED(3001, "E-3001"),
    MLS_EPOCH_GAP_MISSING_COMMITS(3002, "E-3002"),
    MLS_POLICY_REJECTED(3003, "E-3003"),
    MLS_COMMIT_CHAIN_MISMATCH(3004, "E-3004"),
    MLS_SEQUENCER_TERM_STALE(3005, "E-3005"),
    KEY_PACKAGE_POOL_EMPTY(3006, "E-3006"),
    CAS_VERSION_CONFLICT(3007, "E-3007"),
    STORAGE_TX_ABORTED(3008, "E-3008"),
    NATIVE_BRIDGE_PANIC(3009, "E-3009"),

    PEER_UNREACHABLE(4001, "E-4001"),
    PEER_CERT_PIN_MISMATCH(4002, "E-4002"),
    PUSH_ENDPOINT_HTTP_FAIL(4003, "E-4003"),
    PUSH_TICKET_REPLAY_OR_EXPIRED(4004, "E-4004"),

    VAULT_LOCKED(5001, "E-5001"),
    KEYSTORE_BIOMETRIC_INVALIDATED(5002, "E-5002"),
    DEK_SEAL_FAILED(5003, "E-5003"),
    BLOB_HASH_MISMATCH(5004, "E-5004"),
    BACKUP_AUTH_FAILED(5005, "E-5005"),
    BACKUP_KDF_PARAMS_UNSAFE(5006, "E-5006"),

    CALL_SESSION_NOT_ADMITTED(6001, "E-6001"),
    CALL_PARTICIPANT_CAP(6002, "E-6002"),
    DTLS_FINGERPRINT_MISMATCH(6003, "E-6003"),

    STORAGE_QUOTA_FULL(7001, "E-7001"),
    MIGRATION_PRECHECK_FAILED(7002, "E-7002"),
    ;

    /** Numeric code without the `E-` prefix (persisted in diagnostic logs). */
    val code: Int get() = numeric

    override fun toString(): String = symbol
}

/** Typed protocol failure with a stable error code; never parse message text for behavior. */
open class ProtocolException(
    val error: ErrorCode,
    message: String,
    cause: Throwable? = null,
) : RuntimeException("${error.symbol} $message", cause)
