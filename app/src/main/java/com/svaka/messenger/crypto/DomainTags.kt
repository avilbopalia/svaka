package com.svaka.messenger.crypto

/**
 * Domain separation tags (productmap.md §8.3.1): every signed or hashed byte
 * sequence is prefixed with its context's exact tag so a signature produced in
 * one context can never be replayed in another.
 *
 * Exact encoding of each tag: ASCII UTF-8 of `"SVAKA/v1/" + <name>` followed
 * by a single NUL byte (0x00), e.g. `"SVAKA/v1/genesis" + NUL`.
 *
 * The arrays are shared constants — treat them as read-only and never mutate
 * them. Use [EcdsaP1363.constantTimeEquals] (or `MessageDigest.isEqual`) when
 * comparing tag-derived bytes.
 */
object DomainTags {
    /** Version prefix shared by every domain tag. */
    const val PREFIX: String = "SVAKA/v1/"

    /** Genesis document. */
    val GENESIS: ByteArray = tag("genesis")

    /** QR invite. */
    val INVITE: ByteArray = tag("invite")

    /** Keystore device proof-of-possession signature. */
    val DEVICE_POP: ByteArray = tag("device-pop")

    /** Attestation challenge. */
    val ATTEST_CHALLENGE: ByteArray = tag("attest-challenge")

    /** `SignedKeyPackage` wrapper. */
    val KEYPACKAGE_WRAP: ByteArray = tag("keypackage-wrap")

    /** Transport key cross-certificate. */
    val TRANSPORT_CERT: ByteArray = tag("transport-cert")

    /** Role/admin delegation. */
    val ROLE_DELEGATION: ByteArray = tag("role-delegation")

    /** Revocation record. */
    val REVOCATION: ByteArray = tag("revocation")

    /** Sequencer term grant. */
    val SEQUENCER_GRANT: ByteArray = tag("sequencer-grant")

    /** Sequenced commit outer envelope. */
    val SEQUENCED_COMMIT: ByteArray = tag("sequenced-commit")

    /** Outer relay envelope. */
    val RELAY_ENVELOPE: ByteArray = tag("relay-envelope")

    /** Push ticket signature. */
    val PUSH_TICKET: ByteArray = tag("push-ticket")

    /** Vault manifest / version. */
    val VAULT_MANIFEST: ByteArray = tag("vault-manifest")

    /** Group `ConversationDescriptor`. */
    val CONVERSATION_DESCRIPTOR: ByteArray = tag("conversation-descriptor")

    /** Call session admission descriptor. */
    val CALL_SESSION: ByteArray = tag("call-session")

    /** Security audit event. */
    val SECURITY_EVENT: ByteArray = tag("security-event")

    /** SAS derivation hash input (not a signature tag). */
    val ENROLL_SAS: ByteArray = tag("enroll-sas")

    /** Transport session handshake proof. */
    val TRANSPORT_SESSION_PROOF: ByteArray = tag("transport-session-proof")

    /** All 18 tags keyed by their context name, in spec (§8.3.1) order. */
    val ALL: Map<String, ByteArray> = linkedMapOf(
        "genesis" to GENESIS,
        "invite" to INVITE,
        "device-pop" to DEVICE_POP,
        "attest-challenge" to ATTEST_CHALLENGE,
        "keypackage-wrap" to KEYPACKAGE_WRAP,
        "transport-cert" to TRANSPORT_CERT,
        "role-delegation" to ROLE_DELEGATION,
        "revocation" to REVOCATION,
        "sequencer-grant" to SEQUENCER_GRANT,
        "sequenced-commit" to SEQUENCED_COMMIT,
        "relay-envelope" to RELAY_ENVELOPE,
        "push-ticket" to PUSH_TICKET,
        "vault-manifest" to VAULT_MANIFEST,
        "conversation-descriptor" to CONVERSATION_DESCRIPTOR,
        "call-session" to CALL_SESSION,
        "security-event" to SECURITY_EVENT,
        "enroll-sas" to ENROLL_SAS,
        "transport-session-proof" to TRANSPORT_SESSION_PROOF,
    )

    /** `"SVAKA/v1/" + name + NUL` as exact ASCII bytes. */
    private fun tag(name: String): ByteArray =
        (PREFIX + name + NUL).toByteArray(Charsets.US_ASCII)

    /** The NUL byte that terminates every domain tag. */
    private const val NUL: Char = '\u0000'
}
