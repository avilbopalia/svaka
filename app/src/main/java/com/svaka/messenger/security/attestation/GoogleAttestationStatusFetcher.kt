package com.svaka.messenger.security.attestation

import java.math.BigInteger

class AttestationStatusFetchException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Live revocation feed for Android hardware attestation (supersedes offline-only CRL cache).
 *
 * Google publishes revoked attestation-key serials as JSON at
 * `https://android.googleapis.com/attestation/status`:
 * `{"entries": {"<decimalSerial>": {"status": "REVOKED", "reason": "..."}, ...}}`.
 * A serial absent from the feed is not revoked. [refreshInto] records the feed into [CrlCache]
 * as a fresh snapshot, so [AttestationVerifier] reports REVOKED/GOOD from live data instead of
 * UNAVAILABLE. Transport is injected (`fetchBytes`) so the parser/policy is host-testable and
 * the production OkHttp getter stays in the composition root.
 */
class GoogleAttestationStatusFetcher(
    private val fetchBytes: (url: String) -> ByteArray,
    private val statusUrl: String = STATUS_URL,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val maxBytes: Int = MAX_BYTES,
    private val maxEntries: Int = MAX_ENTRIES,
) {
    fun revokedSerials(): Set<BigInteger> {
        val bytes = try {
            fetchBytes(statusUrl)
        } catch (e: Exception) {
            throw AttestationStatusFetchException("attestation status fetch failed", e)
        }
        if (bytes.size > maxBytes) {
            throw AttestationStatusFetchException("attestation status response exceeds $maxBytes bytes")
        }
        return parseRevokedSerials(String(bytes, Charsets.UTF_8), maxEntries)
    }

    /** Fetches the feed and replaces [cache] with a fresh snapshot; returns revoked count. */
    fun refreshInto(cache: CrlCache): Int {
        val revoked = revokedSerials()
        cache.recordSnapshot(revoked.associateWith { true }, cachedAtMs = clockMs())
        return revoked.size
    }

    companion object {
        const val STATUS_URL = "https://android.googleapis.com/attestation/status"
        const val MAX_BYTES = 1_048_576
        const val MAX_ENTRIES = 65_536

        private val ENTRY_REGEX = Regex(""""(\d+)"\s*:\s*\{([^{}]*)\}""")
        private val REVOKED_REGEX = Regex(""""status"\s*:\s*"REVOKED"""")

        /**
         * Parses revoked decimal serials from the status JSON. Bounds-checked before use:
         * the `"entries"` object must be present and entry count must not exceed [maxEntries].
         */
        fun parseRevokedSerials(json: String, maxEntries: Int = MAX_ENTRIES): Set<BigInteger> {
            if (!json.contains("\"entries\"")) {
                throw AttestationStatusFetchException("attestation status JSON missing entries object")
            }
            val matches = ENTRY_REGEX.findAll(json).toList()
            if (matches.size > maxEntries) {
                throw AttestationStatusFetchException("attestation status entries exceed $maxEntries")
            }
            val revoked = LinkedHashSet<BigInteger>()
            for (m in matches) {
                if (REVOKED_REGEX.containsMatchIn(m.groupValues[2])) {
                    val serial = BigInteger(m.groupValues[1])
                    if (serial.signum() > 0) revoked.add(serial)
                }
            }
            return revoked
        }
    }
}
