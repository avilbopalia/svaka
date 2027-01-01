package com.svaka.messenger.security.attestation

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.math.BigInteger

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class GoogleAttestationStatusFetcherTest {
    private val sampleJson = """
        {"entries": {
          "6681152659205225093" : {"status": "REVOKED", "reason": "KEY_COMPROMISE"},
          "8350192447815228107" : {"status": "REVOKED", "reason": "KEY_COMPROMISE"},
          "42" : {"status": "VALID"}
        }}
    """.trimIndent()

    @Test
    fun parses_only_revoked_serials() {
        val revoked = GoogleAttestationStatusFetcher.parseRevokedSerials(sampleJson)
        assertEquals(
            setOf(BigInteger("6681152659205225093"), BigInteger("8350192447815228107")),
            revoked,
        )
    }

    @Test
    fun refresh_into_cache_makes_revoked_serial_report_revoked_and_others_good() {
        val fetcher = GoogleAttestationStatusFetcher(
            fetchBytes = { sampleJson.toByteArray(Charsets.UTF_8) },
            clockMs = { 100_000L },
        )
        val cache = CrlCache()
        assertEquals(2, fetcher.refreshInto(cache))
        assertEquals(
            CrlStatus.REVOKED,
            cache.statusForSerial(BigInteger("6681152659205225093"), 100_000L).status,
        )
        assertEquals(
            CrlStatus.GOOD,
            cache.statusForSerial(BigInteger("42"), 100_000L).status,
        )
    }

    @Test
    fun malformed_and_oversized_feeds_fail_closed() {
        assertThrows(AttestationStatusFetchException::class.java) {
            GoogleAttestationStatusFetcher.parseRevokedSerials("""{"nope":{}}""")
        }
        val many = (1..5).joinToString(",") { "\"$it\":{\"status\":\"REVOKED\"}" }
        assertThrows(AttestationStatusFetchException::class.java) {
            GoogleAttestationStatusFetcher.parseRevokedSerials("""{"entries":{$many}}""", maxEntries = 2)
        }
        val fetcher = GoogleAttestationStatusFetcher(fetchBytes = { ByteArray(2_000_000) }, maxBytes = 1024)
        assertThrows(AttestationStatusFetchException::class.java) { fetcher.revokedSerials() }
        assertTrue(true)
    }
}
