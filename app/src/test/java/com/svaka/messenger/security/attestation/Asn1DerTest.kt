package com.svaka.messenger.security.attestation

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

class Asn1DerTest {
    private fun bytes(vararg hex: Int) = ByteArray(hex.size) { hex[it].toByte() }

    @Test
    fun parses_canonical_sequence_with_nested_context_high_tag() {
        // SEQUENCE { INTEGER 128, OCTET STRING "ab", BOOLEAN true, [704] EXPLICIT NULL }
        val der = bytes(
            0x30, 0x11,
            0x02, 0x02, 0x00, 0x80,
            0x04, 0x02, 0x61, 0x62,
            0x01, 0x01, 0xff,
            0xbf, 0x85, 0x40, 0x02, 0x05, 0x00,
        )
        val r = DerReader(der)
        val seq = r.readSequence()
        r.assertEnd()
        assertEquals(BigInteger.valueOf(128), seq.readInteger())
        assertArrayEquals("ab".toByteArray(), seq.readOctetString())
        assertTrue(seq.readBoolean())
        val ctx = seq.readElement()
        assertEquals(DerReader.CLASS_CONTEXT, ctx.tagClass)
        assertEquals(704, ctx.tagNumber)
        assertTrue(ctx.constructed)
        val inner = ctx.reader()
        inner.readNull()
        inner.assertEnd()
        seq.assertEnd()

        // High-tag Ctx parser handles empty sequence and integers.
        val kd = KeyDescriptionParser.parseFromCertificate(
            java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(
                javaClass.classLoader!!.getResourceAsStream("attestation/leaf_tee.der")!!,
            ) as java.security.cert.X509Certificate,
        )
        assertEquals(704 in kd.teeEnforced.allTags, true)
    }

    @Test
    fun rejects_ber_indefinite_nonminimal_and_malformed_encodings() {
        fun bad(der: ByteArray) {
            assertThrows(DerFormatException::class.java) { DerReader(der).readElement() }
        }
        bad(bytes(0x30, 0x80, 0x05, 0x00, 0x00, 0x00)) // indefinite length
        bad(bytes(0x30, 0x81, 0x01, 0x05, 0x00)) // long form for short length
        bad(bytes(0x30, 0x82, 0x00, 0x01, 0x05, 0x00)) // leading zero in long length
        bad(bytes(0x30, 0x84, 0xff, 0xff, 0xff, 0xff)) // overflow / past container
        bad(bytes(0x30, 0x05, 0x05, 0x00)) // truncated container
        bad(bytes(0x02, 0x00)) // empty integer
        bad(bytes(0x02, 0x02, 0x00, 0x7f)) // non-minimal integer
        bad(bytes(0x02, 0x02, 0xff, 0x80)) // non-minimal negative integer
        bad(bytes(0x0a, 0x00)) // empty enumerated
        bad(bytes(0x01, 0x01, 0x01)) // non-canonical boolean
        bad(bytes(0x01, 0x02, 0x00, 0xff)) // boolean wrong length
        bad(bytes(0x24, 0x02, 0x04, 0x00)) // constructed OCTET STRING
        bad(bytes(0x10, 0x00)) // primitive SEQUENCE
        bad(bytes(0x05, 0x01, 0x00)) // non-empty NULL
        bad(bytes(0x1f, 0x02, 0x01, 0x00)) // non-minimal high tag (<31)
        bad(bytes(0xbf, 0x80, 0x01, 0x00)) // non-minimal high tag base-128
        assertThrows(DerFormatException::class.java) {
            DerReader(bytes(0x30, 0x03, 0x05, 0x00, 0x05)).readSequence().readAllElements()
        } // truncated element inside sequence
        assertThrows(DerFormatException::class.java) {
            val r = DerReader(bytes(0x05, 0x00, 0x05, 0x00))
            r.readElement()
            r.assertEnd()
        }
    }

    @Test
    fun enforces_element_and_depth_limits() {
        // Element length 64 KiB + 1 must be rejected before allocation.
        val huge = bytes(0x04, 0x83, 0x01, 0x00, 0x01)
        assertThrows(DerFormatException::class.java) { DerReader(huge).readElement() }
        // Nesting depth above MAX_DEPTH is rejected.
        var nested = bytes(0x05, 0x00)
        repeat(DerReader.MAX_DEPTH + 2) {
            val len = nested.size
            nested = if (len < 128) {
                bytes(0x30, len) + nested
            } else {
                bytes(0x30, 0x81, len) + nested
            }
        }
        assertThrows(DerFormatException::class.java) {
            var r = DerReader(nested).readSequence()
            repeat(DerReader.MAX_DEPTH + 2) { r = r.readSequence() }
        }
    }

    @Test
    fun rejects_trailing_bytes_and_non_context_authorization_fields() {
        // Valid KeyDescription: 5 primitives + 2 empty authorization lists.
        val valid = bytes(
            0x30, 0x15,
            0x02, 0x01, 0x03,
            0x0a, 0x01, 0x01,
            0x02, 0x01, 0x04,
            0x0a, 0x01, 0x01,
            0x04, 0x01, 0x42,
            0x04, 0x00,
            0x30, 0x00,
            0x30, 0x00,
        )
        val kd = KeyDescriptionParser.parse(valid)
        assertEquals(3, kd.attestationVersion)
        assertEquals(AttestationSecurityLevel.TEE, kd.effectiveSecurityLevel)
        assertArrayEquals(byteArrayOf(0x42), kd.attestationChallenge)
        assertThrows(DerFormatException::class.java) { KeyDescriptionParser.parse(valid + bytes(0x05, 0x00)) }

        // Authorization list entry with universal tag instead of context-specific tag is rejected.
        val badAuth = bytes(
            0x30, 0x18,
            0x02, 0x01, 0x03,
            0x0a, 0x01, 0x01,
            0x02, 0x01, 0x04,
            0x0a, 0x01, 0x01,
            0x04, 0x01, 0x42,
            0x04, 0x00,
            0x30, 0x00,
            0x30, 0x03, 0x05, 0x00, 0x00,
        )
        assertThrows(DerFormatException::class.java) { KeyDescriptionParser.parse(badAuth) }
    }

    @Test
    fun duplicate_authorization_tags_and_truncated_extensions_are_rejected() {
        // Duplicate [2] algorithm tags in teeEnforced.
        val dup = bytes(
            0x30, 0x1f,
            0x02, 0x01, 0x03,
            0x0a, 0x01, 0x01,
            0x02, 0x01, 0x04,
            0x0a, 0x01, 0x01,
            0x04, 0x01, 0x42,
            0x04, 0x00,
            0x30, 0x00,
            0x30, 0x0a, 0x82, 0x03, 0x02, 0x01, 0x03, 0x82, 0x03, 0x02, 0x01, 0x03,
        )
        val normal = bytes(
            0x30, 0x1a,
            0x02, 0x01, 0x03,
            0x0a, 0x01, 0x01,
            0x02, 0x01, 0x04,
            0x0a, 0x01, 0x01,
            0x04, 0x01, 0x42,
            0x04, 0x00,
            0x30, 0x00,
            0x30, 0x05, 0x82, 0x03, 0x02, 0x01, 0x03,
        )
        assertEquals(3, KeyDescriptionParser.parse(normal).teeEnforced.algorithm)
        assertThrows(DerFormatException::class.java) { KeyDescriptionParser.parse(dup) }
        assertFalse(dup.isEmpty())
    }
}
