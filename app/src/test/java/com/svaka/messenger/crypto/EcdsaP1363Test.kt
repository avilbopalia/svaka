package com.svaka.messenger.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Tests for [EcdsaP1363] (productmap.md §8.3.11) and [DomainTags] (§8.3.1):
 * strict P1363↔DER conversion, low-S normalization, and exact domain tag bytes.
 */
class EcdsaP1363Test {
    // ---------------------------------------------------------------------
    // Spec constants
    // ---------------------------------------------------------------------

    @Test
    fun orderNAndHalfN_matchSpecLiteral() {
        assertEquals(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            EcdsaP1363.N.toString(16),
        )
        assertEquals(N.shiftRight(1), EcdsaP1363.HALF_N)
        assertEquals(N, EcdsaP1363.N)
        assertEquals(64, EcdsaP1363.RAW_SIGNATURE_LENGTH)
        assertEquals(32, EcdsaP1363.SCALAR_LENGTH)
    }

    // ---------------------------------------------------------------------
    // p1363ToDer
    // ---------------------------------------------------------------------

    @Test
    fun p1363ToDer_roundTripsBoundaryScalars() {
        val vectors = listOf(
            raw(BigInteger.ONE, BigInteger.ONE),
            // r = s = n-1
            raw(N.subtract(BigInteger.ONE), N.subtract(BigInteger.ONE)),
            // r needs left-zero padding
            raw(BigInteger.ONE.shiftLeft(240), BigInteger.ONE),
            // 31-byte r (leading 0x00 raw)
            raw(BigInteger.ONE.shiftLeft(248).subtract(BigInteger.ONE), BigInteger.ONE),
            // top bit set → DER 0x00 prefix
            raw(BigInteger.ONE.shiftLeft(255), BigInteger.ONE.shiftLeft(255)),
            // low-S boundary
            raw(HALF_N, HALF_N),
            // high-S (format-level allowed)
            raw(BigInteger.ONE, HALF_N.add(BigInteger.ONE)),
        )
        for (rawSignature in vectors) {
            val der = EcdsaP1363.p1363ToDer(rawSignature)
            assertEquals(0x30, der[0].toInt() and 0xFF)
            assertArrayEquals(rawSignature, EcdsaP1363.derToP1363Strict(der))
        }
    }

    @Test
    fun p1363ToDer_emitsMinimalEncodings() {
        // r = s = 1 → 30 06 02 01 01 02 01 01
        assertArrayEquals(
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01),
            EcdsaP1363.p1363ToDer(raw(BigInteger.ONE, BigInteger.ONE)),
        )
        // r = 2^255 (top bit set) → INTEGER content 0x21 bytes: 00 80 00 …
        val der = EcdsaP1363.p1363ToDer(raw(BigInteger.ONE.shiftLeft(255), BigInteger.ONE))
        assertEquals(0x02, der[2].toInt() and 0xFF)
        assertEquals(0x21, der[3].toInt() and 0xFF)
        assertEquals(0x00, der[4].toInt() and 0xFF)
        assertEquals(0x80, der[5].toInt() and 0xFF)
    }

    @Test
    fun p1363ToDer_rejectsMalformedRaw() {
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.p1363ToDer(ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.p1363ToDer(ByteArray(63)) }
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.p1363ToDer(ByteArray(65)) }
        // r == 0
        assertThrows(IllegalArgumentException::class.java) {
            EcdsaP1363.p1363ToDer(raw(BigInteger.ZERO, BigInteger.ONE))
        }
        // s == 0
        assertThrows(IllegalArgumentException::class.java) {
            EcdsaP1363.p1363ToDer(raw(BigInteger.ONE, BigInteger.ZERO))
        }
        // r == n, s == n
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.p1363ToDer(raw(N, BigInteger.ONE)) }
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.p1363ToDer(raw(BigInteger.ONE, N)) }
        // r == 2^256-1 (> n)
        val maxValue = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)
        assertThrows(IllegalArgumentException::class.java) {
            EcdsaP1363.p1363ToDer(raw(maxValue, BigInteger.ONE))
        }
    }

    // ---------------------------------------------------------------------
    // derToP1363Strict — rejection of malformed DER
    // ---------------------------------------------------------------------

    @Test
    fun derToP1363Strict_acceptsNMinusOneBoundary() {
        val r = N.subtract(BigInteger.ONE)
        val der = derFromScalars(r, BigInteger.ONE)
        assertArrayEquals(raw(r, BigInteger.ONE), EcdsaP1363.derToP1363Strict(der))
    }

    @Test
    fun derToP1363Strict_rejectsEmptyAndWrongTag() {
        assertThrows(EcdsaP1363.DerFormatException::class.java) { EcdsaP1363.derToP1363Strict(ByteArray(0)) }
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            // SET instead of SEQUENCE
            EcdsaP1363.derToP1363Strict(
                byteArrayOf(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01),
            )
        }
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            // INTEGER tag wrong (0x03 BIT STRING) for r
            EcdsaP1363.derToP1363Strict(
                byteArrayOf(0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01),
            )
        }
    }

    @Test
    fun derToP1363Strict_rejectsTruncatedInput() {
        assertThrows(EcdsaP1363.DerFormatException::class.java) { EcdsaP1363.derToP1363Strict(byteArrayOf(0x30)) }
        assertThrows(EcdsaP1363.DerFormatException::class.java) { EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, 0x06)) }
        val complete = EcdsaP1363.p1363ToDer(raw(BigInteger.ONE, BigInteger.ONE))
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(complete.copyOfRange(0, complete.size - 1))
        }
        // INTEGER claims 5 content bytes but only 1 follows
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, 0x06, 0x02, 0x05, 0x01, 0x02, 0x01, 0x01))
        }
    }

    @Test
    fun derToP1363Strict_rejectsTrailingBytesAfterSequence() {
        val complete = EcdsaP1363.p1363ToDer(raw(BigInteger.ONE, BigInteger.ONE))
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(complete + byteArrayOf(0x00))
        }
        // SEQUENCE length shorter than actual content → declared trailing bytes
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, 0x04, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01))
        }
    }

    @Test
    fun derToP1363Strict_rejectsTrailingBytesInsideSequence() {
        val content = integer(BigInteger.ONE.toByteArray()) +
            integer(BigInteger.ONE.toByteArray()) +
            byteArrayOf(0x00)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
        // a third INTEGER inside the SEQUENCE
        val withThird = integer(BigInteger.ONE.toByteArray()) +
            integer(BigInteger.ONE.toByteArray()) +
            integer(BigInteger.ONE.toByteArray())
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, withThird.size.toByte()) + withThird)
        }
    }

    @Test
    fun derToP1363Strict_rejectsNonMinimalLengthEncodings() {
        val oneInt = integer(BigInteger.ONE.toByteArray())
        // SEQUENCE length in long form although short form fits (0x81 0x06)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = oneInt + oneInt
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, 0x81.toByte(), content.size.toByte()) + content)
        }
        // SEQUENCE length with redundant leading octet (0x82 00 47)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = oneInt + oneInt
            EcdsaP1363.derToP1363Strict(
                byteArrayOf(0x30, 0x82.toByte(), 0x00, content.size.toByte()) + content,
            )
        }
        // INTEGER length in long form although short form fits (0x81 01)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x81.toByte(), 0x01, 0x01) + oneInt
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
        // indefinite length (0x80)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(
                byteArrayOf(0x30, 0x80.toByte(), 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00),
            )
        }
        // over-long length field (5 octets)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(
                byteArrayOf(0x30, 0x85.toByte(), 0x00, 0x00, 0x00, 0x00, 0x06) + oneInt + oneInt,
            )
        }
        // length octet count that overflows Int
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(
                byteArrayOf(0x30, 0x84.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()) +
                    oneInt + oneInt,
            )
        }
    }

    @Test
    fun derToP1363Strict_rejectsNegativeIntegers() {
        // 0x80 top bit set without a leading 0x00 → negative
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x01, 0x80.toByte()) + integer(BigInteger.ONE.toByteArray())
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x02, 0x80.toByte(), 0x01) + integer(BigInteger.ONE.toByteArray())
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
    }

    @Test
    fun derToP1363Strict_rejectsNonMinimalLeadingZero() {
        // leading 0x00 unnecessary: next octet top bit is clear (00 7F …)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x02, 0x00, 0x7F) + integer(BigInteger.ONE.toByteArray())
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
        // double leading zeros (00 00 …)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x02, 0x00, 0x00) + integer(BigInteger.ONE.toByteArray())
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
    }

    @Test
    fun derToP1363Strict_rejectsZeroLengthInteger() {
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x00) + integer(BigInteger.ONE.toByteArray())
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
    }

    @Test
    fun derToP1363Strict_rejectsZeroScalars() {
        // r == 0 → INTEGER 02 01 00
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x01, 0x00) + integer(BigInteger.ONE.toByteArray())
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
        // s == 0
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = integer(BigInteger.ONE.toByteArray()) + byteArrayOf(0x02, 0x01, 0x00)
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
    }

    @Test
    fun derToP1363Strict_rejectsScalarsAtOrAboveOrder() {
        assertThrows(EcdsaP1363.DerFormatException::class.java) { EcdsaP1363.derToP1363Strict(derFromScalars(N, BigInteger.ONE)) }
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(derFromScalars(N.add(BigInteger.ONE), BigInteger.ONE))
        }
        assertThrows(EcdsaP1363.DerFormatException::class.java) { EcdsaP1363.derToP1363Strict(derFromScalars(BigInteger.ONE, N)) }
        val maxValue = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)
        assertThrows(EcdsaP1363.DerFormatException::class.java) { EcdsaP1363.derToP1363Strict(derFromScalars(maxValue, maxValue)) }
    }

    @Test
    fun derToP1363Strict_rejectsOversizedIntegerContent() {
        // 34-byte INTEGER content (> 33) — length rule fires before value checks
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            val content = byteArrayOf(0x02, 0x22) + ByteArray(34) { 0x01 } + integer(BigInteger.ONE.toByteArray())
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, content.size.toByte()) + content)
        }
    }

    // ---------------------------------------------------------------------
    // Low-S normalization
    // ---------------------------------------------------------------------

    @Test
    fun normalizeLowS_halfNBoundary() {
        val atHalf = raw(BigInteger.ONE, HALF_N)
        assertTrue(EcdsaP1363.isLowS(atHalf))
        assertArrayEquals(atHalf, EcdsaP1363.normalizeLowS(atHalf))
    }

    @Test
    fun normalizeLowS_halfNPlusOneFlipsToHalfN() {
        val aboveHalf = raw(BigInteger.ONE, HALF_N.add(BigInteger.ONE))
        assertFalse(EcdsaP1363.isLowS(aboveHalf))

        val normalized = EcdsaP1363.normalizeLowS(aboveHalf)
        // n = 2*halfN + 1  ⇒  n - (halfN + 1) = halfN
        assertArrayEquals(bytes32(BigInteger.ONE), normalized.copyOfRange(0, 32))
        assertArrayEquals(bytes32(HALF_N), normalized.copyOfRange(32, 64))
        assertTrue(EcdsaP1363.isLowS(normalized))
        // idempotent
        assertArrayEquals(normalized, EcdsaP1363.normalizeLowS(normalized))
        // DER roundtrip preserves the normalized form
        assertArrayEquals(normalized, EcdsaP1363.derToP1363Strict(EcdsaP1363.p1363ToDer(normalized)))
    }

    @Test
    fun lowSGates_rejectMalformedRaw() {
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.isLowS(ByteArray(63)) }
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.isLowS(ByteArray(65)) }
        assertThrows(IllegalArgumentException::class.java) { EcdsaP1363.normalizeLowS(ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) {
            EcdsaP1363.normalizeLowS(raw(BigInteger.ZERO, BigInteger.ONE))
        }
    }

    @Test
    fun derToP1363StrictLowS_returnsNullOnHighS() {
        val lowDer = EcdsaP1363.p1363ToDer(raw(BigInteger.ONE, HALF_N))
        assertArrayEquals(raw(BigInteger.ONE, HALF_N), EcdsaP1363.derToP1363StrictLowS(lowDer))

        val highDer = EcdsaP1363.p1363ToDer(raw(BigInteger.ONE, HALF_N.add(BigInteger.ONE)))
        assertNull(EcdsaP1363.derToP1363StrictLowS(highDer))

        // malformed DER still throws rather than returning null
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363StrictLowS(byteArrayOf(0x30))
        }
    }

    @Test
    fun constantTimeEquals_matchesReferenceEquality() {
        val a = byteArrayOf(1, 2, 3)
        assertTrue(EcdsaP1363.constantTimeEquals(a, a.copyOf()))
        assertFalse(EcdsaP1363.constantTimeEquals(a, byteArrayOf(1, 2, 4)))
        assertFalse(EcdsaP1363.constantTimeEquals(a, byteArrayOf(1, 2)))
        assertTrue(EcdsaP1363.constantTimeEquals(ByteArray(0), ByteArray(0)))
        assertFalse(EcdsaP1363.constantTimeEquals(ByteArray(0), byteArrayOf(0)))
    }

    // ---------------------------------------------------------------------
    // JCA cross-validation (TC-ENC-01): SHA256withECDSA provider DER
    // ---------------------------------------------------------------------

    @Test
    fun jcaProviderDer_roundTripsAndNormalizes() {
        val keyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val signer = Signature.getInstance("SHA256withECDSA")
        val verifier = Signature.getInstance("SHA256withECDSA")
        val message = "svaka canonical payload for TC-ENC-01".toByteArray()

        repeat(32) { attempt ->
            val payload = message + byteArrayOf(attempt.toByte())

            signer.initSign(keyPair.private)
            signer.update(payload)
            val providerDer = signer.sign()

            // provider DER must be strictly canonical and convert losslessly
            val rawSignature = EcdsaP1363.derToP1363Strict(providerDer)
            assertEquals(EcdsaP1363.RAW_SIGNATURE_LENGTH, rawSignature.size)
            assertArrayEquals(providerDer, EcdsaP1363.p1363ToDer(rawSignature))

            // low-S normalization and its DER roundtrip
            val normalized = EcdsaP1363.normalizeLowS(rawSignature)
            assertTrue(EcdsaP1363.isLowS(normalized))
            val normalizedDer = EcdsaP1363.p1363ToDer(normalized)
            assertArrayEquals(normalized, EcdsaP1363.derToP1363Strict(normalizedDer))

            // both the original and the normalized encoding verify (ECDSA accepts s and n-s)
            verifier.initVerify(keyPair.public)
            verifier.update(payload)
            assertTrue(verifier.verify(providerDer))
            verifier.initVerify(keyPair.public)
            verifier.update(payload)
            assertTrue(verifier.verify(normalizedDer))

            if (EcdsaP1363.isLowS(rawSignature)) {
                assertArrayEquals(rawSignature, EcdsaP1363.derToP1363StrictLowS(providerDer))
            } else {
                assertNull(EcdsaP1363.derToP1363StrictLowS(providerDer))
            }
        }
    }

    // ---------------------------------------------------------------------
    // DomainTags (§8.3.1) — exact ASCII + NUL bytes for all 18 prefixes
    // ---------------------------------------------------------------------

    @Test
    fun domainTags_matchSpecTableExactly() {
        val expected = linkedMapOf(
            "genesis" to "SVAKA/v1/genesis",
            "invite" to "SVAKA/v1/invite",
            "device-pop" to "SVAKA/v1/device-pop",
            "attest-challenge" to "SVAKA/v1/attest-challenge",
            "keypackage-wrap" to "SVAKA/v1/keypackage-wrap",
            "transport-cert" to "SVAKA/v1/transport-cert",
            "role-delegation" to "SVAKA/v1/role-delegation",
            "revocation" to "SVAKA/v1/revocation",
            "sequencer-grant" to "SVAKA/v1/sequencer-grant",
            "sequenced-commit" to "SVAKA/v1/sequenced-commit",
            "relay-envelope" to "SVAKA/v1/relay-envelope",
            "push-ticket" to "SVAKA/v1/push-ticket",
            "vault-manifest" to "SVAKA/v1/vault-manifest",
            "conversation-descriptor" to "SVAKA/v1/conversation-descriptor",
            "call-session" to "SVAKA/v1/call-session",
            "security-event" to "SVAKA/v1/security-event",
            "enroll-sas" to "SVAKA/v1/enroll-sas",
            "transport-session-proof" to "SVAKA/v1/transport-session-proof",
        )
        assertEquals(18, expected.size)
        assertEquals(18, DomainTags.ALL.size)
        assertEquals("SVAKA/v1/", DomainTags.PREFIX)

        for ((name, ascii) in expected) {
            val bytes = DomainTags.ALL[name]
            assertNotNull("missing domain tag for $name", bytes)
            val want = ascii.toByteArray(Charsets.US_ASCII) + byteArrayOf(0x00)
            assertArrayEquals("domain tag bytes for $name", want, bytes)
            // no embedded NUL before the terminator
            val nonNull = requireNotNull(bytes)
            val withoutTerminator = nonNull.copyOfRange(0, nonNull.size - 1)
            assertFalse(
                "embedded NUL in $name",
                withoutTerminator.any { it.toInt() == 0 },
            )
        }

        // all 18 tags must be byte-wise distinct
        val tags = DomainTags.ALL.entries.toList()
        for (i in tags.indices) {
            for (j in i + 1 until tags.size) {
                assertFalse(
                    "tags ${tags[i].key} and ${tags[j].key} collide",
                    EcdsaP1363.constantTimeEquals(tags[i].value, tags[j].value),
                )
            }
        }
    }

    @Test
    fun enrollSasTag_hasExactSpecBytes() {
        val want = "SVAKA/v1/enroll-sas".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x00)
        assertArrayEquals(want, DomainTags.ENROLL_SAS)
        assertEquals(20, DomainTags.ENROLL_SAS.size)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** secp256r1 order n, duplicated here so the test does not trust the implementation. */
private val N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

private val HALF_N: BigInteger = N.shiftRight(1)

/** Left-pads a scalar to a 32-byte big-endian block. */
private fun bytes32(value: BigInteger): ByteArray {
    val twosComplement = value.toByteArray()
    val unsigned = if (twosComplement.size > 1 && twosComplement[0].toInt() == 0) {
        twosComplement.copyOfRange(1, twosComplement.size)
    } else {
        twosComplement
    }
    val out = ByteArray(32)
    System.arraycopy(unsigned, 0, out, 32 - unsigned.size, unsigned.size)
    return out
}

/** Builds a fixed 64-byte P1363 signature from scalar values. */
private fun raw(r: BigInteger, s: BigInteger): ByteArray = bytes32(r) + bytes32(s)

/** Minimal DER INTEGER from raw content octets (test-side, deliberately naive). */
private fun integer(content: ByteArray): ByteArray =
    byteArrayOf(0x02, content.size.toByte()) + content

/** Hand-built SEQUENCE { INTEGER r, INTEGER s } from raw content octets. */
private fun derOf(rContent: ByteArray, sContent: ByteArray): ByteArray {
    val content = integer(rContent) + integer(sContent)
    return byteArrayOf(0x30, content.size.toByte()) + content
}

/** Canonical DER for positive scalars (uses BigInteger's minimal encoding). */
private fun derFromScalars(r: BigInteger, s: BigInteger): ByteArray =
    derOf(r.toByteArray(), s.toByteArray())
