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

class DomainTagsAndCryptoTest {
    @Test
    fun all18DomainTagsMatchSpecFormatAndAreUnique() {
        assertEquals(18, DomainTags.ALL.size)
        val encoded = DomainTags.ALL.entries.map { (name, bytes) ->
            val expected = ("SVAKA/v1/$name\u0000").toByteArray(Charsets.US_ASCII)
            assertArrayEquals("tag mismatch for $name", expected, bytes)
            bytes.toList()
        }
        assertEquals(18, encoded.toSet().size)
    }

    @Test
    fun p256SignAndVerifyRoundTripsUsingJvmCompatibleDerParser() {
        val kp = P256.generateKeyPair()
        val encoded = P256.encode(kp.public)
        val parsedCompressed = P256.parseSec1(encoded.compressed)
        val parsedUncompressed = P256.parseSec1(encoded.uncompressed)
        assertArrayEquals(encoded.uncompressed, parsedCompressed.uncompressed)
        assertArrayEquals(encoded.compressed, parsedUncompressed.compressed)
        assertArrayEquals(P256.deviceId(encoded.uncompressed), P256.deviceIdFromSec1(encoded.compressed))

        // Sign multiple messages to cover high-bit leading-0x00 DER INTEGER branches on JVM (API 30..35 safe).
        for (i in 0 until 16) {
            val msg = "svaka-domain-test-$i".toByteArray(Charsets.UTF_8)
            val sig = P256.signRaw(kp.private, msg)
            assertEquals(64, sig.size)
            assertTrue(EcdsaP1363.isLowS(sig))
            assertTrue(P256.verifyRaw(encoded.compressed, msg, sig))
            assertTrue(P256.verifyRaw(encoded.uncompressed, msg, sig))

            // Flip 1 bit -> verify fails
            val tampered = sig.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            assertFalse(P256.verifyRaw(encoded.compressed, msg, tampered))
        }
    }

    @Test
    fun ecdsaP1363RejectsMalleableHighSAndMalformedDerInputs() {
        val kp = P256.generateKeyPair()
        val rawLowS = P256.signRaw(kp.private, "test-malleability".toByteArray())
        val der = EcdsaP1363.p1363ToDer(rawLowS)
        val roundTripped = EcdsaP1363.derToP1363StrictLowS(der)
        assertNotNull(roundTripped)
        assertArrayEquals(rawLowS, roundTripped)

        // Construct high-S malleable sibling: s' = N - s (> HALF_N)
        val s = BigInteger(1, rawLowS.copyOfRange(32, 64))
        val highS = EcdsaP1363.N.subtract(s)
        val highSBytes = highS.toByteArray().let {
            when {
                it.size == 32 -> it
                it.size == 33 && it[0] == 0.toByte() -> it.copyOfRange(1, 33)
                else -> ByteArray(32).also { dst -> System.arraycopy(it, 0, dst, 32 - it.size, it.size) }
            }
        }
        val rawHighS = rawLowS.copyOfRange(0, 32) + highSBytes
        assertFalse(EcdsaP1363.isLowS(rawHighS))
        val derHighS = EcdsaP1363.p1363ToDer(rawHighS)
        // Strict format parse succeeds, low-S verify gate returns null.
        assertArrayEquals(rawHighS, EcdsaP1363.derToP1363Strict(derHighS))
        assertNull(EcdsaP1363.derToP1363StrictLowS(derHighS))
        assertArrayEquals(rawLowS, EcdsaP1363.normalizeLowS(rawHighS))

        // Trailing byte after SEQUENCE
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(der + byteArrayOf(0x00))
        }
        // Indefinite length SEQUENCE (0x30 0x80 ...)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(byteArrayOf(0x30, 0x80.toByte(), 0x00, 0x00))
        }
        // Non-minimal INTEGER leading zero (0x02 0x02 0x00 0x01)
        val nonMinimalInt = byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(nonMinimalInt)
        }
        // Negative INTEGER (top bit set without leading 0x00)
        val negativeInt = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01)
        assertThrows(EcdsaP1363.DerFormatException::class.java) {
            EcdsaP1363.derToP1363Strict(negativeInt)
        }

        assertTrue(EcdsaP1363.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 3)))
        assertFalse(EcdsaP1363.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 4)))
    }

    @Test
    fun ed25519TransportSignVerifyAndX509RoundTrips() {
        val kp = Ed25519Transport.generate()
        val msg = DomainTags.PUSH_TICKET + "payload".toByteArray()
        val sig = Ed25519Transport.sign(kp.privateSeed, msg)
        assertTrue(Ed25519Transport.verify(kp.publicKey, msg, sig))
        assertFalse(Ed25519Transport.verify(kp.publicKey, msg + byteArrayOf(0), sig))

        val x509 = Ed25519Transport.toX509(kp.publicKey)
        assertArrayEquals(kp.publicKey, Ed25519Transport.fromX509(x509))
        kp.wipe()
        assertTrue(kp.privateSeed.all { it == 0.toByte() })
    }
}
