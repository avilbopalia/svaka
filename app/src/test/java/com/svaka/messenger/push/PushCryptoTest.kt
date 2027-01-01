package com.svaka.messenger.push

import com.svaka.messenger.push.PushCrypto.EphemeralKeyPair
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * RFC 8291 / RFC 8188 conformance tests for [PushCrypto].
 *
 * All constants below are transcribed verbatim from RFC 8291 §5 ("Push Message Encryption
 * Example") and RFC 8291 Appendix A ("Intermediate Values for Encryption"); nothing is invented.
 * The example body published in §5 is 144 octets after base64url decoding (the `Content-Length:
 * 145` line in the RFC text does not match its own body), and is used here as the byte-exact
 * expected output of the `rs = 4096`, unpadded-final-record encoding that RFC 8188 permits.
 */
class PushCryptoTest {
    // --- RFC 8291 §5 / Appendix A inputs -----------------------------------------------
    private val authSecret = b64("BTBZMqHH6r4Tts7J_aSIgg")
    private val uaPrivate = b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94")
    private val uaPublic = b64(
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcx" +
            "aOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
    )
    private val asPrivate = b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
    private val asPublic = b64(
        "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg" +
            "Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
    )
    private val salt = b64("DGv6ra1nlYgDCS1FRnbzlw")
    private val plaintext = "When I grow up, I want to be a watermelon".toByteArray(Charsets.US_ASCII)

    /** RFC 8291 §5: header(86) + single unpadded record ciphertext(58) = 144 octets. */
    private val expectedExampleBody = b64(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml" +
            "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT" +
            "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
    )

    // --- RFC 8291 Appendix A intermediate values ----------------------------------------
    private val expectedEcdhSecret = b64("kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs")
    private val expectedPrkKey = b64("Snr3JMxaHVDXHWJn5wdC52WjpCtd2EIEGBykDcZW32k")
    private val expectedIkm = b64("S4lYMb_L0FxCeq0WhDx813KgSYqU26kOyzWUdsXYyrg")
    private val expectedPrk = b64("09_eUZGrsvxChDCGRCdkLiDXrReGOEVeSCdCcPBSJSc")
    private val expectedCek = b64("oIhVW04MRdy2XN9CiKLxTg")
    private val expectedNonce = b64("4h_95klXJ5E_qnoN")

    private val random = SecureRandom()

    // ----------------------------------------------------------------------------------
    // RFC 8291 Appendix A vector
    // ----------------------------------------------------------------------------------

    @Test
    fun rfc8291AppendixA_derivesEveryIntermediateValue() {
        // as_public / ua_public derived from the published private scalars.
        assertSecretEquals(asPublic, PushCrypto.publicPointFromScalar(asPrivate))
        assertSecretEquals(uaPublic, PushCrypto.publicPointFromScalar(uaPrivate))

        // Shared ECDH secret.
        val ecdhSecret = PushCrypto.ecdhSharedSecret(asPrivate, uaPublic)
        assertSecretEquals(expectedEcdhSecret, ecdhSecret)
        // RFC 8291 §3.1: both sides compute the same value.
        assertSecretEquals(ecdhSecret, PushCrypto.ecdhSharedSecret(uaPrivate, asPublic))

        val keys = PushCrypto.deriveContentKeys(authSecret, salt, ecdhSecret, uaPublic, asPublic)
        try {
            // PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret) (HKDF-Extract, RFC 5869).
            val recomputedPrkKey = hmacSha256(authSecret, ecdhSecret)
            assertSecretEquals(expectedPrkKey, recomputedPrkKey)

            // IKM = HKDF-Expand(PRK_key, key_info, 32) with
            // key_info = "WebPush: info" || 0x00 || ua_public || as_public.
            val keyInfo = "WebPush: info".toByteArray(Charsets.US_ASCII) +
                byteArrayOf(0x00) + uaPublic + asPublic
            val recomputedIkm = hkdfExpand(recomputedPrkKey, keyInfo, 32)
            assertSecretEquals(expectedIkm, recomputedIkm)

            assertSecretEquals(expectedPrk, keys.prk)
            assertSecretEquals(expectedCek, keys.cek)
            assertSecretEquals(expectedNonce, keys.nonce)
            // Sequence 0 must not disturb the nonce (RFC 8188 §2.3 XOR SEQ).
            assertSecretEquals(expectedNonce, PushCrypto.nonceForSequence(keys.prk, 0L))
        } finally {
            keys.zeroize()
            PushCrypto.zeroize(ecdhSecret)
        }
    }

    @Test
    fun rfc8291Section5_bodyIsReproducedByteForByte() {
        val ephemeral = EphemeralKeyPair.fromPrivateScalar(asPrivate)
        val body = PushCrypto.encodeBody(
            uaPublic = uaPublic,
            authSecret = authSecret,
            salt = salt,
            plaintext = plaintext,
            ephemeral = ephemeral,
            recordSize = 4096,
            padToRecordSize = false,
        )
        assertArrayEquals(expectedExampleBody, body)
        assertEquals(PushCrypto.HEADER_LENGTH, 86)
        assertArrayEquals(salt, body.copyOfRange(0, 16))
        assertEquals(4096, readUint32(body, 16))
        assertEquals(0x41, body[20].toInt() and 0xFF)
        assertArrayEquals(asPublic, body.copyOfRange(21, 86))
        // One record of plaintext(41) + delimiter(1) + tag(16) = 58 octets.
        assertEquals(58, body.size - PushCrypto.HEADER_LENGTH)
    }

    @Test
    fun rfc8291Section5_bodyDecryptsWithTheReceiverKey() {
        val recovered = PushCrypto.decrypt(expectedExampleBody, uaPrivate, authSecret)
        assertArrayEquals(plaintext, recovered)
    }

    // ----------------------------------------------------------------------------------
    // Production fixed-size body
    // ----------------------------------------------------------------------------------

    @Test
    fun productionBody_isAlways3158Octets_withRs3072Header() {
        val ephemeral = EphemeralKeyPair.generate()
        val ticket = "wake".toByteArray(Charsets.US_ASCII)
        val body = PushCrypto.encrypt(uaPublic, authSecret, salt, ticket, ephemeral)

        assertEquals(86, PushCrypto.HEADER_LENGTH)
        assertEquals(3072, PushCrypto.RECORD_SIZE)
        assertEquals(3158, PushCrypto.BODY_LENGTH)
        assertEquals(PushCrypto.BODY_LENGTH, body.size)
        assertArrayEquals(salt, body.copyOfRange(0, 16))
        assertEquals(3072, readUint32(body, 16))
        assertArrayEquals(byteArrayOf(0x00, 0x00, 0x0C, 0x00), body.copyOfRange(16, 20))
        assertEquals(0x41, body[20].toInt() and 0xFF)
        assertArrayEquals(ephemeral.publicPoint, body.copyOfRange(21, 86))
        assertEquals(3072, body.size - PushCrypto.HEADER_LENGTH)
        assertEquals(PushCrypto.MAX_PLAINTEXT_LENGTH, 3055)
    }

    @Test
    fun productionBody_recordIsPaddedToTheFullRecordSize() {
        // A 1-byte ticket still produces a 3072-octet record: content || 0x02 || zeros to
        // rs - 16, then the 16-octet GCM tag.
        val ticket = byteArrayOf(0x7A)
        val body = PushCrypto.encrypt(uaPublic, authSecret, salt, ticket, EphemeralKeyPair.generate())
        assertEquals(PushCrypto.BODY_LENGTH, body.size)
        assertEquals(3072, body.size - PushCrypto.HEADER_LENGTH)
        assertArrayEquals(ticket, PushCrypto.decrypt(body, uaPrivate, authSecret))
    }

    @Test
    fun productionBody_isDeterministicForFixedInputs() {
        val ephemeral = EphemeralKeyPair.fromPrivateScalar(asPrivate)
        val ticket = "deterministic".toByteArray(Charsets.US_ASCII)
        val first = PushCrypto.encrypt(uaPublic, authSecret, salt, ticket, ephemeral)
        val second = PushCrypto.encrypt(uaPublic, authSecret, salt, ticket, ephemeral)
        assertArrayEquals(first, second)

        val otherSalt = ByteArray(16) { (it + 1).toByte() }
        val third = PushCrypto.encrypt(uaPublic, authSecret, otherSalt, ticket, ephemeral)
        assertNotEquals(first.toList(), third.toList())
    }

    @Test
    fun decrypt_stripsPaddingAndPreservesContentZeroBytes() {
        // Trailing 0x00 content octets must survive: only octets after the 0x02 delimiter are
        // padding (RFC 8188 §2.2 locates the last non-zero octet).
        val ticket = byteArrayOf(0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00)
        val body = PushCrypto.encrypt(uaPublic, authSecret, salt, ticket, EphemeralKeyPair.generate())
        assertArrayEquals(ticket, PushCrypto.decrypt(body, uaPrivate, authSecret))
    }

    @Test
    fun decrypt_rejectsStructurallyInvalidBodies() {
        val body = PushCrypto.encrypt(
            uaPublic, authSecret, salt, "ticket".toByteArray(), EphemeralKeyPair.generate(),
        )

        val wrongKeyIdLength = body.copyOf().also { it[20] = 0x40 }
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.decrypt(wrongKeyIdLength, uaPrivate, authSecret)
        }

        val truncated = body.copyOfRange(0, PushCrypto.HEADER_LENGTH + 8)
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.decrypt(truncated, uaPrivate, authSecret)
        }

        val tooShortSecret = ByteArray(15)
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.decrypt(body, uaPrivate, tooShortSecret)
        }
    }

    @Test
    fun decrypt_rejectsTamperedCiphertextAndWrongSecret() {
        val body = PushCrypto.encrypt(
            uaPublic, authSecret, salt, "ticket".toByteArray(), EphemeralKeyPair.generate(),
        )

        val tamperedIndex = PushCrypto.HEADER_LENGTH + 12
        val tampered = body.copyOf().also {
            it[tamperedIndex] = (it[tamperedIndex].toInt() xor 0x01).toByte()
        }
        assertThrows(GeneralSecurityException::class.java) {
            PushCrypto.decrypt(tampered, uaPrivate, authSecret)
        }

        val wrongSecret = ByteArray(16) { 0x55 }
        assertThrows(GeneralSecurityException::class.java) {
            PushCrypto.decrypt(body, uaPrivate, wrongSecret)
        }
    }

    // ----------------------------------------------------------------------------------
    // Input validation
    // ----------------------------------------------------------------------------------

    @Test
    fun encrypt_acceptsTheLargestTicketAndRejectsOversize() {
        val ephemeral = EphemeralKeyPair.generate()
        val maxTicket = ByteArray(PushCrypto.MAX_PLAINTEXT_LENGTH) { (it % 251).toByte() }
        val body = PushCrypto.encrypt(uaPublic, authSecret, salt, maxTicket, ephemeral)
        assertEquals(PushCrypto.BODY_LENGTH, body.size)
        assertArrayEquals(maxTicket, PushCrypto.decrypt(body, uaPrivate, authSecret))

        val oversize = ByteArray(PushCrypto.MAX_PLAINTEXT_LENGTH + 1)
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encrypt(uaPublic, authSecret, salt, oversize, ephemeral)
        }
    }

    @Test
    fun encrypt_validatesKeyLengthsAndCurveMembership() {
        val ephemeral = EphemeralKeyPair.generate()
        val ticket = "ticket".toByteArray()

        // Authentication secret and salt lengths (RFC 8291 §3.2, RFC 8188 §2.1).
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encrypt(uaPublic, ByteArray(15), salt, ticket, ephemeral)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encrypt(uaPublic, ByteArray(17), salt, ticket, ephemeral)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encrypt(uaPublic, authSecret, ByteArray(15), ticket, ephemeral)
        }

        // Public key length and prefix.
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encrypt(ByteArray(64), authSecret, salt, ticket, ephemeral)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encrypt(ByteArray(66), authSecret, salt, ticket, ephemeral)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.validatePublicPoint(ByteArray(PushCrypto.PUBLIC_KEY_LENGTH).also { it[0] = 0x05 })
        }
        // (0, 0) is never a solution of y^2 = x^3 + ax + b for P-256 (b != 0).
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.validatePublicPoint(ByteArray(PushCrypto.PUBLIC_KEY_LENGTH).also { it[0] = 0x04 })
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.validatePublicPoint(uaPublic.copyOfRange(0, 64))
        }

        // A valid key passes silently.
        PushCrypto.validatePublicPoint(uaPublic)
        PushCrypto.validatePublicPoint(asPublic)
    }

    @Test
    fun ecdh_validatesPrivateScalars() {
        val validScalar = uaPrivate
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.ecdhSharedSecret(ByteArray(31), uaPublic)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.ecdhSharedSecret(ByteArray(33), uaPublic)
        }
        // Zero scalar.
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.ecdhSharedSecret(ByteArray(32), uaPublic)
        }
        // Scalar equal to the group order N (upper bound is exclusive).
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.ecdhSharedSecret(fixedWidth(P256_ORDER), uaPublic)
        }
        // Sanity: a valid scalar still works.
        assertArrayEquals(
            PushCrypto.ecdhSharedSecret(validScalar, asPublic),
            PushCrypto.ecdhSharedSecret(asPrivate, uaPublic),
        )
    }

    @Test
    fun encodeBody_validatesRecordSize() {
        val ephemeral = EphemeralKeyPair.fromPrivateScalar(asPrivate)
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encodeBody(
                uaPublic, authSecret, salt, ByteArray(1), ephemeral,
                recordSize = 16, padToRecordSize = true,
            )
        }
        // rs = 17 allows only an empty payload.
        val empty = PushCrypto.encodeBody(
            uaPublic, authSecret, salt, ByteArray(0), ephemeral,
            recordSize = 17, padToRecordSize = true,
        )
        assertEquals(PushCrypto.HEADER_LENGTH + 17, empty.size)
        assertThrows(IllegalArgumentException::class.java) {
            PushCrypto.encodeBody(
                uaPublic, authSecret, salt, ByteArray(1), ephemeral,
                recordSize = 17, padToRecordSize = true,
            )
        }
    }

    // ----------------------------------------------------------------------------------
    // Randomised round trips
    // ----------------------------------------------------------------------------------

    @Test
    fun randomRoundTrips_areAlways3158OctetsAndLossless() {
        repeat(12) {
            val size = random.nextInt(1024)
            val ticket = ByteArray(size).also { bytes -> random.nextBytes(bytes) }
            val roundSalt = ByteArray(PushCrypto.SALT_LENGTH).also { bytes -> random.nextBytes(bytes) }
            val body = PushCrypto.encryptWithFreshEphemeral(uaPublic, authSecret, roundSalt, ticket)

            assertEquals(PushCrypto.BODY_LENGTH, body.size)
            assertEquals(3072, readUint32(body, 16))
            assertArrayEquals(ticket, PushCrypto.decrypt(body, uaPrivate, authSecret))
        }
    }

    @Test
    fun randomRoundTrips_workAtBoundarySizes() {
        val sizes = intArrayOf(0, 1, 2, 15, 16, 17, 255, 256, 3054, 3055)
        for (size in sizes) {
            val ticket = ByteArray(size).also { bytes -> random.nextBytes(bytes) }
            val body = PushCrypto.encryptWithFreshEphemeral(
                uaPublic, authSecret, PushCrypto.generateSalt(), ticket,
            )
            assertEquals("size $size", PushCrypto.BODY_LENGTH, body.size)
            assertArrayEquals("size $size", ticket, PushCrypto.decrypt(body, uaPrivate, authSecret))
        }
    }

    // ----------------------------------------------------------------------------------
    // PushTicket (LLD §8.3.9) carried through the encoder
    // ----------------------------------------------------------------------------------

    @Test
    fun pushTicket_encodesDecodesAndEncryptsLosslessly() {
        val ticket = PushTicket(
            ticketId = randomBytes(PushTicket.TICKET_ID_LENGTH),
            kind = PushTicket.Kind.CHAT_WAKE,
            originDeviceId = randomBytes(PushTicket.ORIGIN_DEVICE_ID_LENGTH),
            callSessionId = null,
            createdAtUnixSec = 1_767_225_600L,
            endpointHints = byteArrayOf(0x01, 0x02, 0x03),
            signature = randomBytes(PushTicket.SIGNATURE_LENGTH),
        )

        val encoded = ticket.encode()
        assertEquals(PushTicket.FIXED_LENGTH + 3, encoded.size)
        assertEquals(124, PushTicket.FIXED_LENGTH)
        assertEquals(0x01, encoded[0].toInt() and 0xFF)

        val decoded = PushTicket.decode(encoded)
        assertArrayEquals(ticket.ticketId, decoded.ticketId)
        assertEquals(ticket.kind, decoded.kind)
        assertArrayEquals(ticket.originDeviceId, decoded.originDeviceId)
        assertEquals(null, decoded.callSessionId)
        assertEquals(ticket.createdAtUnixSec, decoded.createdAtUnixSec)
        assertArrayEquals(ticket.endpointHints, decoded.endpointHints)
        assertArrayEquals(ticket.signature, decoded.signature)
        assertArrayEquals(encoded, decoded.encode())

        // The whole ticket survives an RFC 8291 round trip inside one padded record.
        val body = PushCrypto.encryptWithFreshEphemeral(uaPublic, authSecret, salt, encoded)
        assertEquals(PushCrypto.BODY_LENGTH, body.size)
        assertArrayEquals(encoded, PushCrypto.decrypt(body, uaPrivate, authSecret))
        assertTrue(encoded.size <= PushCrypto.MAX_PLAINTEXT_LENGTH)
    }

    @Test
    fun pushTicket_callInviteCarriesSessionId() {
        val ticket = PushTicket(
            ticketId = randomBytes(PushTicket.TICKET_ID_LENGTH),
            kind = PushTicket.Kind.CALL_INVITE,
            originDeviceId = randomBytes(PushTicket.ORIGIN_DEVICE_ID_LENGTH),
            callSessionId = randomBytes(PushTicket.CALL_SESSION_ID_LENGTH),
            createdAtUnixSec = 1_767_225_600L,
            endpointHints = ByteArray(0),
            signature = randomBytes(PushTicket.SIGNATURE_LENGTH),
        )
        val encoded = ticket.encode()
        assertEquals(PushTicket.FIXED_LENGTH + PushTicket.CALL_SESSION_ID_LENGTH, encoded.size)
        assertEquals(140, encoded.size)

        val decoded = PushTicket.decode(encoded)
        assertArrayEquals(ticket.callSessionId, decoded.callSessionId)
        assertEquals(PushTicket.Kind.CALL_INVITE, decoded.kind)
    }

    @Test
    fun pushTicket_rejectsInvalidShapes() {
        val id = randomBytes(PushTicket.TICKET_ID_LENGTH)
        val device = randomBytes(PushTicket.ORIGIN_DEVICE_ID_LENGTH)
        val signature = randomBytes(PushTicket.SIGNATURE_LENGTH)

        assertThrows(IllegalArgumentException::class.java) {
            PushTicket(
                ticketId = ByteArray(15), kind = PushTicket.Kind.SELF_TEST,
                originDeviceId = device, callSessionId = null,
                createdAtUnixSec = 1L, endpointHints = ByteArray(0), signature = signature,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket(
                ticketId = id, kind = PushTicket.Kind.CALL_INVITE,
                originDeviceId = device, callSessionId = null,
                createdAtUnixSec = 1L, endpointHints = ByteArray(0), signature = signature,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket(
                ticketId = id, kind = PushTicket.Kind.CHAT_WAKE,
                originDeviceId = device, callSessionId = randomBytes(16),
                createdAtUnixSec = 1L, endpointHints = ByteArray(0), signature = signature,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket(
                ticketId = id, kind = PushTicket.Kind.CHAT_WAKE,
                originDeviceId = device, callSessionId = null,
                createdAtUnixSec = 1L, endpointHints = ByteArray(513), signature = signature,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket(
                ticketId = id, kind = PushTicket.Kind.CHAT_WAKE,
                originDeviceId = device, callSessionId = null,
                createdAtUnixSec = -1L, endpointHints = ByteArray(0), signature = signature,
            )
        }

        val valid = PushTicket(
            ticketId = id, kind = PushTicket.Kind.CHAT_WAKE,
            originDeviceId = device, callSessionId = null,
            createdAtUnixSec = 5L, endpointHints = ByteArray(0), signature = signature,
        ).encode()

        // Unknown kind, wrong version, truncation and trailing octets are all rejected.
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket.decode(valid.copyOf().also { it[17] = 0x09 })
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket.decode(valid.copyOf().also { it[0] = 0x02 })
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket.decode(valid.copyOfRange(0, valid.size - 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushTicket.decode(valid + byteArrayOf(0x00))
        }
        assertFalse(valid.isEmpty())
    }

    // ----------------------------------------------------------------------------------
    // Helpers
    // ----------------------------------------------------------------------------------

    /** Constant-time comparison: key and MAC material is never compared with `==`. */
    private fun assertSecretEquals(expected: ByteArray, actual: ByteArray) {
        assertTrue(
            "expected ${expected.size} octets, got ${actual.size}",
            MessageDigest.isEqual(expected, actual),
        )
    }

    private fun b64(value: String): ByteArray =
        Base64.getUrlDecoder().decode(value.replace(Regex("\\s+"), ""))

    private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    private fun readUint32(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 24) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 16) or
            ((bytes[offset + 2].toInt() and 0xFF) shl 8) or
            (bytes[offset + 3].toInt() and 0xFF)

    private fun fixedWidth(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        val out = ByteArray(32)
        if (bytes.size > 32) {
            System.arraycopy(bytes, bytes.size - 32, out, 0, 32)
        } else {
            System.arraycopy(bytes, 0, out, 32 - bytes.size, bytes.size)
        }
        return out
    }

    /** Independent HKDF-Expand (RFC 5869 §2.3) used only to cross-check the implementation. */
    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val out = ByteArray(length)
        var offset = 0
        var previous = ByteArray(0)
        var counter = 1
        while (offset < length) {
            previous = hmacSha256(prk, previous + info + byteArrayOf(counter.toByte()))
            val copied = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, out, offset, copied)
            offset += copied
            counter++
        }
        return out
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private companion object {
        /** P-256 group order (FIPS 186-4). */
        val P256_ORDER: BigInteger = BigInteger(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632841",
            16,
        )
    }
}
