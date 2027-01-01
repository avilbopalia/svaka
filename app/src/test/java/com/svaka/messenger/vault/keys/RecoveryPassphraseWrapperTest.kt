package com.svaka.messenger.vault.keys

import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.security.SecureRandom

class RecoveryPassphraseWrapperTest {
    private fun fakeKdf(password: ByteArray, salt: ByteArray, params: Argon2Params, outLen: Int): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("SVAKA/test-kdf".toByteArray())
        md.update(java.nio.ByteBuffer.allocate(12).putInt(params.memoryKiB).putInt(params.iterations).putInt(params.parallelism).array())
        md.update(salt)
        md.update(password)
        val digest = md.digest()
        return if (outLen <= digest.size) digest.copyOf(outLen) else ByteArray(outLen) { digest[it % digest.size] }
    }

    private fun wrapper() = RecoveryPassphraseWrapper(
        random = SecureRandom(),
        kdf = ::fakeKdf,
        params = Argon2Params(16 * 1024, 3, 1),
    )

    private val pass = "correct horse battery".toByteArray()
    private val keyset = ByteArray(300) { (it * 7 + 3).toByte() }

    @Test
    fun seal_and_open_roundtrip_with_canonical_envelope() {
        val w = wrapper()
        val sealed = w.seal(keyset, pass)
        assertEquals(16 * 1024, sealed.memoryKiB)
        assertEquals(3, sealed.iterations)
        assertEquals(1, sealed.parallelism)
        assertEquals(16, sealed.salt.size)
        assertEquals(12, sealed.nonce.size)
        assertEquals(keyset.size + 16, sealed.ciphertext.size)
        assertFalse(sealed.ciphertext.contentEquals(keyset))
        val opened = w.open(sealed, pass)
        assertArrayEquals(keyset, opened)
        // Encoded envelope decodes identically and remains openable.
        val encoded = w.encode(sealed)
        val decoded = w.decode(encoded)
        assertEquals(sealed, decoded)
        assertArrayEquals(keyset, w.open(decoded, pass))
        assertTrue(RecoveryPassphraseTest.verify(w, sealed, pass))
        // Fresh seals use fresh salt+nonce and differ.
        val sealed2 = w.seal(keyset, pass)
        assertFalse(sealed.salt.contentEquals(sealed2.salt))
        assertFalse(sealed.nonce.contentEquals(sealed2.nonce))
        assertFalse(sealed.ciphertext.contentEquals(sealed2.ciphertext))
    }

    @Test
    fun wrong_passphrase_and_tampering_fail_closed() {
        val w = wrapper()
        val sealed = w.seal(keyset, pass)
        assertThrows(RecoveryPassphraseException::class.java) { w.open(sealed, "wrong passphrase".toByteArray()) }
        assertFalse(RecoveryPassphraseTest.verify(w, sealed, ByteArray(12) { 1 }))
        val tamperedCt = sealed.copy(ciphertext = sealed.ciphertext.copyOf().also { it[3] = (it[3].toInt() xor 1).toByte() })
        assertThrows(RecoveryPassphraseException::class.java) { w.open(tamperedCt, pass) }
        val tamperedNonce = sealed.copy(nonce = sealed.nonce.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        assertThrows(RecoveryPassphraseException::class.java) { w.open(tamperedNonce, pass) }
        val tamperedSalt = sealed.copy(salt = sealed.salt.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        assertThrows(RecoveryPassphraseException::class.java) { w.open(tamperedSalt, pass) }
        val tamperedParams = sealed.copy(memoryKiB = 8 * 1024)
        assertThrows(RecoveryPassphraseException::class.java) { w.open(tamperedParams, pass) }
        val tamperedIter = sealed.copy(iterations = 2)
        assertThrows(RecoveryPassphraseException::class.java) { w.open(tamperedIter, pass) }
    }

    @Test
    fun unsafe_kdf_parameters_and_malformed_envelopes_are_rejected_before_kdf() {
        val w = wrapper()
        var kdfCalls = 0
        val counting = RecoveryPassphraseWrapper(
            random = SecureRandom(),
            kdf = { p, s, prm, o ->
                kdfCalls++
                fakeKdf(p, s, prm, o)
            },
            params = Argon2Params(16 * 1024, 3, 1),
        )
        val sealed = counting.seal(keyset, pass)
        assertEquals(1, kdfCalls)
        for (bad in listOf(
            sealed.copy(memoryKiB = 4_000_000),
            sealed.copy(memoryKiB = 64 * 1024 * 1024),
            sealed.copy(iterations = 1_000_000),
            sealed.copy(parallelism = 2),
            sealed.copy(salt = ByteArray(15)),
            sealed.copy(nonce = ByteArray(11)),
            sealed.copy(ciphertext = ByteArray(10)),
        )) {
            assertThrows(RecoveryPassphraseException::class.java) { counting.open(bad, pass) }
        }
        assertEquals(1, kdfCalls)
        assertThrows(RecoveryPassphraseException::class.java) { counting.open(sealed, ByteArray(11) { 1 }) }
        assertThrows(RecoveryPassphraseException::class.java) { counting.open(sealed, ByteArray(1025) { 1 }) }
        assertEquals(1, kdfCalls)
        // Policy cap: envelope requesting more memory than local wrapper policy is rejected.
        val biggerPolicy = RecoveryPassphraseWrapper(kdf = ::fakeKdf, params = Argon2Params(64 * 1024, 3, 1))
        val big = biggerPolicy.seal(keyset, pass)
        assertThrows(RecoveryPassphraseException::class.java) { w.open(big, pass) }
    }

    @Test
    fun cbor_decode_rejects_wire_corruption_unknown_fields_and_versions() {
        val w = wrapper()
        val sealed = w.seal(keyset, pass)
        val encoded = w.encode(sealed)
        assertThrows(RecoveryPassphraseException::class.java) { w.decode(encoded + byteArrayOf(0)) }
        assertThrows(RecoveryPassphraseException::class.java) { w.decode(ByteArray(0)) }
        assertThrows(RecoveryPassphraseException::class.java) { w.decode(byteArrayOf(0xa0.toByte())) }
        // Valid canonical map with extra field 8 / unsupported version.
        val extra = CanonicalCbor.encode(
            CborMapBuilder().put(1, 1L).put(2, 16384L).put(3, 3L).put(4, 1L)
                .put(5, sealed.salt).put(6, sealed.nonce).put(7, sealed.ciphertext).put(8, 1L).build(),
        )
        assertThrows(RecoveryPassphraseException::class.java) { w.decode(extra) }
        val badVersion = CanonicalCbor.encode(
            CborMapBuilder().put(1, 2L).put(2, 16384L).put(3, 3L).put(4, 1L)
                .put(5, sealed.salt).put(6, sealed.nonce).put(7, sealed.ciphertext).build(),
        )
        assertThrows(RecoveryPassphraseException::class.java) { w.decode(badVersion) }
        assertNotNull(RecoveryPassphraseTest.sha256(byteArrayOf(1)))
    }
}
