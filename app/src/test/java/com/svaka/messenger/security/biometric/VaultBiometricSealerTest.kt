package com.svaka.messenger.security.biometric

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class VaultBiometricSealerTest {
    private fun key(): SecretKeySpec {
        val kg = KeyGenerator.getInstance("AES")
        kg.init(256)
        return SecretKeySpec(kg.generateKey().encoded, "AES")
    }

    private fun encryptCipher(key: SecretKeySpec): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }

    @Test
    fun seal_and_open_roundtrip_with_aad_and_encoded_header_validation() {
        val key = key()
        val keyset = ByteArray(400) { (it * 11 + 5).toByte() }
        val sealed = BiometricVaultSealer.sealWithCipher(encryptCipher(key), keyset)
        assertEquals(12, sealed.iv.size)
        assertEquals(keyset.size + 16, sealed.ciphertext.size)
        assertFalse(sealed.ciphertext.contentEquals(keyset))
        val encoded = BiometricVaultSealer.encode(sealed)
        assertEquals("SVBK1", String(encoded, 0, 5, Charsets.US_ASCII))
        assertEquals(sealed, BiometricVaultSealer.decode(encoded))
        val dec = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.iv))
        }
        assertArrayEquals(keyset, BiometricVaultSealer.openWithCipher(dec, sealed))

        assertThrows(IllegalArgumentException::class.java) { BiometricVaultSealer.sealWithCipher(encryptCipher(key), ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { BiometricVaultSealer.sealWithCipher(encryptCipher(key), ByteArray(64 * 1024 + 1)) }
        assertThrows(IllegalArgumentException::class.java) { BiometricVaultSealer.decode(ByteArray(10)) }
        assertThrows(IllegalArgumentException::class.java) {
            BiometricVaultSealer.decode("XXXXX".toByteArray() + encoded.copyOfRange(5, encoded.size))
        }
        val badIvLen = encoded.copyOf().also { it[5] = 16 }
        assertThrows(IllegalArgumentException::class.java) { BiometricVaultSealer.decode(badIvLen) }
        val truncated = encoded.copyOfRange(0, 5 + 1 + 12 + 16)
        assertThrows(IllegalArgumentException::class.java) { BiometricVaultSealer.decode(truncated) }
        val oversized = encoded + ByteArray(64 * 1024 + 1)
        assertThrows(IllegalArgumentException::class.java) { BiometricVaultSealer.decode(oversized) }
    }

    @Test
    fun tampering_and_wrong_key_fail_closed_as_invalidated() {
        val key = key()
        val keyset = ByteArray(300) { 7 }
        val sealed = BiometricVaultSealer.sealWithCipher(encryptCipher(key), keyset)
        val tamperedCt = sealed.copyOf().also { it.ciphertext[0] = (it.ciphertext[0].toInt() xor 1).toByte() }
        val dec = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.iv))
        }
        val e = assertThrows(BiometricKeyInvalidatedException::class.java) {
            BiometricVaultSealer.openWithCipher(dec, tamperedCt)
        }
        assertTrue(e.message!!.contains("biometric key"))
        val other = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed.iv))
        }
        assertThrows(BiometricKeyInvalidatedException::class.java) {
            BiometricVaultSealer.openWithCipher(other, sealed)
        }
        val engine = Cipher.getInstance("AES/GCM/NoPadding")
        assertThrows(IllegalArgumentException::class.java) {
            BiometricVaultSealer.openWithCipher(engine, SealedVaultKey(ByteArray(8), sealed.ciphertext))
        }
        assertThrows(IllegalArgumentException::class.java) {
            BiometricVaultSealer.openWithCipher(engine, SealedVaultKey(sealed.iv, ByteArray(16)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            BiometricVaultSealer.openWithCipher(engine, SealedVaultKey(sealed.iv, ByteArray(64 * 1024 + 17)))
        }
    }
}

private fun SealedVaultKey.copyOf(): SealedVaultKey = SealedVaultKey(iv.copyOf(), ciphertext.copyOf())
