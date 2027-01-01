package com.svaka.messenger.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Ed25519TransportTest {
    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun rfc8032_vector_1_public_from_seed_and_signature() {
        val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val expectedPub = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val expectedSig = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        assertArrayEquals(expectedPub, Ed25519Transport.publicFromSeed(seed))
        assertArrayEquals(expectedSig, Ed25519Transport.sign(seed, ByteArray(0)))
        assertTrue(Ed25519Transport.verify(expectedPub, ByteArray(0), expectedSig))
    }

    @Test
    fun generated_keys_roundtrip_and_crosscheck_with_seed_derivation() {
        val kp = Ed25519Transport.generate()
        assertArrayEquals(kp.publicKey, Ed25519Transport.publicFromSeed(kp.privateSeed))
        val msg = "transport cross cert".toByteArray()
        val sig = Ed25519Transport.sign(kp.privateSeed, msg)
        assertTrue(Ed25519Transport.verify(kp.publicKey, msg, sig))
        assertFalse(Ed25519Transport.verify(kp.publicKey, msg + 1.toByte(), sig))
        assertFalse(Ed25519Transport.verify(kp.publicKey, msg, sig.copyOfRange(0, 63)))
        assertFalse(Ed25519Transport.verify(ByteArray(31), msg, sig))
        assertArrayEquals(kp.publicKey, Ed25519Transport.fromX509(Ed25519Transport.toX509(kp.publicKey)))
    }
}
