package com.svaka.messenger.security.keystore

import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyStore

class DeviceRootKeyManagerTest {
    private fun emptyKeyStore(): KeyStore =
        KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }

    @Test
    fun alias_validation_rejects_paths_and_overlong_names() {
        for (ok in listOf("svaka.device.root", "A_b-1", "x".repeat(64))) {
            DeviceRootKeyManager.validateAlias(ok)
        }
        for (bad in listOf("", "../x", "a/b", "a b", "x".repeat(65), "alias\u0000")) {
            assertThrows(IllegalArgumentException::class.java) { DeviceRootKeyManager.validateAlias(bad) }
        }
        val manager = DeviceRootKeyManager(emptyKeyStore(), strongBoxAvailable = false, sdkInt = 34)
        assertThrows(IllegalArgumentException::class.java) {
            manager.signP1363LowS("../bad", byteArrayOf(1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            manager.deleteAlias("bad alias")
        }
    }

    @Test
    fun api_level_and_strongbox_fallback_policy_fail_closed_before_generation() {
        val old = DeviceRootKeyManager(emptyKeyStore(), strongBoxAvailable = true, sdkInt = 29)
        val e = assertThrows(KeystoreException::class.java) {
            old.generateRootKey("svaka.old", ByteArray(32) { 1 }, allowTeeFallback = true)
        }
        assert(e.message!!.contains("API 30+"))
        val noFallback = DeviceRootKeyManager(emptyKeyStore(), strongBoxAvailable = false, sdkInt = 34)
        val e2 = assertThrows(KeystoreException::class.java) {
            noFallback.generateRootKey("svaka.tee", ByteArray(32) { 1 }, allowTeeFallback = false)
        }
        assert(e2.message!!.contains("StrongBox unavailable"))
        assertThrows(IllegalArgumentException::class.java) {
            noFallback.generateRootKey("svaka.challenge", ByteArray(31) { 1 }, allowTeeFallback = true)
        }
        assertThrows(IllegalArgumentException::class.java) {
            noFallback.generateRootKey("svaka.challenge", ByteArray(65) { 1 }, allowTeeFallback = true)
        }
        assertFalse(noFallback.containsAlias("svaka.tee"))
    }
}
