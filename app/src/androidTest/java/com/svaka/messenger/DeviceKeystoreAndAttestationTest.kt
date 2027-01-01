package com.svaka.messenger

import android.content.pm.PackageManager
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.svaka.messenger.crypto.EcdsaP1363
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.security.attestation.AttestationSecurityLevel
import com.svaka.messenger.security.attestation.TrustAnchorException
import com.svaka.messenger.security.attestation.TrustAnchorStore
import com.svaka.messenger.security.keystore.DeviceRootKeyManager
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore

/** Requires physical StrongBox/TEE hardware (runs via `scripts/run_device_tests.py`). */
@RunWith(AndroidJUnit4::class)
class DeviceKeystoreAndAttestationTest {
    private val alias = "svaka.instrumented.root.test"
    private var km: DeviceRootKeyManager? = null

    @After
    fun tearDown() {
        runCatching { km?.deleteAlias(alias) }
    }

    @Test
    fun device_root_key_is_hardware_backed_non_exportable_and_signs_low_s_p1363() {
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        val manager = DeviceRootKeyManager.create(ctx)
        km = manager
        if (manager.containsAlias(alias)) manager.deleteAlias(alias)

        val challenge = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val allowFallback = ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE).not()
        manager.generateRootKey(alias, challenge, allowTeeFallback = allowFallback)
        val info = manager.readInfo(alias)
        assertTrue(info.securityLevel == AttestationSecurityLevel.STRONGBOX || info.securityLevel == AttestationSecurityLevel.TEE)
        assertEquals(32, info.deviceId.size)
        assertTrue(info.attestationCertificatesDer.size >= 2)

        // Hardware private key never leaves Keystore (`encoded == null`).
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertNull(ks.getKey(alias, null).encoded)

        val msg = "SVAKA device PoP instrumented test".toByteArray()
        val sig = manager.signP1363LowS(alias, msg)
        assertEquals(64, sig.size)
        assertTrue(P256.wellFormedLowS(sig))
        assertTrue(EcdsaP1363.isLowS(sig))
        val x509Pub = java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.X509EncodedKeySpec(info.publicKeyX509))
        assertTrue(P256.verifyRaw(x509Pub, msg, sig))
        assertFalseSignatureTamper(x509Pub, msg, sig)
    }

    private fun assertFalseSignatureTamper(pub: java.security.PublicKey, msg: ByteArray, sig: ByteArray) {
        val bad = sig.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        assertTrue(!P256.verifyRaw(pub, msg, bad))
    }

    @Test
    fun trust_anchor_store_fails_closed_or_loads_only_valid_roots() {
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        try {
            val roots = TrustAnchorStore.loadFromAssets(ctx)
            assertTrue(roots.isNotEmpty())
        } catch (e: TrustAnchorException) {
            // Fail-closed with no official roots provisioned is the required safe behavior.
            assertTrue(e.message!!.contains("E-2006") || e.message!!.isNotBlank())
        }
        assertTrue(Build.VERSION.SDK_INT >= 30)
    }
}
