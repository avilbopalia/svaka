package com.svaka.messenger.transport

import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NsdDiscoveryTest {
    @Test
    fun service_name_is_dns_safe_and_stable() {
        val deviceId = ByteArray(32) { it.toByte() }
        val name = SvakaNsd.serviceNameFor(deviceId)
        assertEquals("svaka-0001020304050607", name)
        assertTrue(name.matches(Regex("[a-z0-9-]+")))
        assertEquals("_svaka._tcp", SvakaNsd.SERVICE_TYPE)
    }

    @Test
    fun host_hint_validation_rejects_blank_and_loopback() {
        val discovery = NsdDiscovery(ApplicationProvider.getApplicationContext())
        assertFalse(discovery.isUsableHostHint(null))
        assertFalse(discovery.isUsableHostHint(""))
        assertFalse(discovery.isUsableHostHint("127.0.0.1"))
        assertTrue(discovery.isUsableHostHint("192.168.1.20"))
    }
}
