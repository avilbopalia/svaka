package com.svaka.messenger.messaging

import com.svaka.messenger.data.db.OutboxEntity
import com.svaka.messenger.transport.SyncFrames
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ChatSettingAndSyncFramesTest {
    @Test
    fun chat_setting_body_roundtrips_and_rejects_bad_fields() {
        val body = ChatSettingBody(key = "notificationPrivacy", value = "SENDER_ONLY", version = 3, timestampMs = 1_700_000_000_000)
        assertEquals(body, ChatSettingBody.decode(body.encode()))
        assertTrue(runCatching { ChatSettingBody("", "v", 1, 0) }.isFailure)
        assertTrue(runCatching { ChatSettingBody("k", "v", 0, 0) }.isFailure)
        assertTrue(runCatching { ChatSettingBody.decode(byteArrayOf(1, 2)) }.isFailure)
    }

    @Test
    fun settings_view_model_applies_remote_without_loop_and_validates_timeout() {
        val vm = com.svaka.messenger.ui.viewmodel.SettingsViewModel()
        assertTrue(vm.applyRemote("readReceiptsDefault", "true"))
        assertTrue(vm.uiState.value.readReceiptsDefault)
        assertTrue(vm.applyRemote("autoLockTimeoutMs", "900000"))
        assertEquals(900_000L, vm.uiState.value.autoLockTimeoutMs)
        assertFalse(vm.applyRemote("autoLockTimeoutMs", "5")) // below minimum, rejected
        assertEquals(900_000L, vm.uiState.value.autoLockTimeoutMs)
        assertFalse(vm.applyRemote("unknownKey", "x"))
        val snap = vm.syncSnapshot()
        assertEquals("true", snap["readReceiptsDefault"])
        assertEquals("900000", snap["autoLockTimeoutMs"])
    }

    @Test
    fun sync_frames_roundtrip_relay_and_welcome_kinds() {
        val relay = SyncFrames.relayFrame(byteArrayOf(9, 8, 7))
        val parsedRelay = SyncFrames.parse(relay)
        assertNotNull(parsedRelay)
        assertEquals(SyncFrames.KIND_RELAY, parsedRelay!!.kind)
        assertArrayEquals(byteArrayOf(9, 8, 7), parsedRelay.payload)
        assertNull(parsedRelay.descriptorBytes)

        val welcome = SyncFrames.welcomeFrame(byteArrayOf(1, 1), byteArrayOf(2, 2))
        val parsedWelcome = SyncFrames.parse(welcome)
        assertNotNull(parsedWelcome)
        assertEquals(SyncFrames.KIND_WELCOME, parsedWelcome!!.kind)
        assertArrayEquals(byteArrayOf(2, 2), parsedWelcome.payload)
        assertArrayEquals(byteArrayOf(1, 1), parsedWelcome.descriptorBytes)

        assertNull(SyncFrames.parse(byteArrayOf(0)))
        assertNull(SyncFrames.parse(ByteArray(SyncFrames.MAX_FRAME_BYTES + 1)))
    }

    @Test
    fun sync_frames_welcome_sniff_and_outbox_framing() {
        val welcomeMls = byteArrayOf(0, 1, 0, 2, 0xAA.toByte())
        val applicationMls = byteArrayOf(0, 1, 0, 1, 0xBB.toByte())
        assertTrue(SyncFrames.isWelcomeWire(welcomeMls))
        assertFalse(SyncFrames.isWelcomeWire(applicationMls))

        val peer = ByteArray(32) { 0x33 }
        // Relay envelope with welcome ciphertext is CBOR map field 6; build a minimal relay via encode of a wrapped value is heavy,
        // so verify non-matching framing falls back to relay kind for an opaque outbox row.
        val opaque = OutboxEntity(
            outboxId = ByteArray(16) { 1 },
            targetDeliveryKey = ByteArray(16) { 2 },
            targetGroupId = ByteArray(32) { 3 },
            targetKind = OutboxTargetKind.RELAY_GROUP_FANOUT,
            targetDeviceId = null,
            outerEnvelopeBytes = byteArrayOf(5, 5, 5),
            createdAtMs = 1L,
        )
        val frame = SyncFrames.outboundFor(opaque, peer) { null }
        assertEquals(SyncFrames.KIND_RELAY, frame[0])
        assertArrayEquals(byteArrayOf(5, 5, 5), frame.copyOfRange(1, frame.size))
    }
}
