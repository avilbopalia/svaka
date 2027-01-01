package com.svaka.messenger.ui.viewmodel

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.SecurityEventEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockSideEffects
import com.svaka.messenger.security.lock.LockTimeouts
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.ui.MainDispatcherRule
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AppViewModelsTest {
    @get:Rule
    val mainRule = MainDispatcherRule()

    private lateinit var db: SvakaDatabase

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
    }

    @After
    fun tearDown() = db.close()

    @Test
    fun settings_defaults_and_biometric_gated_security_changes() = runTest {
        var persistedCount = 0
        val vm = SettingsViewModel(initialLockMode = LockMode.STANDARD, persist = { persistedCount++ })
        assertFalse(vm.uiState.value.readReceiptsDefault)
        assertFalse(vm.uiState.value.typingIndicatorsDefault)
        assertEquals(2_000L, vm.typingThrottleMs)
        assertEquals(5_000L, vm.typingAutoExpireMs)

        // Read receipts / typing privacy toggles apply without biometric (privacy tightening always allowed).
        vm.setReadReceiptsDefault(true)
        assertTrue(vm.uiState.value.readReceiptsDefault)

        // Changing lock mode to Strict requires biometric confirmation.
        assertFalse(vm.setLockMode(LockMode.STRICT, biometricOk = false))
        assertEquals(LockMode.STANDARD, vm.uiState.value.lockMode)
        assertTrue(vm.setLockMode(LockMode.STRICT, biometricOk = true))
        assertEquals(LockMode.STRICT, vm.uiState.value.lockMode)

        // Timeout bounds enforced (10s below 15s min rejected, preset valid).
        assertFalse(vm.setAutoLockTimeout(10_000, biometricOk = true))
        assertTrue(vm.setAutoLockTimeout(LockTimeouts.PRESETS_MS[2], biometricOk = true))
        assertEquals(120_000L, vm.uiState.value.autoLockTimeoutMs)

        // ntfy URL must be https.
        assertFalse(vm.setNtfyUrl("http://insecure.local", biometricOk = true))
        assertTrue(vm.setNtfyUrl("https://ntfy.example.org", biometricOk = true))
        assertEquals("https://ntfy.example.org", vm.uiState.value.ntfyDistributorUrl)
        assertTrue(persistedCount > 0)
    }

    @Test
    fun invite_viewmodel_biometric_gate_countdown_and_sas_burn_or_consume_rules() = runTest {
        val adminKp = P256.generateKeyPair()
        val adminPub = P256.encode(adminKp.public).uncompressed
        val adminDevId = P256.deviceId(adminPub)
        val tlsPubCompressed = P256.encode(adminKp.public).compressed
        var mono = 10_000L
        val burns = mutableListOf<Pair<String, InviteState>>()
        var issueCalls = 0
        var commitCalls = 0
        val vm = InviteViewModel(
            monotonicMs = { mono },
            burnInviteInDb = { id, st -> burns.add(id.joinToString("") { "%02x".format(it) } to st) },
            issueInviteAction = { mode, target, role ->
                issueCalls++
                Result.success(
                    QrInvite.create(
                        mode, ByteArray(32) { 4 }, ByteArray(16) { (issueCalls * 3).toByte() }, ByteArray(32) { 5 },
                        target, role, adminDevId, P256.encode(adminKp.public).compressed, tlsPubCompressed,
                        null, 38000, 1_000, 1_300,
                    ) { msg -> P256.signRaw(adminKp.private, msg) },
                )
            },
            commitEnrollmentAction = {
                commitCalls++
                Result.success(Unit)
            },
            wallNowSec = { 1_100L },
            ioDispatcher = mainRule.dispatcher,
        )

        // Biometric required.
        vm.issueInviteAfterBiometric(biometricOk = false)
        advanceUntilIdle()
        assertEquals(0, issueCalls)
        assertFalse(vm.uiState.value.inviteReady)

        vm.issueInviteAfterBiometric(biometricOk = true)
        advanceUntilIdle()
        assertEquals(1, issueCalls)
        assertTrue(vm.uiState.value.inviteReady)
        assertEquals(InviteState.ACTIVE, vm.uiState.value.nonceState)
        assertTrue(vm.uiState.value.qrContent!!.startsWith("SVAKAQ1:"))
        assertEquals(300L, vm.uiState.value.remainingSec)

        // Monotonic countdown immune to system clock rollback: after 299s monotonic only 1s left.
        mono += 299_000L
        vm.tickMonotonic(nowUnixSec = 1_000L - 50_000L) // wall clock moved 14h backwards!
        assertEquals(1L, vm.uiState.value.remainingSec)
        mono += 1_000L
        vm.tickMonotonic(nowUnixSec = 1_001L)
        advanceUntilIdle()
        assertEquals(0L, vm.uiState.value.remainingSec)
        assertEquals(InviteState.EXPIRED, vm.uiState.value.nonceState)

        // Second invite: SAS mismatch/back burns nonce, never commits roster.
        vm.issueInviteAfterBiometric(biometricOk = true)
        advanceUntilIdle()
        assertEquals(2, issueCalls)
        vm.setSasWords(listOf("alpha", "bravo", "cactus", "delta", "eagle", "falcon"))
        assertTrue(vm.uiState.value.sasDisplay.startsWith("01 alpha 02 bravo"))
        assertEquals(6, vm.uiState.value.sasWords.size)

        vm.confirmSasMismatchOrBack()
        advanceUntilIdle()
        assertEquals(0, commitCalls)
        assertEquals(InviteState.BURNED, vm.uiState.value.nonceState)
        assertEquals(burns.last().second, InviteState.BURNED)

        // Third invite: SAS match commits and marks CONSUMED; failure path burns without partial state.
        vm.issueInviteAfterBiometric(biometricOk = true)
        advanceUntilIdle()
        vm.setSasWords(listOf("alpha", "bravo", "cactus", "delta", "eagle", "falcon"))
        vm.confirmSasMatch()
        advanceUntilIdle()
        assertEquals(1, commitCalls)
        assertEquals(InviteState.CONSUMED, vm.uiState.value.nonceState)
        assertTrue(vm.uiState.value.sasConfirmed)
    }

    @Test
    fun unlock_viewmodel_and_lock_controller_sync_panic_and_unlock() = runTest {
        val events = mutableListOf<String>()
        val effects = object : LockSideEffects {
            override fun wipeRamKeysAndCloseViewers() {
                events.add("wipe")
            }

            override fun closeDatabaseAndRustCaches() {
                events.add("closeDb")
            }

            override fun openDatabaseAndImportStaging() = Unit

            override fun persistModeAndSchedule(mode: LockMode, state: AppLockState) {
                events.add("persist:$mode:$state")
            }
        }
        val lc = LockController(
            initialMode = LockMode.STANDARD, autoLockTimeoutMs = 60_000, lockOnBackground = true,
            monotonicClockMs = { 1000L }, effects = effects,
        )
        val vm = UnlockViewModel(
            lockController = lc,
            biometricUnlockAction = { Result.success(Unit) },
            passphraseUnlockAction = { Result.success(Unit) },
            ioDispatcher = mainRule.dispatcher,
        )
        assertEquals(AppLockState.VAULT_LOCKED, vm.lockState.value)
        vm.unlockWithBiometric(UnlockScope.FULL)
        advanceUntilIdle()
        assertEquals(AppLockState.FULLY_UNLOCKED, vm.lockState.value)

        // Panic lock synchronous: state already updated when method returns (no advanceUntilIdle needed).
        vm.panicLock()
        assertEquals(AppLockState.VAULT_LOCKED, vm.lockState.value)
        assertTrue(events.contains("wipe"))
        assertEquals("wipe", events.last { it == "wipe" })
        assertTrue(vm.uiState.value.passphraseInput.isEmpty())
    }

    @Test
    fun security_center_acknowledges_unacknowledged_events_and_clears_badge() = runTest {
        val dao = db.rosterDao()
        val evId = ByteArray(16) { 0x42 }
        val ev = SecurityAuditRecordLike.make(evId)
        dao.insertSecurityEvent(ev)
        assertEquals(1, dao.unacknowledgedSecurityEvents().size)

        val vm = SecurityCenterViewModel(dao, postureProvider = { listOf("Lock mode: STANDARD", "Device key: TEE") }, ioDispatcher = mainRule.dispatcher)
        vm.refresh()
        advanceUntilIdle()
        assertEquals(1, vm.uiState.value.unacknowledged.size)
        assertTrue(vm.uiState.value.postureLines.isNotEmpty())

        vm.acknowledge(evId)
        advanceUntilIdle()
        assertEquals(0, vm.uiState.value.unacknowledged.size)
        assertNotNull(dao.recentSecurityEvents(10).first().acknowledgedAtMs)
    }

    private object SecurityAuditRecordLike {
        fun make(id: ByteArray) = SecurityEventEntity(
            eventId = id, occurredAtMs = 100L, eventType = 8, actorDeviceId = ByteArray(32), subjectId = null,
            eventCbor = byteArrayOf(1, 2, 3), acknowledgedAtMs = null,
        )
    }
}
