package com.svaka.messenger.vault.media

import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockSideEffects
import com.svaka.messenger.security.lock.UnlockScope
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VoiceNoteRecorderAndLockWipeTest {
    @Test
    fun voiceNoteRecorderFailureAndLockSweepCleanUpPlaintextTempFiles() {
        val app = RuntimeEnvironment.getApplication()
        val cacheDir = app.cacheDir
        VoiceNoteRecorder.sweepOrphanedTempFiles(cacheDir)

        // Start and immediately stop (<1s / 0B on Robolectric ShadowMediaRecorder) -> throws and deletes temp file
        val recorder = VoiceNoteRecorder.create(app)
        val startedFile = recorder.start()
        assertTrue(recorder.isRecording)
        assertThrows(Exception::class.java) {
            recorder.stop()
        }
        assertFalse(recorder.isRecording)
        assertFalse(startedFile.exists())

        // Start and cancel -> deletes temp file cleanly
        val cancelledFile = recorder.start()
        recorder.cancel()
        assertFalse(recorder.isRecording)
        assertFalse(cancelledFile.exists())

        val leftoverAfterError = cacheDir.listFiles { f -> f.name.startsWith("voice-") && f.name.endsWith(".m4a") }.orEmpty()
        assertTrue(leftoverAfterError.isEmpty())

        // Create orphaned plaintext voice temp files + an unrelated file; LockController wipe must delete only voice-*.m4a
        val orphan1 = File(cacheDir, "voice-orphan-1.m4a").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        val orphan2 = File(cacheDir, "voice-orphan-2.m4a").apply { writeBytes(byteArrayOf(4, 5, 6)) }
        val unrelated = File(cacheDir, "keep-me.txt").apply { writeText("ok") }

        val lc = LockController(
            initialMode = LockMode.STANDARD,
            autoLockTimeoutMs = 60_000L,
            lockOnBackground = true,
            monotonicClockMs = { 1_000L },
            effects = object : LockSideEffects {
                override fun wipeRamKeysAndCloseViewers() {
                    VoiceNoteRecorder.cancelAllAndSweep(cacheDir)
                }

                override fun closeDatabaseAndRustCaches() = Unit

                override fun openDatabaseAndImportStaging() = Unit

                override fun persistModeAndSchedule(mode: LockMode, state: AppLockState) = Unit
            },
        )
        lc.unlockSucceeded(UnlockScope.FULL)
        lc.lockNow()

        assertFalse(orphan1.exists())
        assertFalse(orphan2.exists())
        assertTrue(unrelated.exists())
        unrelated.delete()
    }
}
