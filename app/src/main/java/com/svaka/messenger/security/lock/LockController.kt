package com.svaka.messenger.security.lock

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class LockMode { STANDARD, STRICT }

enum class AppLockState {
    STARTUP_LOCKED,
    FULLY_UNLOCKED,
    VAULT_LOCKED,
    STRICT_LOCKED,
}

enum class LockReason { STARTUP, USER, AUTO_LOCK, BACKGROUND, PANIC, STRICT_SWITCH, KEY_INVALIDATED }

enum class UnlockScope { FULL, VAULT_ONLY }

/** Allowed auto-lock values plus bounded custom values. */
object LockTimeouts {
    val PRESETS_MS: List<Long> = listOf(30_000, 60_000, 120_000, 300_000, 900_000, 1_800_000)
    const val MIN_CUSTOM_MS = 15_000L
    const val MAX_CUSTOM_MS = 24 * 60 * 60 * 1000L

    fun isValid(timeoutMs: Long): Boolean = timeoutMs in MIN_CUSTOM_MS..MAX_CUSTOM_MS
}

/** Synchronous side effects the lock path must invoke in the documented order. */
interface LockSideEffects {
    /** Close viewers/players/FDs, zeroize RAM session keys, drop vault primitives. */
    fun wipeRamKeysAndCloseViewers()

    /** Strict mode: close SQLCipher/Room handle and clear Rust decrypted state caches. */
    fun closeDatabaseAndRustCaches()

    /** Strict unlock: open DB, verify integrity, import staging batches. */
    fun openDatabaseAndImportStaging()

    /** Update persistent lock mode / schedule or cancel alarms. */
    fun persistModeAndSchedule(mode: LockMode, state: AppLockState)
}

/**
 * Authoritative synchronous lock state machine (productmap 6.3.2, 8.6F, FF-03, FF-18).
 *
 * The state lives in [state] (`StateFlow`) and is updated synchronously inside every trigger before
 * returning. Auto-lock deadlines use a monotonic millisecond clock so user wall-clock changes
 * cannot delay locking while the process is alive.
 */
class LockController(
    initialMode: LockMode,
    autoLockTimeoutMs: Long,
    private var lockOnBackground: Boolean,
    private val monotonicClockMs: () -> Long,
    private val effects: LockSideEffects,
    private val requireBiometricForUnlock: Boolean = true,
) {
    private var mode: LockMode = initialMode
    private var timeoutMs: Long = autoLockTimeoutMs.also { require(LockTimeouts.isValid(it)) { "invalid auto-lock timeout" } }
    private var lockAtMonotonicMs: Long? = null
    private var backgroundedAtMs: Long? = null
    private var panicLockUntilMs: Long? = null

    private val _state = MutableStateFlow(AppLockState.STRICT_LOCKED)
    val state: StateFlow<AppLockState> = _state.asStateFlow()

    private val _modeState = MutableStateFlow(initialMode)
    val modeState: StateFlow<LockMode> = _modeState.asStateFlow()

    val currentMode: LockMode get() = mode

    init {
        // Fresh process: database is never opened before user presence unless Standard Mode background sync starts.
        if (mode == LockMode.STRICT) {
            _state.value = AppLockState.STRICT_LOCKED
        } else {
            _state.value = AppLockState.VAULT_LOCKED
        }
        effects.persistModeAndSchedule(mode, _state.value)
    }

    /** Must be called by the UI layer while unlocked; arms the auto-lock deadline. */
    fun onUserActivity() {
        if (_state.value == AppLockState.FULLY_UNLOCKED) {
            lockAtMonotonicMs = monotonicClockMs() + timeoutMs
        }
    }

    /** UI goes to background. Background lock option overrides the inactivity timer. */
    fun onAppBackgrounded() {
        backgroundedAtMs = monotonicClockMs()
        if (lockOnBackground && _state.value == AppLockState.FULLY_UNLOCKED) {
            lockInternal(LockReason.BACKGROUND)
        }
    }

    /** UI returns to foreground; an elapsed auto-lock deadline locks before any content renders. */
    fun onAppForegrounded() {
        backgroundedAtMs = null
        if (_state.value == AppLockState.FULLY_UNLOCKED) {
            tick()
        }
    }

    /** Periodic alarm / UI frame callback. Safe to call frequently. */
    fun tick() {
        if (_state.value != AppLockState.FULLY_UNLOCKED) return
        val deadline = lockAtMonotonicMs ?: return
        if (monotonicClockMs() >= deadline) lockInternal(LockReason.AUTO_LOCK)
    }

    /** Progress of the current auto-lock countdown, for UI/tests. */
    fun remainingAutoLockMs(): Long {
        if (_state.value != AppLockState.FULLY_UNLOCKED) return 0
        val deadline = lockAtMonotonicMs ?: return 0
        return maxOf(0L, deadline - monotonicClockMs())
    }

    fun setAutoLockTimeout(timeoutMs: Long) {
        require(LockTimeouts.isValid(timeoutMs)) { "auto-lock timeout out of range" }
        this.timeoutMs = timeoutMs
        if (_state.value == AppLockState.FULLY_UNLOCKED) {
            lockAtMonotonicMs = monotonicClockMs() + timeoutMs
        }
    }

    fun setLockOnBackground(enabled: Boolean): Boolean {
        lockOnBackground = enabled
        return lockOnBackground
    }

    /**
     * Activates a new mode. Switching to Strict while any locked state or unlocked takes effect on the
     * next lock (or immediately if the app is already locked); data is never left half-open.
     */
    fun setMode(newMode: LockMode) {
        if (mode == newMode) return
        if (newMode == LockMode.STRICT && _state.value == AppLockState.VAULT_LOCKED) {
            mode = newMode
            _modeState.value = newMode
            effects.closeDatabaseAndRustCaches()
            _state.value = AppLockState.STRICT_LOCKED
            effects.persistModeAndSchedule(mode, _state.value)
            return
        }
        mode = newMode
        _modeState.value = newMode
        if (newMode == LockMode.STRICT && _state.value == AppLockState.FULLY_UNLOCKED) {
            lockInternal(LockReason.STRICT_SWITCH)
        } else {
            effects.persistModeAndSchedule(mode, _state.value)
        }
    }

    /**
     * Completes biometric/passphrase verification. In Strict mode the database and staging import
     * are executed synchronously before content can be observed.
     */
    fun unlockSucceeded(scope: UnlockScope) {
        if (panicLockUntilMs != null && monotonicClockMs() < panicLockUntilMs!!) return
        when (mode) {
            LockMode.STRICT -> {
                if (_state.value != AppLockState.STRICT_LOCKED) return
                effects.openDatabaseAndImportStaging()
                _state.value = if (scope == UnlockScope.FULL) AppLockState.FULLY_UNLOCKED else AppLockState.VAULT_LOCKED
            }
            LockMode.STANDARD -> {
                if (_state.value == AppLockState.FULLY_UNLOCKED) return
                _state.value = if (scope == UnlockScope.FULL) AppLockState.FULLY_UNLOCKED else AppLockState.VAULT_LOCKED
            }
        }
        lockAtMonotonicMs = if (_state.value == AppLockState.FULLY_UNLOCKED) monotonicClockMs() + timeoutMs else null
        lastLockReason = null
        panicLockUntilMs = null
        effects.persistModeAndSchedule(mode, _state.value)
    }

    /** Manual lock button. */
    fun lockNow() = lockInternal(LockReason.USER)

    /**
     * Panic Lock path: one synchronous call closes viewers/FDs, wipes RAM keys, and in Strict Mode
     * closes the database. UI must never wait for network or disk IO before state flips.
     */
    fun panicLock() = lockInternal(LockReason.PANIC)

    /** Biometric key invalidated (new fingerprint enrolled / lockout): drop to locked without DB open. */
    fun onVaultKeyInvalidated() = lockInternal(LockReason.KEY_INVALIDATED)

    private fun lockInternal(reason: LockReason) {
        if (_state.value == AppLockState.STRICT_LOCKED && mode == LockMode.STRICT) {
            lastLockReason = reason
            return
        }
        // Synchronous wipe first, then state flip, so listeners observe the locked state only after keys are gone.
        effects.wipeRamKeysAndCloseViewers()
        val target = if (mode == LockMode.STRICT) {
            effects.closeDatabaseAndRustCaches()
            AppLockState.STRICT_LOCKED
        } else {
            AppLockState.VAULT_LOCKED
        }
        lastLockReason = reason
        _state.value = target
        lockAtMonotonicMs = null
        if (reason == LockReason.PANIC) panicLockUntilMs = monotonicClockMs() + 5_000L
        effects.persistModeAndSchedule(mode, target)
        if (reason == LockReason.PANIC) lastPanicAt = monotonicClockMs()
    }

    var lastPanicAt: Long? = null
        private set

    var lastLockReason: LockReason? = null
        private set

    /** Read-only snapshot for Security Center / tests. */
    data class Snapshot(
        val state: AppLockState,
        val mode: LockMode,
        val timeoutMs: Long,
        val remainingAutoLockMs: Long,
        val backgrounded: Boolean,
        val requireBiometric: Boolean,
    )

    fun snapshot(): Snapshot = Snapshot(
        state = _state.value,
        mode = mode,
        timeoutMs = timeoutMs,
        remainingAutoLockMs = remainingAutoLockMs(),
        backgrounded = backgroundedAtMs != null,
        requireBiometric = requireBiometricForUnlock,
    )
}
