package com.svaka.messenger.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.RosterDao
import com.svaka.messenger.data.db.SecurityEventEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.VaultDao
import com.svaka.messenger.data.db.VaultManifestEntity
import com.svaka.messenger.enrollment.SasCompletionOutcome
import com.svaka.messenger.enrollment.SasDerivation
import com.svaka.messenger.notify.NotificationPrivacyLevel
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.FamilyGenesis
import com.svaka.messenger.roster.GovernanceAction
import com.svaka.messenger.roster.GovernanceEnvelope
import com.svaka.messenger.roster.GovernanceRecord
import com.svaka.messenger.roster.GovernanceVerifier
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.InviteNonceMachine
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.RosterRepository
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.roster.SecurityAuditRecord
import com.svaka.messenger.roster.SecurityEventType
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockTimeouts
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.ui.qr.QrPayloadCodec
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

// ---------------- Onboarding / Genesis ----------------

data class OnboardingUiState(
    val familyLabel: String = "",
    val adminDisplayName: String = "",
    val includeRecoveryKitAuthority: Boolean = true,
    val recoveryPassphraseStrengthOk: Boolean = false,
    val busy: Boolean = false,
    val genesisFingerprint: String? = null,
    val error: String? = null,
)

class OnboardingViewModel(
    private val createGenesis: suspend (familyLabel: String, displayName: String, includeRecoveryAuthority: Boolean, passphrase: ByteArray) -> Result<FamilyGenesis>,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val _uiState = MutableStateFlow(OnboardingUiState())
    val uiState: StateFlow<OnboardingUiState> = _uiState.asStateFlow()

    fun updateLabel(v: String) = _uiState.update { it.copy(familyLabel = v.take(64), error = null) }

    fun updateDisplayName(v: String) = _uiState.update { it.copy(adminDisplayName = v.take(64), error = null) }

    fun toggleRecoveryAuthority(v: Boolean) = _uiState.update { it.copy(includeRecoveryKitAuthority = v) }

    fun createAfterBiometric(biometricOk: Boolean, passphrase: ByteArray) {
        if (!biometricOk) {
            passphrase.fill(0)
            _uiState.update { it.copy(error = "Biometric confirmation is required to create hardware keys") }
            return
        }
        val s = _uiState.value
        if (s.familyLabel.isBlank() || s.adminDisplayName.isBlank()) {
            passphrase.fill(0)
            _uiState.update { it.copy(error = "Family label and your display name are required") }
            return
        }
        if (passphrase.size < 12) {
            passphrase.fill(0)
            _uiState.update { it.copy(error = "Recovery passphrase must be at least 12 characters") }
            return
        }
        _uiState.update { it.copy(busy = true, error = null) }
        val passCopy = passphrase.copyOf()
        passphrase.fill(0)
        val job = viewModelScope.launch(ioDispatcher) {
            try {
                val r = createGenesis(s.familyLabel.trim(), s.adminDisplayName.trim(), s.includeRecoveryKitAuthority, passCopy)
                val g = r.getOrThrow()
                _uiState.update { it.copy(busy = false, genesisFingerprint = g.fingerprint()) }
            } catch (e: Exception) {
                _uiState.update { it.copy(busy = false, error = e.message?.take(120) ?: "Could not create the family") }
            } finally {
                passCopy.fill(0)
            }
        }
        job.invokeOnCompletion { passCopy.fill(0) }
    }
}

// ---------------- Unlock / Lock screen ----------------

data class UnlockUiState(
    val passphraseInput: String = "",
    val showPassphraseField: Boolean = false,
    val busy: Boolean = false,
    val error: String? = null,
)

class UnlockViewModel(
    val lockController: LockController,
    private val biometricUnlockAction: suspend (UnlockScope) -> Result<Unit>,
    private val passphraseUnlockAction: suspend (ByteArray) -> Result<Unit>,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    val lockState: StateFlow<AppLockState> = lockController.state
    val lockMode: StateFlow<LockMode> = lockController.modeState
    private val _uiState = MutableStateFlow(UnlockUiState())
    val uiState: StateFlow<UnlockUiState> = _uiState.asStateFlow()

    fun updatePassphrase(v: String) = _uiState.update { it.copy(passphraseInput = v.take(512), error = null) }

    fun togglePassphrase() = _uiState.update { it.copy(showPassphraseField = !it.showPassphraseField) }

    fun unlockWithBiometric(scope: UnlockScope = UnlockScope.FULL) {
        _uiState.update { it.copy(busy = true, error = null) }
        viewModelScope.launch(ioDispatcher) {
            val r = biometricUnlockAction(scope)
            if (r.isSuccess) {
                lockController.unlockSucceeded(scope)
                _uiState.update { it.copy(busy = false) }
            } else {
                _uiState.update { it.copy(busy = false, error = "Unlock failed. Try again or use recovery passphrase.") }
            }
        }
    }

    fun submitPassphrase() {
        val pass = _uiState.value.passphraseInput.toByteArray(Charsets.UTF_8)
        if (pass.size < 12) {
            pass.fill(0)
            _uiState.update { it.copy(error = "Passphrase must be at least 12 characters") }
            return
        }
        _uiState.update { it.copy(busy = true) }
        val passCopy = pass.copyOf()
        pass.fill(0)
        val job = viewModelScope.launch(ioDispatcher) {
            try {
                val r = passphraseUnlockAction(passCopy)
                if (r.isSuccess) {
                    lockController.unlockSucceeded(UnlockScope.FULL)
                    _uiState.update { it.copy(busy = false, passphraseInput = "") }
                } else {
                    _uiState.update { it.copy(busy = false, error = "Wrong passphrase. Please try again.") }
                }
            } finally {
                passCopy.fill(0)
            }
        }
        job.invokeOnCompletion { passCopy.fill(0) }
    }

    /** Synchronous panic lock: wipes RAM & viewers before returning. */
    fun panicLock() {
        lockController.panicLock()
        _uiState.update { it.copy(passphraseInput = "") }
    }
}

// ---------------- Chats list ----------------

data class ChatSummaryRow(
    val conversationIdHex: String,
    val title: String,
    val subtitle: String,
    val unreadCount: Int,
    val kind: Int,
)

data class ChatsUiState(
    val rows: List<ChatSummaryRow> = emptyList(),
    val syncStatusLabel: String = "Offline ready",
    val isSyncInProgress: Boolean = false,
    val searchQuery: String = "",
    val searchResults: List<ChatSummaryRow> = emptyList(),
)

class ChatsViewModel(
    private val loadSummaries: suspend () -> List<ChatSummaryRow>,
    private val searchMessages: suspend (String) -> List<ChatSummaryRow>,
    private val syncAction: suspend () -> Boolean,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val _uiState = MutableStateFlow(ChatsUiState())
    val uiState: StateFlow<ChatsUiState> = _uiState.asStateFlow()

    fun refresh() {
        viewModelScope.launch(ioDispatcher) {
            runCatching { loadSummaries() }.onSuccess { rows -> _uiState.update { it.copy(rows = rows) } }
        }
    }

    fun onSearch(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
        if (query.isBlank()) {
            _uiState.update { it.copy(searchResults = emptyList()) }
            return
        }
        viewModelScope.launch(ioDispatcher) {
            runCatching { searchMessages(query) }.onSuccess { res -> _uiState.update { it.copy(searchResults = res) } }
        }
    }

    fun syncNow() {
        if (_uiState.value.isSyncInProgress) return
        _uiState.update { it.copy(isSyncInProgress = true, syncStatusLabel = "Syncing with family peers…") }
        viewModelScope.launch(ioDispatcher) {
            val ok = runCatching { syncAction() }.getOrDefault(false)
            _uiState.update {
                it.copy(
                    isSyncInProgress = false,
                    syncStatusLabel = if (ok) "Synced via family peers" else "No peer reachable — messages stay queued",
                )
            }
            if (ok) runCatching { loadSummaries() }.onSuccess { rows -> _uiState.update { it.copy(rows = rows) } }
        }
    }
}

// ---------------- Invite create / SAS ----------------

data class InviteUiState(
    val mode: InviteMode = InviteMode.NEW_MEMBER,
    val role: MemberRole = MemberRole.MEMBER,
    val targetMemberId: ByteArray? = null,
    val inviteReady: Boolean = false,
    val inviteIdHex: String = "",
    val qrContent: String? = null,
    val remainingSec: Long = 0,
    val nonceState: InviteState? = null,
    val sasWords: List<String> = emptyList(),
    val sasDisplay: String = "",
    val sasConfirmed: Boolean = false,
    val notice: String? = null,
    val busy: Boolean = false,
)

class InviteViewModel(
    private val monotonicMs: () -> Long,
    private val burnInviteInDb: suspend (inviteId: ByteArray, nextState: InviteState) -> Unit,
    private val issueInviteAction: suspend (InviteMode, ByteArray?, MemberRole) -> Result<QrInvite>,
    private val commitEnrollmentAction: suspend (ByteArray) -> Result<Unit>,
    private val wallNowSec: () -> Long = { System.currentTimeMillis() / 1000L },
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val _uiState = MutableStateFlow(InviteUiState())
    val uiState: StateFlow<InviteUiState> = _uiState.asStateFlow()
    private var issuedAtMonotonicMs: Long? = null
    private var issuedAtWallUnixSec: Long = 0L
    private var currentInvite: QrInvite? = null

    fun chooseMode(mode: InviteMode, targetMemberId: ByteArray?) {
        if (_uiState.value.inviteReady) cancelAndBurn() // changing mode burns prior active invite
        _uiState.update { it.copy(mode = mode, targetMemberId = targetMemberId, role = MemberRole.MEMBER, sasWords = emptyList(), sasDisplay = "", sasConfirmed = false) }
    }

    fun selectRole(role: MemberRole) {
        require(role == MemberRole.MEMBER || role == MemberRole.CO_ADMIN)
        if (_uiState.value.inviteReady) cancelAndBurn()
        _uiState.update { it.copy(role = role) }
    }

    /** Biometric must have succeeded before calling this — QR is never generated on skip. */
    fun issueInviteAfterBiometric(biometricOk: Boolean) {
        if (!biometricOk) {
            _uiState.update { it.copy(notice = "Biometric confirmation required before showing an invite QR") }
            return
        }
        val s = _uiState.value
        if (s.mode == InviteMode.ADD_DEVICE_FOR_MEMBER && s.targetMemberId == null) {
            _uiState.update { it.copy(notice = "Select the existing family member first") }
            return
        }
        // Regenerating an already shown invite burns prior nonce first (FF-02).
        if (_uiState.value.inviteReady) cancelAndBurn()
        _uiState.update { it.copy(busy = true, notice = null) }
        viewModelScope.launch(ioDispatcher) {
            val r = issueInviteAction(s.mode, s.targetMemberId, s.role)
            r.fold(
                onSuccess = { inv ->
                    issuedAtMonotonicMs = monotonicMs()
                    issuedAtWallUnixSec = System.currentTimeMillis() / 1000L
                    currentInvite = inv
                    _uiState.update {
                        it.copy(
                            busy = false, inviteReady = true, inviteIdHex = hex(inv.inviteId),
                            qrContent = QrPayloadCodec.encodeInviteBytes(inv.encode()),
                            remainingSec = (inv.expiryUnixSec - inv.issuedAtUnixSec).coerceIn(1, 300),
                            nonceState = InviteState.ACTIVE, sasWords = emptyList(), sasDisplay = "", sasConfirmed = false,
                        )
                    }
                },
                onFailure = { e -> _uiState.update { it.copy(busy = false, notice = "Could not issue invite: ${e.message?.take(80)}") } },
            )
        }
    }

    /** Monotonic countdown tick: clock changes cannot extend 5-minute invite lifetime. */
    fun tickMonotonic(nowUnixSec: Long) {
        val start = issuedAtMonotonicMs ?: return
        val inv = currentInvite ?: return
        if (_uiState.value.nonceState != InviteState.ACTIVE) return
        val elapsedSec = ((monotonicMs() - start) / 1000L).coerceAtLeast(0)
        val windowSec = (inv.expiryUnixSec - inv.issuedAtUnixSec).coerceAtLeast(0)
        val remaining = (windowSec - elapsedSec).coerceAtLeast(0)
        _uiState.update { it.copy(remainingSec = remaining) }
        // Wall-clock backstop uses elapsed wall time since issue, not the invite's absolute
        // issuedAt/expiry values: device clock offset must not extend or instantly kill the
        // invite (monotonic elapsed is authoritative; wall elapsed only bounds long pauses).
        val wallElapsedSec = (nowUnixSec - issuedAtWallUnixSec).coerceAtLeast(0)
        if (remaining == 0L || wallElapsedSec > windowSec + 60L) {
            viewModelScope.launch(ioDispatcher) {
                val step = InviteNonceMachine.apply(InviteState.ACTIVE, com.svaka.messenger.roster.InviteEvent.TimerExpired, inv.expiryUnixSec)
                burnInviteInDb(inv.inviteId, step.state)
                _uiState.update { it.copy(nonceState = step.state, remainingSec = 0, inviteReady = false, notice = "Invite expired — create a fresh QR") }
            }
        }
    }

    fun cancelAndBurn() {
        val inv = currentInvite ?: return
        if (_uiState.value.nonceState != InviteState.ACTIVE) return
        viewModelScope.launch(ioDispatcher) {
            burnInviteInDb(inv.inviteId, InviteState.BURNED)
            _uiState.update { it.copy(nonceState = InviteState.BURNED, inviteReady = false, qrContent = null, remainingSec = 0, notice = "Invite burned and can no longer be used") }
        }
    }

    fun setSasWords(words: List<String>) {
        require(words.size == SasDerivation.WORD_COUNT)
        _uiState.update { it.copy(sasWords = words, sasDisplay = SasDerivation.formatDisplay(words), sasConfirmed = false) }
    }

    fun confirmSasMatch() {
        val inv = currentInvite ?: return
        if (_uiState.value.nonceState != InviteState.ACTIVE || _uiState.value.sasWords.size != 6) return
        viewModelScope.launch(ioDispatcher) {
            val r = commitEnrollmentAction(inv.inviteId)
            r.fold(
                onSuccess = {
                    val step = InviteNonceMachine.consumeAt(InviteState.ACTIVE, wallNowSec(), inv.expiryUnixSec)
                    _uiState.update { it.copy(nonceState = InviteState.CONSUMED, sasConfirmed = true, notice = "Member joined the family") }
                },
                onFailure = { e ->
                    // Enrollment failure after SAS confirm burns nonce, no partial roster.
                    burnInviteInDb(inv.inviteId, InviteState.BURNED)
                    _uiState.update { it.copy(nonceState = InviteState.BURNED, inviteReady = false, notice = "Enrollment failed and invite burned: ${e.message?.take(60)}") }
                },
            )
        }
    }

    /** Mismatch OR BackHandler from SAS screen — immediately burns nonce and never writes roster. */
    fun confirmSasMismatchOrBack() {
        val inv = currentInvite ?: return
        if (_uiState.value.nonceState != InviteState.ACTIVE) return
        viewModelScope.launch(ioDispatcher) {
            burnInviteInDb(inv.inviteId, InviteState.BURNED)
            _uiState.update {
                it.copy(
                    nonceState = InviteState.BURNED, inviteReady = false, qrContent = null,
                    sasConfirmed = false, remainingSec = 0,
                    notice = "Cancelled or codes didn't match. Ask the admin for a new QR code.",
                )
            }
        }
    }

    fun onBridgeSasWords(words: List<String>) {
        if (words.size == SasDerivation.WORD_COUNT) setSasWords(words)
    }

    fun onBridgeCompletion(outcome: SasCompletionOutcome) {
        when (outcome) {
            is SasCompletionOutcome.Committed -> _uiState.update {
                it.copy(nonceState = InviteState.CONSUMED, sasConfirmed = true, inviteReady = false, notice = "Member joined the family")
            }
            is SasCompletionOutcome.Burned -> _uiState.update {
                it.copy(nonceState = InviteState.BURNED, inviteReady = false, qrContent = null, sasConfirmed = false, remainingSec = 0, notice = "Invite burned — request a fresh QR")
            }
            is SasCompletionOutcome.Rejected -> _uiState.update { it.copy(notice = outcome.detail.ifBlank { "Enrollment rejected" }) }
        }
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}

// ---------------- Vault ----------------

data class VaultUiState(
    val scopeType: Int = SCOPE_FAMILY,
    val folderPath: String = "",
    val vaultLocked: Boolean = true,
    val items: List<VaultManifestEntity> = emptyList(),
    val selectedVersions: List<VaultManifestEntity> = emptyList(),
    val statusMessage: String? = null,
    val busy: Boolean = false,
) {
    companion object {
        const val SCOPE_FAMILY = 1
        const val SCOPE_PERSONAL = 2
    }
}

class VaultViewModel(
    private val vaultDao: VaultDao?,
    private val lockStateFlow: StateFlow<AppLockState>,
    private val localMemberId: ByteArray?,
    private val importSafFile: suspend (uriString: String, scopeType: Int, folderPath: String) -> Result<String>,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val vaultDaoProvider: (() -> VaultDao?)? = null,
) : ViewModel() {
    private val dao: VaultDao? get() = vaultDaoProvider?.invoke() ?: vaultDao
    private val scopeFlow = MutableStateFlow(VaultUiState.SCOPE_FAMILY)
    private val folderFlow = MutableStateFlow("")
    private val statusFlow = MutableStateFlow<String?>(null)
    private val busyFlow = MutableStateFlow(false)

    val uiState: StateFlow<VaultUiState> = kotlinx.coroutines.flow.combine(
        scopeFlow, folderFlow, lockStateFlow, statusFlow, busyFlow,
    ) { scope, folder, lock, status, busy ->
        VaultUiState(
            scopeType = scope,
            folderPath = folder,
            vaultLocked = lock != AppLockState.FULLY_UNLOCKED,
            items = if (lock != AppLockState.FULLY_UNLOCKED) emptyList() else queryItems(scope, folder),
            statusMessage = status,
            busy = busy,
        )
    }.flowOn(ioDispatcher).stateIn(viewModelScope, SharingStarted.Eagerly, VaultUiState(vaultLocked = lockStateFlow.value != AppLockState.FULLY_UNLOCKED))

    private fun queryItems(scope: Int, folder: String): List<VaultManifestEntity> = runCatching {
        val owner = if (scope == VaultUiState.SCOPE_PERSONAL) localMemberId else null
        (dao?.activeManifests(scope, owner) ?: emptyList()).filter { it.folderPath == folder || it.folderPath == (if (folder.isEmpty()) "/" else folder) || folder.isEmpty() }
    }.getOrDefault(emptyList())

    fun switchScope(scopeType: Int) {
        require(scopeType in 1..2)
        scopeFlow.value = scopeType
    }

    fun setFolder(path: String) {
        folderFlow.value = path
    }

    fun importFromSaf(uriString: String) {
        busyFlow.value = true
        viewModelScope.launch(ioDispatcher) {
            val r = importSafFile(uriString, scopeFlow.value, folderFlow.value)
            statusFlow.value = r.fold(onSuccess = { "Encrypted and imported as $it" }, onFailure = { "Import failed: ${it.message?.take(80)}" })
            busyFlow.value = false
        }
    }

    fun moveToTrash(versionIdHex: String, purgeAfterDays: Int = 30, nowMs: Long = System.currentTimeMillis()) {
        viewModelScope.launch(ioDispatcher) {
            val vid = parseHex(versionIdHex) ?: return@launch
            val updated = runCatching { dao?.tombstoneManifest(vid, nowMs + purgeAfterDays * 86_400_000L) }.getOrDefault(0)
            statusFlow.value = if (updated == 1) {
                "Moved to Trash (purges after $purgeAfterDays days)"
            } else {
                "Could not delete file"
            }
        }
    }

    fun selectVersionHistory(fileIdHex: String) {
        val fid = parseHex(fileIdHex) ?: return
        viewModelScope.launch(ioDispatcher) {
            val v = runCatching { dao?.manifestVersions(fid) ?: emptyList() }.getOrDefault(emptyList())
            statusFlow.value = "${v.size} version(s) in history"
        }
    }

    private fun parseHex(s: String): ByteArray? = try {
        ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    } catch (_: Exception) {
        null
    }
}

// ---------------- Family & device detail ----------------

data class MemberWithDevices(
    val member: MemberEntity,
    val devices: List<DeviceEntity>,
)

data class FamilyUiState(
    val entries: List<MemberWithDevices> = emptyList(),
    val isLocalUserAdmin: Boolean = false,
    val message: String? = null,
)

class FamilyViewModel(
    private val rosterDao: RosterDao?,
    private val localMemberId: ByteArray,
    private val rosterStateProvider: () -> RosterStateView,
    private val localDeviceSigner: (ByteArray) -> ByteArray,
    private val localAdminDeviceId: ByteArray,
    private val callControllerProvider: () -> com.svaka.messenger.calls.CallController? = { null },
    private val deviceRemovalHandler: (ByteArray) -> Unit = {},
    private val nowMs: () -> Long = System::currentTimeMillis,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val _uiState = MutableStateFlow(FamilyUiState())
    val uiState: StateFlow<FamilyUiState> = _uiState.asStateFlow()

    fun refresh() {
        viewModelScope.launch(ioDispatcher) {
            val members = runCatching { rosterDao?.members() ?: emptyList() }.getOrDefault(emptyList())
            val localRole = runCatching { rosterDao?.member(localMemberId)?.role }.getOrNull() ?: MemberRole.MEMBER.wire
            _uiState.update {
                it.copy(
                    entries = members.map { m -> MemberWithDevices(m, rosterDao?.allDevicesOfMember(m.memberId) ?: emptyList()) },
                    isLocalUserAdmin = localRole in listOf(MemberRole.CO_ADMIN.wire, MemberRole.FOUNDING_ADMIN.wire),
                )
            }
        }
    }

    /** Runs pure GovernanceVerifier quorum gate + signed TX_RevokeDevice (called after user biometric OK). */
    fun revokeDeviceAfterBiometric(biometricOk: Boolean, targetDeviceId: ByteArray, repository: RosterRepository, db: SvakaDatabase?) {
        if (!biometricOk) {
            _uiState.update { it.copy(message = "Confirm with biometrics to remove this phone") }
            return
        }
        viewModelScope.launch(ioDispatcher) {
            val target = db?.rosterDao()?.device(targetDeviceId)
            if (target == null) {
                _uiState.update { it.copy(message = "Device not found") }
                return@launch
            }
            val state = rosterStateProvider()
            val record = GovernanceRecord(
                action = GovernanceAction.REVOKE_DEVICE, familyGenesisHash = state.genesisHash,
                actorDeviceId = localAdminDeviceId, targetMemberId = target.memberId, targetDeviceId = target.deviceId,
                newRole = null, quorumParameter = 0, issuedAtMs = nowMs(), nonce = ByteArray(16) { 0x31 },
            )
            val sig = localDeviceSigner(record.signingBytes())
            val env = GovernanceEnvelope(record, listOf(localAdminDeviceId to sig))
            val verdict = GovernanceVerifier.verifyAction(env, state)
            if (verdict !is AuthorityVerdict.Allowed) {
                _uiState.update { it.copy(message = "Not allowed: ${(verdict as AuthorityVerdict.Denied).detail}") }
                return@launch
            }
            val audit = SecurityAuditRecord.create(
                eventId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                occurredAtMs = nowMs(), type = SecurityEventType.DEVICE_REVOKED, actorDeviceId = localAdminDeviceId,
                subjectId = targetDeviceId, details = byteArrayOf(),
                sign = localDeviceSigner,
            )
            runCatching {
                repository.revokeDeviceTx(targetDeviceId, audit, nowMs = nowMs())
            }.fold(
                onSuccess = {
                    _uiState.update { it.copy(message = "Device revoked and push subscription removed") }
                    callControllerProvider()?.onDeviceRevoked(targetDeviceId)
                    deviceRemovalHandler(targetDeviceId)
                    refresh()
                },
                onFailure = { e -> _uiState.update { it.copy(message = "Could not remove phone: ${e.message?.take(80)}") } },
            )
        }
    }
}

// ---------------- Security Center ----------------

data class SecurityCenterUiState(
    val unacknowledged: List<SecurityEventEntity> = emptyList(),
    val recent: List<SecurityEventEntity> = emptyList(),
    val postureLines: List<String> = emptyList(),
)

class SecurityCenterViewModel(
    private val rosterDao: RosterDao,
    private val postureProvider: () -> List<String>,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val _uiState = MutableStateFlow(SecurityCenterUiState())
    val uiState: StateFlow<SecurityCenterUiState> = _uiState.asStateFlow()

    fun refresh() {
        viewModelScope.launch(ioDispatcher) {
            val unack = runCatching { rosterDao.unacknowledgedSecurityEvents() }.getOrDefault(emptyList())
            val recent = runCatching { rosterDao.recentSecurityEvents(50) }.getOrDefault(emptyList())
            _uiState.update {
                it.copy(unacknowledged = unack, recent = recent, postureLines = runCatching { postureProvider() }.getOrDefault(emptyList()))
            }
        }
    }

    fun acknowledge(eventId: ByteArray) {
        viewModelScope.launch(ioDispatcher) {
            rosterDao.acknowledgeSecurityEvent(eventId, System.currentTimeMillis())
            refresh()
        }
    }

    fun acknowledgeAllUnacknowledged() {
        viewModelScope.launch(ioDispatcher) {
            val now = System.currentTimeMillis()
            for (e in rosterDao.unacknowledgedSecurityEvents()) rosterDao.acknowledgeSecurityEvent(e.eventId, now)
            refresh()
        }
    }
}

// ---------------- Settings ----------------

data class SettingsUiState(
    // Default Off per FF-15.
    val readReceiptsDefault: Boolean = false,
    // Default Off per FF-15.
    val typingIndicatorsDefault: Boolean = false,
    // Summary is default.
    val deliveryDetailPerDevice: Boolean = false,
    val notificationPrivacy: NotificationPrivacyLevel = NotificationPrivacyLevel.SENDER_ONLY,
    val lockMode: LockMode = LockMode.STANDARD,
    val autoLockTimeoutMs: Long = 120_000L,
    val lockOnBackground: Boolean = true,
    val oledBlack: Boolean = false,
    val amberAccent: Boolean = false,
    val stunUrlsText: String = "stun:stun.l.google.com:19302",
    val ntfyDistributorUrl: String = "",
    val message: String? = null,
)

class SettingsViewModel(
    private val initialLockMode: LockMode = LockMode.STANDARD,
    private val persist: (SettingsUiState) -> Unit = {},
    initialState: SettingsUiState? = null,
) : ViewModel() {
    private val _uiState = MutableStateFlow(initialState ?: SettingsUiState(lockMode = initialLockMode))
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    val typingThrottleMs: Long = 2_000L
    val typingAutoExpireMs: Long = 5_000L

    fun setReadReceiptsDefault(v: Boolean) = update { it.copy(readReceiptsDefault = v) }

    fun setTypingDefault(v: Boolean) = update { it.copy(typingIndicatorsDefault = v) }

    fun setDeliveryDetailPerDevice(v: Boolean) = update { it.copy(deliveryDetailPerDevice = v) }

    fun setNotificationPrivacy(p: NotificationPrivacyLevel) = update { it.copy(notificationPrivacy = p) }

    fun setOledBlack(v: Boolean) = update { it.copy(oledBlack = v) }

    fun setAmberAccent(v: Boolean) = update { it.copy(amberAccent = v) }

    /** Changing security settings requires biometric confirmation + validation. */
    fun setSecuritySettingAfterBiometric(biometricOk: Boolean, block: (SettingsUiState) -> SettingsUiState): Boolean {
        if (!biometricOk) {
            _uiState.update { it.copy(message = "Confirm with biometrics to change security settings") }
            return false
        }
        val next = block(_uiState.value)
        if (!LockTimeouts.isValid(next.autoLockTimeoutMs)) return false
        update { next }
        return true
    }

    fun setLockMode(mode: LockMode, biometricOk: Boolean): Boolean =
        setSecuritySettingAfterBiometric(biometricOk) { it.copy(lockMode = mode) }

    fun setAutoLockTimeout(timeoutMs: Long, biometricOk: Boolean): Boolean {
        if (!LockTimeouts.isValid(timeoutMs)) {
            _uiState.update { it.copy(message = "Timeout must be between 15s and 24h") }
            return false
        }
        return setSecuritySettingAfterBiometric(biometricOk) { it.copy(autoLockTimeoutMs = timeoutMs) }
    }

    fun setLockOnBackground(enabled: Boolean, biometricOk: Boolean): Boolean =
        setSecuritySettingAfterBiometric(biometricOk) { it.copy(lockOnBackground = enabled) }

    fun setStunUrls(urls: String, biometricOk: Boolean): Boolean =
        setSecuritySettingAfterBiometric(biometricOk) { it.copy(stunUrlsText = urls.trim().take(512)) }

    fun setNtfyUrl(url: String, biometricOk: Boolean): Boolean {
        if (url.isNotBlank() && !url.startsWith("https://")) {
            _uiState.update { it.copy(message = "Notification service address must start with https://") }
            return false
        }
        return setSecuritySettingAfterBiometric(biometricOk) { it.copy(ntfyDistributorUrl = url.trim()) }
    }

    /** Serializable settings snapshot for self-sync (`CHAT_SETTING` key/value pairs). */
    fun syncSnapshot(): Map<String, String> {
        val s = _uiState.value
        return linkedMapOf(
            "readReceiptsDefault" to s.readReceiptsDefault.toString(),
            "typingIndicatorsDefault" to s.typingIndicatorsDefault.toString(),
            "deliveryDetailPerDevice" to s.deliveryDetailPerDevice.toString(),
            "notificationPrivacy" to s.notificationPrivacy.name,
            "lockMode" to s.lockMode.name,
            "autoLockTimeoutMs" to s.autoLockTimeoutMs.toString(),
            "lockOnBackground" to s.lockOnBackground.toString(),
            "oledBlack" to s.oledBlack.toString(),
            "amberAccent" to s.amberAccent.toString(),
            "stunUrlsText" to s.stunUrlsText,
            "ntfyDistributorUrl" to s.ntfyDistributorUrl,
        )
    }

    /**
     * Applies a setting received via self-sync from another of this member's devices.
     * Does NOT invoke [persist] (loop prevention). Returns true when a known key applied.
     */
    fun applyRemote(key: String, value: String): Boolean {
        val current = _uiState.value
        val next = when (key) {
            "readReceiptsDefault" -> current.copy(readReceiptsDefault = value.toBoolean())
            "typingIndicatorsDefault" -> current.copy(typingIndicatorsDefault = value.toBoolean())
            "deliveryDetailPerDevice" -> current.copy(deliveryDetailPerDevice = value.toBoolean())
            "notificationPrivacy" -> current.copy(
                notificationPrivacy = runCatching { NotificationPrivacyLevel.valueOf(value) }
                    .getOrDefault(current.notificationPrivacy),
            )
            "lockMode" -> current.copy(
                lockMode = runCatching { LockMode.valueOf(value) }.getOrDefault(current.lockMode),
            )
            "autoLockTimeoutMs" -> {
                val ms = value.toLongOrNull()
                if (ms == null || !LockTimeouts.isValid(ms)) return false
                current.copy(autoLockTimeoutMs = ms)
            }

            "lockOnBackground" -> current.copy(lockOnBackground = value.toBoolean())
            "oledBlack" -> current.copy(oledBlack = value.toBoolean())
            "amberAccent" -> current.copy(amberAccent = value.toBoolean())
            "stunUrlsText" -> current.copy(stunUrlsText = value.take(512))
            "ntfyDistributorUrl" -> current.copy(ntfyDistributorUrl = value.take(1024))
            else -> return false
        }
        _uiState.value = next
        return true
    }

    private fun update(transform: (SettingsUiState) -> SettingsUiState) {
        val next = transform(_uiState.value)
        _uiState.value = next
        persist(next)
    }
}
