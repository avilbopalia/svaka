package com.svaka.messenger.ui

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.SharedPreferences
import android.net.Uri
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.google.crypto.tink.BinaryKeysetWriter
import com.google.crypto.tink.CleartextKeysetHandle
import com.google.crypto.tink.KeysetHandle
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.enrollment.BootstrapClient
import com.svaka.messenger.enrollment.BootstrapServerSession
import com.svaka.messenger.enrollment.EnrollmentSessionBridge
import com.svaka.messenger.enrollment.JoinerNetworkTuple
import com.svaka.messenger.enrollment.SasCompletionOutcome
import com.svaka.messenger.messaging.LiveMlsSessionManager
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.SvakaMlsEngine
import com.svaka.messenger.notify.NotificationPrivacyLevel
import com.svaka.messenger.push.PushIntakeCoordinator
import com.svaka.messenger.push.PushWakeResult
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.EnrollmentCommitInput
import com.svaka.messenger.roster.FamilyGenesis
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.Founder
import com.svaka.messenger.roster.GenesisBody
import com.svaka.messenger.roster.InitialFounderDevice
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.RecoveryKitManager
import com.svaka.messenger.roster.RosterRepository
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.roster.SafetyBannerPolicy
import com.svaka.messenger.roster.SafetyBannerState
import com.svaka.messenger.roster.SafetyNumbers
import com.svaka.messenger.roster.SecurityAuditRecord
import com.svaka.messenger.roster.SecurityEventType
import com.svaka.messenger.security.biometric.BiometricKeyInvalidatedException
import com.svaka.messenger.security.biometric.BiometricVaultPromptController
import com.svaka.messenger.security.biometric.BiometricVaultSealer
import com.svaka.messenger.security.biometric.VaultBiometricKeyManager
import com.svaka.messenger.security.keystore.DeviceRootKeyManager
import com.svaka.messenger.security.keystore.KeystoreDbKeyWrapper
import com.svaka.messenger.security.keystore.KeystoreWrappedBytesStore
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockSideEffects
import com.svaka.messenger.security.lock.LockTimeouts
import com.svaka.messenger.security.lock.StrictStagingStore
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.sync.UsbSyncBundle
import com.svaka.messenger.transport.SyncFrames
import com.svaka.messenger.ui.viewmodel.ChatsViewModel
import com.svaka.messenger.ui.viewmodel.ConversationBackend
import com.svaka.messenger.ui.viewmodel.ConversationViewModel
import com.svaka.messenger.ui.viewmodel.FamilyViewModel
import com.svaka.messenger.ui.viewmodel.InviteViewModel
import com.svaka.messenger.ui.viewmodel.OnboardingViewModel
import com.svaka.messenger.ui.viewmodel.SecurityCenterViewModel
import com.svaka.messenger.ui.viewmodel.SettingsUiState
import com.svaka.messenger.ui.viewmodel.SettingsViewModel
import com.svaka.messenger.ui.viewmodel.UnlockViewModel
import com.svaka.messenger.ui.viewmodel.VaultViewModel
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.keys.RecoveryPassphraseWrapper
import com.svaka.messenger.vault.media.AttachmentImportService
import com.svaka.messenger.vault.media.VaultDataSourceRegistry
import com.svaka.messenger.vault.media.VoiceNoteRecorder
import com.svaka.messenger.vault.pdf.PdfViewerSession
import com.svaka.messenger.vault.pdf.VaultFdRegistry
import com.svaka.messenger.vault.storage.LocalBlobStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AppGraph composition root (lazy initialisation; created after process start without touching
 * native Keystore/DB until lock state or UI requests it). UI screens build their ViewModels through
 * this container so production and test backends are interchangeable.
 */
class AppServices(
    val context: Context,
    val lockController: LockController,
    private val dbProvider: () -> SvakaDatabase?,
    private val postureLinesProvider: () -> List<String>,
    private val conversationBackend: ConversationBackend,
    private val inviteIssuer: suspend (InviteMode, ByteArray?, MemberRole) -> Result<QrInvite>,
    private val inviteBurner: suspend (ByteArray, InviteState) -> Unit,
    private val enrollmentCommitter: suspend (ByteArray) -> Result<Unit>,
    private val genesisCreator: suspend (String, String, Boolean, ByteArray) -> Result<FamilyGenesis>,
    private val biometricUnlocker: suspend (UnlockScope) -> Result<Unit>,
    private val passphraseUnlocker: suspend (ByteArray) -> Result<Unit>,
    private val vaultImporter: suspend (String, Int, String) -> Result<String>,
    private val chatSearchBackend: suspend (String) -> List<com.svaka.messenger.ui.viewmodel.ChatSummaryRow>,
    private val chatSyncAction: suspend () -> Boolean,
    private val memberRosterProvider: () -> RosterStateView,
    private val localDeviceSigner: (ByteArray) -> ByteArray,
    private val vaultPlaintextOpener: (String) -> InputStream? = { null },
    private val importAttachmentAction: suspend (ByteArray, Uri) -> Result<Unit> = { _, _ ->
        Result.failure(IllegalStateException("Attachment import is not configured"))
    },
    private val importVoiceAction: suspend (ByteArray, java.io.File, Long) -> Result<Unit> = { _, _, _ ->
        Result.failure(IllegalStateException("Voice note import is not configured"))
    },
    private val familyConversationEnsurer: () -> Unit = {},
    private val joinerBootstrapStarter: (ByteArray, QrInvite) -> Unit = { _, _ -> },
    val localDeviceId: () -> ByteArray = { ByteArray(32) },
    val localMemberId: () -> ByteArray = { ByteArray(16) },
    val isFamilyInitialized: () -> Boolean = { false },
    val requestBiometric: (Activity, String, (Boolean) -> Unit) -> Unit = { _, _, cb -> cb(false) },
    val mediaDataSourceRegistry: VaultDataSourceRegistry = VaultDataSourceRegistry(),
    private val backupCreator: suspend (java.io.OutputStream, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Backup is not configured"))
    },
    private val backupRestorer: suspend (java.io.InputStream, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Restore is not configured"))
    },
    private val callControllerProvider: () -> com.svaka.messenger.calls.CallController? = { null },
    private val liveSessionProvider: () -> LiveMlsSessionManager? = { null },
    private val lanSessionCloser: (ByteArray) -> Unit = {},
    private val recoveryKitExporter: suspend (java.io.OutputStream, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Recovery Kit export is not configured"))
    },
    private val settingsPersist: (com.svaka.messenger.ui.viewmodel.SettingsUiState) -> Unit = {},
    private val historyBackfillHandler: (ByteArray) -> Int = { 0 },
    private val initialSettings: SettingsUiState? = null,
    private val usbSyncExporter: suspend (Uri) -> Result<Long> = {
        Result.failure(IllegalStateException("USB sync export is not configured"))
    },
    private val usbSyncImporter: suspend (Uri) -> Result<Int> = {
        Result.failure(IllegalStateException("USB sync import is not configured"))
    },
    private val recoveryKitImporter: suspend (ByteArray, ByteArray) -> Result<String> = { _, _ ->
        Result.failure(IllegalStateException("Recovery Kit import is not configured"))
    },
    /** FF-11: link an existing chat attachment blob into the Vault (blobId, scopeType, overwrite) → filename. */
    private val chatAttachmentSaver: suspend (String, Int, Boolean) -> Result<String> = { _, _, _ ->
        Result.failure(IllegalStateException("Save to Vault is not configured"))
    },
    /** Returns the active Vault scopes (1 Family, 2 Personal) already holding this attachment blob. */
    private val chatAttachmentVaultLookup: suspend (String) -> List<Int> = { emptyList() },
) {
    val enrollmentBridge: EnrollmentSessionBridge = EnrollmentSessionBridge()
    val fdRegistry: VaultFdRegistry = VaultFdRegistry()
    val thumbnailCache: com.svaka.messenger.vault.media.EncryptedThumbnailCache =
        com.svaka.messenger.vault.media.EncryptedThumbnailCache(context.applicationContext.cacheDir)

    fun hasOpenDatabase(): Boolean = dbProvider() != null

    fun initialRoute(): String = when {
        lockController.state.value == AppLockState.STRICT_LOCKED || lockController.state.value == AppLockState.STARTUP_LOCKED -> NavRoutes.UNLOCK
        !isFamilyInitialized() -> NavRoutes.ONBOARDING
        else -> NavRoutes.CHATS
    }

    fun onStartup() {
        // Synchronize initial route with family existence + lock state.
    }

    fun onboardingVm(): OnboardingViewModel = OnboardingViewModel(genesisCreator)

    fun unlockVm(): UnlockViewModel = UnlockViewModel(lockController, biometricUnlocker, passphraseUnlocker)

    fun chatsVm(): ChatsViewModel = ChatsViewModel(
        loadSummaries = {
            val db = dbProvider()
            if (db == null) {
                emptyList()
            } else {
                runCatching { familyConversationEnsurer() }
                runCatching { queryConversations(db) }.getOrDefault(emptyList())
            }
        },
        searchMessages = chatSearchBackend,
        syncAction = chatSyncAction,
    )

    private fun queryConversations(db: SvakaDatabase): List<com.svaka.messenger.ui.viewmodel.ChatSummaryRow> {
        val raw = db.openHelper.readableDatabase.query("SELECT conversation_id, kind, read_receipts_enabled FROM conversations LIMIT 200")
        val out = ArrayList<com.svaka.messenger.ui.viewmodel.ChatSummaryRow>()
        raw.use { c ->
            while (c.moveToNext()) {
                val cid = c.getBlob(0)
                val kind = c.getInt(1)
                val hexId = cid.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                val lastMsg = db.messagingDao().messagesPage(cid, 1, 0).firstOrNull()
                out.add(
                    com.svaka.messenger.ui.viewmodel.ChatSummaryRow(
                        conversationIdHex = hexId,
                        title = when (kind) {
                            1 -> "Family group"
                            2 -> "1:1 conversation"
                            else -> "Self-sync"
                        },
                        subtitle = lastMsg?.textBody?.take(80) ?: "Encrypted conversation",
                        unreadCount = 0,
                        kind = kind,
                    ),
                )
            }
        }
        return out
    }

    fun inviteVm(): InviteViewModel = InviteViewModel(
        monotonicMs = { SystemClock.elapsedRealtime() },
        burnInviteInDb = inviteBurner,
        issueInviteAction = inviteIssuer,
        commitEnrollmentAction = enrollmentCommitter,
    )

    fun vaultVm(): VaultViewModel = VaultViewModel(
        vaultDao = dbProvider()?.vaultDao(),
        lockStateFlow = lockController.state,
        localMemberId = runCatching { localMemberId() }.getOrNull(),
        importSafFile = vaultImporter,
        vaultDaoProvider = { dbProvider()?.vaultDao() },
    )

    fun familyVm(): FamilyViewModel = FamilyViewModel(
        rosterDao = dbProvider()?.rosterDao(),
        localMemberId = localMemberId(),
        rosterStateProvider = memberRosterProvider,
        localDeviceSigner = localDeviceSigner,
        localAdminDeviceId = localDeviceId(),
        callControllerProvider = callControllerProvider,
        deviceRemovalHandler = { target ->
            runCatching { liveSessionProvider()?.removeDeviceFromGroups(target) }
            lanSessionCloser(target)
        },
    )

    private val sharedSettingsVm = SettingsViewModel(
        initialLockMode = lockController.modeState.value,
        persist = settingsPersist,
        initialState = initialSettings,
    )

    fun settingsVm(): SettingsViewModel = sharedSettingsVm

    fun securityCenterVmOrNull(): SecurityCenterViewModel? {
        val dao = dbProvider()?.rosterDao() ?: return null
        return SecurityCenterViewModel(dao, postureProvider = postureLinesProvider)
    }

    fun securityCenterVm(): SecurityCenterViewModel = SecurityCenterViewModel(
        rosterDao = dbProvider()?.rosterDao() ?: throw IllegalStateException("Database locked — unlock to view audit log"),
        postureProvider = postureLinesProvider,
    )

    fun conversationVm(conversationIdHex: String): ConversationViewModel? {
        val db = dbProvider() ?: return null
        val cid = hexToBytes(conversationIdHex) ?: return null
        val mlsDao = db.mlsDao()
        return ConversationViewModel(
            conversationId = cid,
            conversationTitle = "Chat",
            messagingDao = db.messagingDao(),
            backend = conversationBackend,
            readReceiptsInitially = sharedSettingsVm.uiState.value.readReceiptsDefault,
            invalidationTracker = db.invalidationTracker,
            titleLoader = {
                when (mlsDao.conversation(cid)?.kind) {
                    1 -> "Family chat"
                    2 -> "Direct chat"
                    3 -> "My devices"
                    else -> "Chat"
                }
            },
            kindLoader = { mlsDao.conversation(cid)?.kind },
            savedVaultScopeForBlob = { blobId ->
                runCatching { db.vaultDao().activeManifestScopeForBlob(blobId) }.getOrNull()
            },
        )
    }

    fun startJoinerBootstrapFromQr(exactQrBytes: ByteArray, invite: QrInvite) {
        joinerBootstrapStarter(exactQrBytes, invite)
    }

    suspend fun importAttachmentFromUri(conversationIdHex: String, uri: Uri): Result<Unit> {
        val convId = hexToBytes(conversationIdHex)
            ?: return Result.failure(IllegalArgumentException("bad conversation id"))
        return importAttachmentAction(convId, uri)
    }

    suspend fun importVoiceNoteFile(conversationIdHex: String, file: java.io.File, durationMs: Long): Result<Unit> {
        val convId = hexToBytes(conversationIdHex)
            ?: return Result.failure(IllegalArgumentException("bad conversation id"))
        return importVoiceAction(convId, file, durationMs)
    }

    fun callVm(conversationIdHex: String): com.svaka.messenger.ui.viewmodel.CallViewModel {
        val cid = hexToBytes(conversationIdHex) ?: ByteArray(16)
        return com.svaka.messenger.ui.viewmodel.CallViewModel(
            controller = callControllerProvider(),
            conversationId = cid,
            peersProvider = {
                val local = localDeviceId()
                memberRosterProvider().activeDevices()
                    .filter { !it.deviceId.contentEquals(local) }
                    .map { d ->
                        val hexId = d.deviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                        com.svaka.messenger.ui.viewmodel.CallPeerRef(
                            deviceIdHex = hexId,
                            label = "Device ${hexId.take(8)}…",
                        )
                    }
            },
        )
    }

    fun repositoryOrNull(): RosterRepository? = dbProvider()?.let { RosterRepository(it) }

    fun databaseOrNull(): SvakaDatabase? = dbProvider()

    fun openPlaintextForBlob(blobId: String): InputStream? = vaultPlaintextOpener(blobId)

    /** Opt-in history backfill (biometric approval enforced by caller): returns envelopes sent. */
    fun backfillHistory(conversationIdHex: String): Int {
        if (lockController.state.value != AppLockState.FULLY_UNLOCKED) return 0
        val cid = hexToBytes(conversationIdHex) ?: return 0
        return runCatching { historyBackfillHandler(cid) }.getOrDefault(0)
    }

    /** Resolves a vault manifest version id (hex) to its blob id, for viewer/export routing. */
    fun blobIdForVersionHex(versionIdHex: String): String? {
        val db = databaseOrNull() ?: return null
        val vid = hexToBytes(versionIdHex) ?: return null
        return runCatching { db.vaultDao().manifest(vid)?.blobId }.getOrNull()
    }

    fun localGenesisHash(): ByteArray? =
        if (isFamilyInitialized()) databaseOrNull()?.rosterDao()?.familyMeta()?.genesisHash else null

    /** MLS conversation kind (1 Family, 2 Direct, 3 Self-sync) for audience-expansion checks. */
    fun conversationKindHex(conversationIdHex: String): Int? {
        val db = databaseOrNull() ?: return null
        val cid = hexToBytes(conversationIdHex) ?: return null
        return runCatching { db.mlsDao().conversation(cid)?.kind }.getOrNull()
    }

    /** Saves a chat attachment into Family or Personal Vault by linking its existing blob (FF-11). */
    suspend fun saveChatAttachmentToVault(blobId: String, scopeType: Int, overwrite: Boolean = false): Result<String> =
        chatAttachmentSaver(blobId, scopeType, overwrite)

    /** Active Vault scopes already containing this attachment (matched by blob id / ciphertext checksum). */
    suspend fun vaultScopesForAttachment(blobId: String): List<Int> = chatAttachmentVaultLookup(blobId)

    /**
     * SAF single-file vault export: decrypts the blob stream to a user-picked destination.
     * Caller UI must warn that exported plaintext leaves vault protection (done in VaultItemScreen).
     */
    suspend fun exportVaultVersionToUri(uri: Uri, versionIdHex: String): Result<Long> =
        withContext(Dispatchers.IO) {
            runCatching {
                if (lockController.state.value != AppLockState.FULLY_UNLOCKED) {
                    throw IllegalStateException("Vault locked — unlock to export files")
                }
                val blobId = blobIdForVersionHex(versionIdHex)
                    ?: throw IllegalArgumentException("Unknown vault version")
                val input = openPlaintextForBlob(blobId)
                    ?: throw IllegalStateException("Vault locked or blob unavailable")
                val out = context.contentResolver.openOutputStream(uri, "wt")
                    ?: throw IllegalStateException("Could not open export destination")
                var written = 0L
                input.use { ins ->
                    out.use { o ->
                        val buf = ByteArray(64 * 1024)
                        while (true) {
                            val n = ins.read(buf)
                            if (n < 0) break
                            o.write(buf, 0, n)
                            written += n
                        }
                    }
                }
                written
            }
        }

    /** Writes an encrypted `.svbackup` (Argon2id + StreamingAead) to a user-picked SAF destination. */
    suspend fun createBackupToUri(uri: Uri, passphrase: ByteArray): Result<Long> {
        val out = context.contentResolver.openOutputStream(uri, "wt")
            ?: return Result.failure(IllegalStateException("Could not open backup destination"))
        return out.use { backupCreator(it, passphrase) }
    }

    /** Exports the Family Recovery Kit (`.svkrec`, passphrase-sealed) to a SAF destination. */
    suspend fun exportRecoveryKitToUri(uri: Uri, passphrase: ByteArray): Result<Long> {
        val out = context.contentResolver.openOutputStream(uri, "wt")
            ?: return Result.failure(IllegalStateException("Could not open recovery kit destination"))
        return out.use { recoveryKitExporter(it, passphrase) }
    }

    /** Restores from a user-picked `.svbackup`; staging-authenticated (see BackupService). */
    suspend fun restoreBackupFromUri(uri: Uri, passphrase: ByteArray): Result<Long> {
        val input = context.contentResolver.openInputStream(uri)
            ?: return Result.failure(IllegalStateException("Could not open backup file"))
        return input.use { backupRestorer(it, passphrase) }
    }

    /** Computes the formatted SHA-256 Member Safety Number(s) for [conversationIdHex]. */
    fun groupSafetyDisplay(conversationIdHex: String): String {
        val cid = hexToBytes(conversationIdHex) ?: return "Invalid conversation ID"
        val db = dbProvider() ?: return "Database locked — unlock to verify safety numbers"
        return runCatching {
            val conv = db.mlsDao().conversation(cid) ?: return "Conversation not found"
            val roster = memberRosterProvider()
            val localMember = localMemberId()
            val targetMembers: List<ByteArray> = when (ConversationType.fromWire(conv.kind)) {
                ConversationType.DIRECT -> {
                    val a = conv.memberA
                    val b = conv.memberB
                    val peer = when {
                        a != null && !MessageDigest.isEqual(a, localMember) -> a
                        b != null && !MessageDigest.isEqual(b, localMember) -> b
                        else -> a ?: b
                    }
                    listOfNotNull(peer)
                }
                ConversationType.SELF_SYNC -> listOf(conv.selfSyncOwner ?: localMember)
                ConversationType.FAMILY -> {
                    val active = db.rosterDao().members()
                        .filter { it.status == 1 }
                        .map { it.memberId }
                    val peers = active.filterNot { MessageDigest.isEqual(it, localMember) }
                    if (peers.isNotEmpty()) peers else active.ifEmpty { listOf(localMember) }
                }
            }
            if (targetMembers.isEmpty()) return "No active family members yet"
            val lines = ArrayList<String>()
            for (memberId in targetMembers) {
                val activePubs = roster.activeDevicesOf(memberId).map { it.keystorePubSec1 }
                val memberName = runCatching { db.rosterDao().member(memberId)?.displayName }.getOrNull()
                    ?: memberId.joinToString("") { "%02x".format(it.toInt() and 0xff) }.take(8)
                if (activePubs.isEmpty()) {
                    lines += "$memberName: No active devices"
                    continue
                }
                val number = SafetyNumbers.memberSafetyNumber(memberId, activePubs)
                val formatted = SafetyNumbers.formatSafetyNumber(number)
                val verifiedHashes = runCatching {
                    db.rosterDao().safetyVerifications(memberId).map { it.pubkeysSetHash }
                }.getOrDefault(emptyList())
                val status = when (SafetyBannerPolicy.evaluate(memberId, activePubs, verifiedHashes)) {
                    SafetyBannerState.VERIFIED -> "VERIFIED"
                    SafetyBannerState.UNVERIFIED_NEW_KEYS -> "UNVERIFIED"
                    SafetyBannerState.KEY_CHANGED -> "KEY CHANGED"
                }
                lines += "$memberName [$status]:\n$formatted"
            }
            lines.joinToString("\n\n")
        }.getOrElse { "Safety number unavailable: ${it.message?.take(80) ?: it.javaClass.simpleName}" }
    }

    /** Exports queued/cached E2EE sync frames to a `.svsync` USB bundle via SAF. */
    suspend fun exportUsbSyncToUri(uri: Uri): Result<Long> = usbSyncExporter(uri)

    /** Imports E2EE sync frames from a `.svsync` USB bundle via SAF. */
    suspend fun importUsbSyncFromUri(uri: Uri): Result<Int> = usbSyncImporter(uri)

    /** Opens an in-RAM memfd-backed PDF viewer session registered for instant close on lock. */
    fun openPdfViewer(blobId: String): PdfViewerSession? {
        if (lockController.state.value != AppLockState.FULLY_UNLOCKED) return null
        return runCatching {
            PdfViewerSession.openFromEncrypted(
                openPlaintext = {
                    openPlaintextForBlob(blobId)
                        ?: throw IllegalStateException("Vault locked or blob unavailable")
                },
                registry = fdRegistry,
            )
        }.getOrNull()
    }

    /** Validates/imports a `SVAKA-KIT1:` Recovery Kit code (pre-genesis check or post-join admin succession). */
    suspend fun importRecoveryKitCode(kitCode: String, passphrase: ByteArray): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val kitBytes = RecoveryKitManager().decodeRecoveryCode(kitCode)
                recoveryKitImporter(kitBytes, passphrase).getOrThrow()
            }
        }

    /** Validates/imports a `.svkrec` Recovery Kit file via SAF (pre-genesis check or post-join admin succession). */
    suspend fun importRecoveryKitFromUri(uri: Uri, passphrase: ByteArray): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val kitBytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Could not open Recovery Kit file")
                recoveryKitImporter(kitBytes, passphrase).getOrThrow()
            }
        }

    fun postureLines(): List<String> = postureLinesProvider() + listOf(
        "Open files: ${fdRegistry.openCount()}",
        "Protection: ${runCatching { "ready" }.getOrDefault("not available")}",
    )

    companion object {
        fun hexToBytes(s: String): ByteArray? {
            if (s.length % 2 != 0 || s.length > 128) return null
            return try {
                ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
            } catch (_: Exception) {
                null
            }
        }

        /**
         * Production composition root: Keystore-wrapped SQLCipher DB key, StrongBox/TEE device root
         * signing via [DeviceRootKeyManager], real SQLCipher database once unlocked.
         * Holds `applicationContext` only (never an Activity context).
         */
        @SuppressLint("StaticFieldLeak")
        @Volatile
        private var instance: AppServices? = null

        fun get(context: Context): AppServices = instance ?: synchronized(this) {
            instance ?: buildLive(context.applicationContext).also { instance = it }
        }

        private fun buildLive(app: Context): AppServices {
            val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            val strictStaging = StrictStagingStore(File(app.filesDir, "strict_staging"))
            var openDb: SvakaDatabase? = null
            val dbLock = Any()
            val dbWrapper = KeystoreDbKeyWrapper(app.filesDir)

            val lcHolder = java.util.concurrent.atomic.AtomicReference<com.svaka.messenger.security.lock.LockController?>(null)

            fun ensureDbOpen(): SvakaDatabase = synchronized(dbLock) {
                val lockState = lcHolder.get()?.state?.value
                if (lockState == AppLockState.STRICT_LOCKED || lockState == AppLockState.STARTUP_LOCKED) {
                    throw IllegalStateException("database locked")
                }
                openDb?.let { return it }
                val rawKey = dbWrapper.getOrCreateRawKey()
                try {
                    val db = SvakaDatabaseFactory.openEncrypted(app, rawKey)
                    openDb = db
                    return db
                } finally {
                    rawKey.fill(0)
                }
            }

            val stagedEnrollments = java.util.concurrent.ConcurrentHashMap<List<Byte>, com.svaka.messenger.roster.EnrollmentCommitInput>()
            var rootManager: DeviceRootKeyManager? = null

            fun rootKm(): DeviceRootKeyManager = rootManager ?: DeviceRootKeyManager.create(app).also { rootManager = it }
            val rootAlias = "svaka.device.root"
            val legacyJoinAlias = "svaka.joiner.root"

            fun activeRootAlias(km: DeviceRootKeyManager): String = when {
                km.containsAlias(rootAlias) -> rootAlias
                km.containsAlias(legacyJoinAlias) -> legacyJoinAlias
                else -> rootAlias
            }

            val prefs = app.getSharedPreferences("svaka_lock_meta", Context.MODE_PRIVATE)
            val initialSettings = loadSettingsFromPrefs(prefs)
            val cachedDeviceIdRef = java.util.concurrent.atomic.AtomicReference<ByteArray?>(
                prefs.getString("local_device_id_hex", null)
                    ?.let { hexToBytes(it) }
                    ?.takeIf { it.size == 32 && it.any { b -> b != 0.toByte() } },
            )

            fun resolveLocalDeviceIdOnIo(): ByteArray {
                cachedDeviceIdRef.get()?.let { return it.copyOf() }
                val km = rootKm()
                val alias = activeRootAlias(km)
                val resolved = runCatching { P256.deviceId(rootPublicSec1(km, alias)) }.getOrNull()
                    ?.takeIf { it.size == 32 && it.any { b -> b != 0.toByte() } }
                if (resolved != null) {
                    cachedDeviceIdRef.set(resolved.copyOf())
                    prefs.edit().putString(
                        "local_device_id_hex",
                        resolved.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                    ).apply()
                    return resolved
                }
                return ByteArray(32)
            }

            val liveMediaRegistry = VaultDataSourceRegistry { lcHolder.get()?.state?.value == com.svaka.messenger.security.lock.AppLockState.FULLY_UNLOCKED }
            lateinit var services: AppServices
            lateinit var liveSession: LiveMlsSessionManager
            lateinit var callController: com.svaka.messenger.calls.CallController
            var lanSyncAttempt: (suspend () -> Boolean)? = null

            val vaultSessionLock = Any()
            var liveVaultSession: com.svaka.messenger.vault.crypto.UnlockedVaultSession? = null
            var ramSealKeyBytes: ByteArray? = null
            var ramSealedKeyset: Pair<ByteArray, ByteArray>? = null
            var biometricInvalidatedFlag = false
            var thumbnailCacheClear: (() -> Unit)? = null

            val mlsNative = SvakaMlsEngine()
            var mlsHandle: MlsClientHandle? = null

            fun clearRamVaultSession() {
                synchronized(vaultSessionLock) {
                    liveVaultSession?.close()
                    liveVaultSession = null
                    ramSealKeyBytes?.fill(0)
                    ramSealKeyBytes = null
                    ramSealedKeyset = null
                }
            }

            fun openRamVaultSession(privateBytes: ByteArray) {
                val handle = CleartextKeysetHandle.parseFrom(privateBytes)
                val pubFile = File(app.filesDir, "vault_envelope_public.tink")
                if (!pubFile.isFile) {
                    val pubBytes = ByteArrayOutputStream().also { baos ->
                        CleartextKeysetHandle.write(handle.publicKeysetHandle, BinaryKeysetWriter.withOutputStream(baos))
                    }.toByteArray()
                    val tmp = File(app.filesDir, ".vault_envelope_public.tink.tmp")
                    tmp.writeBytes(pubBytes)
                    if (!tmp.renameTo(pubFile)) {
                        tmp.delete()
                        pubFile.writeBytes(pubBytes)
                    }
                }
                val ramKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
                val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(ramKey, "AES"), GCMParameterSpec(128, iv))
                }
                val ct = cipher.doFinal(privateBytes)
                val session = com.svaka.messenger.vault.crypto.UnlockedVaultSession(VaultCrypto.hybridDecrypt(handle))
                synchronized(vaultSessionLock) {
                    liveVaultSession?.close()
                    liveVaultSession = session
                    ramSealKeyBytes?.fill(0)
                    ramSealKeyBytes = ramKey
                    ramSealedKeyset = iv to ct
                }
            }

            fun unwrapRamKeysetOrNull(): ByteArray? = synchronized(vaultSessionLock) {
                val key = ramSealKeyBytes ?: return null
                val (iv, ct) = ramSealedKeyset ?: return null
                val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
                }
                cipher.doFinal(ct)
            }

            val mlsStateLock = Any()
            val mlsStateFile = File(app.filesDir, "mls_client_state.wrapped")
            val mlsStateAlias = "svaka.mls.state.wrap"

            fun mlsStateKey(): SecretKey {
                val ks = KeyStore.getInstance(KeystoreWrappedBytesStore.ANDROID_KEYSTORE).apply { load(null) }
                (ks.getKey(mlsStateAlias, null) as? SecretKey)?.let { return it }
                val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KeystoreWrappedBytesStore.ANDROID_KEYSTORE)
                gen.init(
                    KeyGenParameterSpec.Builder(mlsStateAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setKeySize(256)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setUserAuthenticationRequired(false)
                        .setRandomizedEncryptionRequired(true)
                        .build(),
                )
                return gen.generateKey()
            }

            fun saveMlsStateBytes(bytes: ByteArray) {
                if (bytes.isEmpty() || bytes.size > SvakaMlsEngine.MAX_STATE_BYTES) return
                synchronized(mlsStateLock) {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, mlsStateKey())
                    val ct = cipher.doFinal(bytes)
                    val tmp = File(app.filesDir, ".mls_client_state.wrapped.tmp")
                    tmp.writeBytes(byteArrayOf(cipher.iv.size.toByte()) + cipher.iv + ct)
                    if (!tmp.renameTo(mlsStateFile)) {
                        tmp.delete()
                        throw IllegalStateException("failed to persist MLS state atomically")
                    }
                }
            }

            fun loadMlsStateBytes(): ByteArray? = synchronized(mlsStateLock) {
                if (!mlsStateFile.isFile) return null
                val raw = mlsStateFile.readBytes()
                if (raw.size < 1 + 12 + 17) return null
                val ivLen = raw[0].toInt() and 0xff
                if (ivLen != 12 || raw.size < 1 + ivLen + 17) return null
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, mlsStateKey(), GCMParameterSpec(128, raw.copyOfRange(1, 1 + ivLen)))
                cipher.doFinal(raw.copyOfRange(1 + ivLen, raw.size))
            }

            fun persistMlsClientState(engine: SvakaMlsEngine, handle: MlsClientHandle) {
                runCatching {
                    val exported = engine.exportState(handle).getOrNull() ?: return@runCatching
                    try {
                        saveMlsStateBytes(exported)
                    } finally {
                        exported.fill(0)
                    }
                }
            }

            val lanSyncServiceRef = java.util.concurrent.atomic.AtomicReference<com.svaka.messenger.messaging.LanSyncService?>(null)
            val cachedTransportSeedRef = java.util.concurrent.atomic.AtomicReference<ByteArray?>(null)
            val effects = object : LockSideEffects {
                override fun wipeRamKeysAndCloseViewers() {
                    VoiceNoteRecorder.cancelAllAndSweep(app.cacheDir)
                    runCatching { services.fdRegistry.closeAll() }
                    clearRamVaultSession()
                    liveMediaRegistry.closeAllOnLock()
                    thumbnailCacheClear?.invoke()
                    runCatching { liveSession.closeSession() }
                    runCatching { callController.hangup() }
                    runCatching { lanSyncServiceRef.getAndSet(null)?.stopServer() }
                    cachedTransportSeedRef.getAndSet(null)?.fill(0)
                    mlsHandle = null
                }

                override fun closeDatabaseAndRustCaches() {
                    runCatching { liveSession.closeSession() }
                    mlsHandle = null
                    synchronized(dbLock) {
                        runCatching { openDb?.close() }
                        openDb = null
                    }
                }

                override fun openDatabaseAndImportStaging() {
                    val db = runCatching { ensureDbOpen() }.getOrNull() ?: return
                    val roster = buildRosterStateFromDb(db)
                    val intake = PushIntakeCoordinator(
                        store = com.svaka.messenger.push.KeystorePushKeyStore(app),
                        database = db,
                        isActiveRosterDevice = { id -> runCatching { roster.isActiveDevice(id) }.getOrDefault(false) },
                        originTransportPubKey = { id ->
                            runCatching { db.rosterDao().device(id)?.transportPubkey }.getOrNull()
                        },
                        rateLimiter = com.svaka.messenger.push.PushWakeRateLimiter(maxWakesPerWindow = Int.MAX_VALUE),
                    )
                    var needsSync = false
                    strictStaging.importAndDelete { frame ->
                        val push = PushIntakeCoordinator.decodeStagedPush(frame)
                        if (push != null) {
                            when (val res = intake.handlePush(push.instance, push.content, push.connectorDecrypted)) {
                                is PushWakeResult.SyncWake -> needsSync = true
                                is PushWakeResult.CallRingWake -> {
                                    needsSync = true
                                    runCatching { callController.onPushCallWake(res.callSessionId, res.originDeviceId) }
                                }
                                else -> Unit
                            }
                            true
                        } else {
                            if (runCatching { liveSession.ingestRelayEnvelope(frame) }.getOrDefault(false)) {
                                needsSync = true
                            }
                            true
                        }
                    }
                    if (needsSync) {
                        appScope.launch { lanSyncAttempt?.invoke() }
                    }
                }

                override fun persistModeAndSchedule(mode: LockMode, state: AppLockState) {
                    if (state == AppLockState.FULLY_UNLOCKED) {
                        runCatching { services.fdRegistry.resetForUnlock() }
                    }
                    prefs.edit().putString("mode", mode.name).putString("state", state.name).apply()
                }
            }
            val initialState = runCatching { AppLockState.valueOf(prefs.getString("state", "VAULT_LOCKED")!!) }.getOrDefault(AppLockState.VAULT_LOCKED)
            val lc = LockController(
                initialMode = initialSettings.lockMode,
                autoLockTimeoutMs = initialSettings.autoLockTimeoutMs,
                lockOnBackground = initialSettings.lockOnBackground,
                monotonicClockMs = { SystemClock.elapsedRealtime() },
                effects = effects,
            )
            // Align initial state synchronously with persisted lock state.
            if (initialSettings.lockMode == LockMode.STRICT && lc.state.value != AppLockState.STRICT_LOCKED) {
                lc.panicLock()
            } else if (initialSettings.lockMode == LockMode.STANDARD && initialState == AppLockState.FULLY_UNLOCKED) {
                lc.unlockSucceeded(UnlockScope.VAULT_ONLY)
            }
            lcHolder.set(lc)

            val crlCache = com.svaka.messenger.security.attestation.CrlCache()
            val crlSnapshotFile = java.io.File(app.filesDir, "crl_snapshot.cbor")

            val biometricKeyManager by lazy { VaultBiometricKeyManager() }
            val sealedEnvelopeFile = File(app.filesDir, "vault_envelope_biometric.sealed")
            val publicEnvelopeFile = File(app.filesDir, "vault_envelope_public.tink")
            val legacyEnvelopeStore = KeystoreWrappedBytesStore(app.filesDir, "vault_envelope_private.wrapped", "svaka.vault.envelope.wrap")
            val recoveryAuthorityStore = KeystoreWrappedBytesStore(
                app.filesDir, "recovery_authority.wrapped", "svaka.recovery.authority.wrap",
            )

            @Suppress("DEPRECATION")
            fun loadPublicEnvelopeHandle(): KeysetHandle {
                if (publicEnvelopeFile.isFile) {
                    return CleartextKeysetHandle.parseFrom(publicEnvelopeFile.readBytes())
                }
                throw IllegalStateException("Vault envelope key not initialized — confirm with biometrics first")
            }

            // Passphrase-wrapped copy of the vault envelope private keyset (Argon2id KEK +
            // AES-GCM, canonical CBOR). The file holds ciphertext only; it is created at
            // genesis from the passphrase the founder typed on the onboarding screen.
            val recoveryEnvelopeFile = File(app.filesDir, "recovery_envelope.cbor")
            val recoveryWrapper = RecoveryPassphraseWrapper()

            fun storeRecoveryPassphrase(passphrase: ByteArray, explicitPrivateBytes: ByteArray? = null) {
                val serialized = explicitPrivateBytes?.copyOf() ?: unwrapRamKeysetOrNull()
                    ?: throw IllegalStateException("Biometric confirmation required to initialize vault envelope key")
                try {
                    val sealed = recoveryWrapper.seal(serialized, passphrase)
                    recoveryEnvelopeFile.writeBytes(recoveryWrapper.encode(sealed))
                } finally {
                    serialized.fill(0)
                }
            }

            fun verifyRecoveryPassphrase(passphrase: ByteArray): Result<Unit> = runCatching {
                require(recoveryEnvelopeFile.isFile) { "Recovery passphrase not set on this device" }
                val sealed = recoveryWrapper.decode(recoveryEnvelopeFile.readBytes())
                val opened = recoveryWrapper.open(sealed, passphrase)
                try {
                    // AEAD tag validity already proves the passphrase; opening the RAM session
                    // additionally proves the plaintext is a usable envelope key.
                    openRamVaultSession(opened)
                } finally {
                    opened.fill(0)
                }
                Unit
            }

            /** Opens a decrypted vault/chat blob stream via the RAM-only vault session (closed on lock). */
            fun openVaultBlob(blobId: String): InputStream {
                val db = ensureDbOpen()
                val sealed = db.vaultDao().sealedDek(blobId)
                    ?: throw IllegalStateException("No sealed DEK for blob")
                val session = synchronized(vaultSessionLock) { liveVaultSession }
                    ?: throw IllegalStateException("Vault locked — biometric unlock required")
                val dek = session.unwrapDek(blobId, sealed.sealedDek)
                try {
                    val streamingKey = AttachmentImportService.reconstructStreamingKey(dek)
                    return LocalBlobStore(java.io.File(app.filesDir, "blobs"), db).openDecrypted(blobId, streamingKey)
                } finally {
                    dek.fill(0)
                }
            }

            thumbnailCacheClear = { runCatching { services.thumbnailCache.clear() } }
            val transportStore = KeystoreWrappedBytesStore(app.filesDir, "transport_seed.wrapped", "svaka.transport.wrap")
            val transportSeedLock = Any()

            fun getOrInitTransportSeed(): ByteArray {
                cachedTransportSeedRef.get()?.let { return it }
                return synchronized(transportSeedLock) {
                    cachedTransportSeedRef.get()?.let { return@synchronized it }
                    val loaded = runCatching {
                        transportStore.load()
                            ?: Ed25519Transport.generate().privateSeed.also { transportStore.save(it) }
                    }.getOrElse {
                        Ed25519Transport.generate().privateSeed
                    }
                    cachedTransportSeedRef.set(loaded)
                    loaded
                }
            }
            var bootstrapAdvertiser: com.svaka.messenger.transport.NsdAdvertiser? = null
            val lastSentSettings = java.util.concurrent.atomic.AtomicReference<Map<String, String>>(emptyMap())
            val settingsVersionCounter = java.util.concurrent.atomic.AtomicLong(0)
            services = AppServices(
                context = app,
                lockController = lc,
                dbProvider = {
                    if (lc.state.value == AppLockState.STRICT_LOCKED || lc.state.value == AppLockState.STARTUP_LOCKED) {
                        null
                    } else {
                        runCatching { ensureDbOpen() }.getOrNull()
                    }
                },
                postureLinesProvider = {
                    listOf(
                        "Lock: ${if (lc.modeState.value.name == "STRICT") "Strict" else "Standard"}",
                        "Keys: protected by this phone's secure hardware",
                        "Encryption: messages and calls are end-to-end encrypted",
                    )
                },
                conversationBackend = object : ConversationBackend {
                    override suspend fun sendText(conversationId: ByteArray, text: String): Result<Unit> =
                        withContext(Dispatchers.IO) {
                            runCatching {
                                liveSession.sendText(conversationId, text)
                                Unit
                            }
                        }

                    override suspend fun syncNow(conversationId: ByteArray): Result<Unit> =
                        withContext(Dispatchers.IO) {
                            runCatching {
                                val synced = lanSyncAttempt?.invoke() ?: false
                                val due = runCatching {
                                    ensureDbOpen().messagingDao().dueOutbox(System.currentTimeMillis(), 1)
                                }.getOrDefault(emptyList())
                                if (synced || due.isEmpty()) {
                                    Unit
                                } else {
                                    throw IllegalStateException("No family peer reachable — queued item(s) retained")
                                }
                            }
                        }

                    override suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String): Result<Unit> {
                        val bytes = hexToBytes(msgIdHex) ?: return Result.failure(IllegalArgumentException("bad id"))
                        return withContext(Dispatchers.IO) {
                            runCatching { liveSession.deleteForMe(bytes) }
                        }
                    }

                    override suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String): Result<Unit> {
                        val bytes = hexToBytes(msgIdHex) ?: return Result.failure(IllegalArgumentException("bad id"))
                        return withContext(Dispatchers.IO) {
                            runCatching { liveSession.deleteForEveryone(conversationId, bytes) }
                        }
                    }

                    override suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean): Result<Unit> =
                        withContext(Dispatchers.IO) {
                            runCatching { liveSession.setReadReceipts(conversationId, enabled) }
                        }

                    override suspend fun acknowledgeSafety(conversationId: ByteArray): Result<Unit> =
                        withContext(Dispatchers.IO) {
                            runCatching { liveSession.acknowledgeSafety(conversationId) }
                        }
                },
                importAttachmentAction = { convId, uri ->
                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != com.svaka.messenger.security.lock.AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock with biometrics to import files")
                            }
                            var size = -1L
                            var displayName = "attachment"
                            app.contentResolver.query(
                                uri,
                                arrayOf(android.provider.OpenableColumns.DISPLAY_NAME, android.provider.OpenableColumns.SIZE),
                                null, null, null,
                            )?.use { c ->
                                if (c.moveToFirst()) {
                                    displayName = c.getString(0) ?: displayName
                                    size = c.getLong(1)
                                }
                            }
                            if (size <= 0) throw IllegalStateException("Could not determine picked file size")
                            val mime = app.contentResolver.getType(uri) ?: "application/octet-stream"
                            val groupId = liveSession.ensureGroupForConversation(convId)
                            val svc = AttachmentImportService(
                                store = LocalBlobStore(java.io.File(app.filesDir, "blobs"), ensureDbOpen()),
                                database = ensureDbOpen(),
                                localDeviceId = resolveLocalDeviceIdOnIo(),
                                localPublicEncryptProvider = {
                                    VaultCrypto.hybridEncrypt(loadPublicEnvelopeHandle())
                                },
                            )
                            app.contentResolver.openInputStream(uri)?.use { input ->
                                val imported = svc.importStream(
                                    source = input,
                                    plainSizeBytes = size,
                                    mimeType = mime,
                                    filename = displayName.take(256),
                                    ownerId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                                )
                                svc.sendViaCoordinator(
                                    coordinator = liveSession.coordinator(),
                                    senderMemberId = services.localMemberId(),
                                    groupId = groupId,
                                    conversationId = convId,
                                    imported = imported,
                                )
                                Unit
                            } ?: throw IllegalStateException("Could not open picked file")
                        }
                    }
                },
                importVoiceAction = { convId, file, durationMs ->
                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != com.svaka.messenger.security.lock.AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock with biometrics to send voice notes")
                            }
                            val groupId = liveSession.ensureGroupForConversation(convId)
                            val svc = AttachmentImportService(
                                store = LocalBlobStore(java.io.File(app.filesDir, "blobs"), ensureDbOpen()),
                                database = ensureDbOpen(),
                                localDeviceId = resolveLocalDeviceIdOnIo(),
                                localPublicEncryptProvider = {
                                    VaultCrypto.hybridEncrypt(loadPublicEnvelopeHandle())
                                },
                            )
                            val imported = svc.importFile(
                                file = file,
                                mimeType = com.svaka.messenger.vault.media.VoiceNoteMime.MP4_AAC,
                                filename = "voice-note.m4a",
                                ownerId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                            )
                            svc.sendVoiceNoteViaCoordinator(
                                coordinator = liveSession.coordinator(),
                                senderMemberId = services.localMemberId(),
                                groupId = groupId,
                                conversationId = convId,
                                imported = imported,
                                durationMs = durationMs,
                            )
                            Unit
                        }.also {
                            runCatching { file.delete() }
                        }
                    }
                },
                familyConversationEnsurer = {
                    runCatching { liveSession.ensureFamilyConversation() }
                },
                inviteIssuer = { mode, target, role ->
                    runCatching {
                        val db = ensureDbOpen()
                        val km = rootKm()
                        val alias = activeRootAlias(km)
                        val kmPub = rootPublicSec1(km, alias)
                        val deviceId = P256.deviceId(kmPub)
                        val tlsKp = P256.generateKeyPair()
                        val tlsCert = com.svaka.messenger.transport.SelfSignedTlsCertificate.create(tlsKp, "svaka-bootstrap", validityDays = 1)
                        val nowSec = System.currentTimeMillis() / 1000L
                        val meta = db.rosterDao().familyMeta() ?: throw IllegalStateException("Family genesis not initialized")
                        val localRole = db.rosterDao().member(services.localMemberId())?.role ?: MemberRole.MEMBER.wire
                        require(localRole in listOf(MemberRole.FOUNDING_ADMIN.wire, MemberRole.CO_ADMIN.wire)) {
                            "admin role required to issue invites"
                        }
                        val freePort = java.net.ServerSocket(0).use { it.localPort }.let { p -> if (p in 1024..65535) p else 38555 }
                        val adminCompressed = P256.parseUncompressed(kmPub).compressed
                        val hostHint = firstSiteLocalIpv4()
                        val inv = QrInvite.create(
                            mode = mode, familyGenesisHash = meta.genesisHash,
                            inviteId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                            inviteSecret = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) },
                            targetMemberId = target, role = role,
                            adminDeviceId = deviceId, adminPublicKeySec1 = adminCompressed,
                            bootstrapTlsPubKeySec1 = P256.encode(tlsKp.public).compressed,
                            bootstrapHostHint = hostHint, bootstrapPort = freePort,
                            issuedAtUnixSec = nowSec, expiryUnixSec = nowSec + 300,
                        ) { bytes -> km.signP1363LowS(alias, bytes) }
                        db.inviteDao().insertInvite(
                            com.svaka.messenger.data.db.InviteNonceEntity(
                                inviteId = inv.inviteId, state = InviteState.ACTIVE.wire, mode = inv.mode.wire,
                                targetMemberId = inv.targetMemberId, role = inv.role.wire, expiryUnixSec = inv.expiryUnixSec,
                                secretEnc = inv.inviteSecret.copyOf(), bootstrapPrivKeyPkcs8Enc = tlsKp.private.encoded,
                                createdAtMs = System.currentTimeMillis(),
                            ),
                        )
                        val server = BootstrapServerSession(
                            qrInvite = inv, exactQrBytes = inv.encode(), tlsKeyPair = tlsKp, tlsCert = tlsCert,
                            wordList = com.svaka.messenger.enrollment.SasDerivation.loadFromAssets(app),
                            nowUnixSec = { System.currentTimeMillis() / 1000L },
                            isInviteActive = { id -> db.inviteDao().invite(id)?.state == InviteState.ACTIVE.wire },
                            bindJoinerKey = { id, pub -> db.inviteDao().bindInviteJoiner(id, pub) == 1 },
                            verifyAttestation = { chain, expectedPubSec1, challenge ->
                                runCatching {
                                    val roots = com.svaka.messenger.security.attestation.TrustAnchorStore.loadFromAssets(app)
                                    val policy = com.svaka.messenger.security.attestation.AttestationPolicy(trustedRootsDer = roots)
                                    val verifier = com.svaka.messenger.security.attestation.AttestationVerifier(
                                        crlProvider = crlCache,
                                    )
                                    val res = verifier.verify(chain, challenge, System.currentTimeMillis(), policy)
                                    val expectedFingerprint = MessageDigest.getInstance("SHA-256").digest(expectedPubSec1)
                                    if (!MessageDigest.isEqual(res.leafPublicKeySha256, expectedFingerprint)) {
                                        throw IllegalStateException("attestation leaf public key does not match joiner key")
                                    }
                                    when (res.securityLevel) {
                                        com.svaka.messenger.security.attestation.AttestationSecurityLevel.STRONGBOX -> 2
                                        com.svaka.messenger.security.attestation.AttestationSecurityLevel.TEE -> 1
                                        else -> 0
                                    }
                                }.getOrDefault(0)
                            },
                            onNonceBurned = { id, st, _ ->
                                db.inviteDao().transitionInvite(id, st.wire, System.currentTimeMillis())
                            },
                            commitEnrollment = { sess ->
                                runCatching {
                                    val hello = sess.hello
                                    val ev = sess.evidence ?: throw IllegalStateException("missing joiner evidence")
                                    val tuple = JoinerNetworkTuple.decode(ev.pushTupleBytes)
                                    val targetMember = if (mode == InviteMode.ADD_DEVICE_FOR_MEMBER) {
                                        target ?: throw IllegalStateException("missing target member")
                                    } else {
                                        ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
                                    }
                                    val memberRow = if (mode == InviteMode.NEW_MEMBER) {
                                        MemberEntity(targetMember, role.wire, 1, tuple.displayName, null, ev.attestationChainDer.first())
                                    } else {
                                        null
                                    }
                                    val devRow = DeviceEntity(
                                        deviceId = P256.deviceId(hello.joinerKeystorePubSec1),
                                        memberId = targetMember, keystorePubkeySec1 = hello.joinerKeystorePubSec1,
                                        transportPubkey = tuple.transportPubKey32, transportKeyCert = ev.attestationChainDer.first(),
                                        securityLevel = if (sess.attestationSecurityLevel > 0) sess.attestationSecurityLevel else 1,
                                        bootState = 0, attestedAtMs = System.currentTimeMillis(), crlCheckedAtMs = System.currentTimeMillis(),
                                        status = 1,
                                    )
                                    val pushRow = if (tuple.pushEndpointUrl.isNotBlank()) {
                                        com.svaka.messenger.data.db.PushTargetEntity(
                                            devRow.deviceId, tuple.pushEndpointUrl, tuple.p256dhPub, tuple.authSecret, null, System.currentTimeMillis(),
                                        )
                                    } else {
                                        null
                                    }
                                    val audit = SecurityAuditRecord.create(
                                        eventId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                                        occurredAtMs = System.currentTimeMillis(), type = SecurityEventType.DEVICE_ADDED,
                                        actorDeviceId = deviceId, subjectId = devRow.deviceId,
                                    ) { m -> km.signP1363LowS(rootAlias, m) }
                                    RosterRepository(db).commitVerifiedEnrollment(
                                        EnrollmentCommitInput(
                                            inviteId = inv.inviteId, member = memberRow, device = devRow,
                                            pushTarget = pushRow, auditEvent = audit,
                                        ),
                                        nowUnixSec = System.currentTimeMillis() / 1000L,
                                        nowMs = System.currentTimeMillis(),
                                    )
                                    // Pool the joiner's device-signed KeyPackages for sequencer
                                    // Add/Welcome (single-use; consumed by LiveMlsSessionManager).
                                    val poolNowSec = System.currentTimeMillis() / 1000L
                                    val batchId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
                                    for (wrapperBytes in tuple.keyPackagesTls) {
                                        runCatching {
                                            val wrapper = com.svaka.messenger.roster.SignedKeyPackage.decodeAndVerify(wrapperBytes)
                                            if (wrapper.deviceId.contentEquals(devRow.deviceId)) {
                                                db.keyPackageDao().insertKeyPackagesIgnored(
                                                    listOf(
                                                        com.svaka.messenger.data.db.AvailableKeyPackageEntity(
                                                            keyPackageHash = wrapper.keyPackageHash(),
                                                            targetDeviceId = devRow.deviceId.copyOf(),
                                                            memberId = targetMember.copyOf(),
                                                            wrapperBytes = wrapperBytes.copyOf(),
                                                            expiresAtSec = poolNowSec + 14L * 86_400L,
                                                            batchId = batchId.copyOf(),
                                                        ),
                                                    ),
                                                )
                                            }
                                        }
                                    }
                                    // Sequencer Add now (if this device is family sequencer):
                                    // persists COMMIT/WELCOME artifacts to the outbox.
                                    runCatching { liveSession.ensureFamilyConversation() }
                                }
                            },
                            bindHost = "0.0.0.0",
                        )
                        val actualPort = server.startListening(freePort)
                        if (actualPort != inv.bootstrapPort) throw IllegalStateException("listener port mismatch")
                        services.enrollmentBridge.attachAdmin(server)
                        // Advertise this bootstrap listener on the LAN (_svaka._tcp) so a
                        // joiner without a QR host hint can discover it; unregistered on burn.
                        bootstrapAdvertiser = com.svaka.messenger.transport.NsdAdvertiser(app).also { adv ->
                            runCatching {
                                adv.register(
                                    com.svaka.messenger.transport.SvakaNsd.serviceNameFor(deviceId),
                                    actualPort,
                                )
                            }
                        }
                        inv
                    }
                },
                inviteBurner = { inviteId, state ->
                    bootstrapAdvertiser?.unregister()
                    bootstrapAdvertiser = null
                    val db = ensureDbOpen()
                    db.inviteDao().transitionInvite(inviteId, state.wire, System.currentTimeMillis())
                    val eventType = when (state) {
                        InviteState.BURNED, InviteState.EXPIRED -> SecurityEventType.INVITE_FAILED
                        InviteState.CONSUMED -> SecurityEventType.INVITE_CONSUMED
                        else -> null
                    }
                    eventType?.let { type ->
                        val audit = SecurityAuditRecord.create(
                            eventId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                            occurredAtMs = System.currentTimeMillis(),
                            type = type,
                            actorDeviceId = resolveLocalDeviceIdOnIo(),
                            subjectId = inviteId.copyOf(),
                            sign = { bytes ->
                                val km = rootKm()
                                km.signP1363LowS(activeRootAlias(km), bytes)
                            },
                        )
                        runCatching { db.rosterDao().insertSecurityEvent(audit.toEntity()) }
                    }
                    Unit
                },
                enrollmentCommitter = { inviteId ->
                    runCatching {
                        val db = ensureDbOpen()
                        val existing = db.inviteDao().invite(inviteId)
                        if (existing?.state == InviteState.CONSUMED.wire) {
                            return@runCatching
                        }
                        val staged = stagedEnrollments.remove(inviteId.toList())
                        if (staged != null) {
                            RosterRepository(db).commitVerifiedEnrollment(
                                staged, nowUnixSec = System.currentTimeMillis() / 1000L,
                                nowMs = System.currentTimeMillis(),
                            )
                            runCatching {
                                val audit = SecurityAuditRecord.create(
                                    eventId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                                    occurredAtMs = System.currentTimeMillis(),
                                    type = SecurityEventType.INVITE_CONSUMED,
                                    actorDeviceId = resolveLocalDeviceIdOnIo(),
                                    subjectId = inviteId.copyOf(),
                                    sign = { bytes ->
                                        val km = rootKm()
                                        km.signP1363LowS(activeRootAlias(km), bytes)
                                    },
                                )
                                db.rosterDao().insertSecurityEvent(audit.toEntity())
                            }
                            return@runCatching
                        }
                        if (services.enrollmentBridge.hasPendingInvite(inviteId)) {
                            when (val outcome = services.enrollmentBridge.confirmMatchAndAwait(inviteId)) {
                                is SasCompletionOutcome.Committed -> {
                                    runCatching {
                                        val audit = SecurityAuditRecord.create(
                                            eventId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                                            occurredAtMs = System.currentTimeMillis(),
                                            type = SecurityEventType.INVITE_CONSUMED,
                                            actorDeviceId = resolveLocalDeviceIdOnIo(),
                                            subjectId = inviteId.copyOf(),
                                            sign = { bytes ->
                                                val km = rootKm()
                                                km.signP1363LowS(activeRootAlias(km), bytes)
                                            },
                                        )
                                        db.rosterDao().insertSecurityEvent(audit.toEntity())
                                    }
                                    return@runCatching
                                }
                                is SasCompletionOutcome.Burned ->
                                    throw ProtocolException(outcome.code, "Enrollment burned (${outcome.code.symbol})")
                                is SasCompletionOutcome.Rejected ->
                                    throw ProtocolException(outcome.code, outcome.detail.ifBlank { "Enrollment rejected" })
                            }
                        }
                        throw IllegalStateException("No verified bootstrap enrollment staged for this invite")
                    }
                },
                genesisCreator = { label, displayName, includeRecoveryAuthority, pass ->
                    runCatching {
                        val db = ensureDbOpen()
                        val km = rootKm()
                        val existing = runCatching { km.readInfo(rootAlias) }.getOrNull()
                        if (existing == null) {
                            km.generateRootKey(rootAlias, ByteArray(32) { 0x55 }, allowTeeFallback = true)
                        }
                        val pub65 = rootPublicSec1(km, rootAlias)
                        val devId = P256.deviceId(pub65)
                        val memberId = ByteArray(16).also { SecureRandom().nextBytes(it) }
                        val founder = Founder(devId, memberId, pub65, displayName)
                        val policy = FamilyPolicy(1, 1, listOf(devId))
                        // Family Recovery Authority: generated only when the founder opted in
                        // on the genesis screen. Its public key is anchored (cross-signed) in
                        // Genesis; the private key is persisted Keystore-wrapped for later
                        // Recovery Kit export, then wiped from this process copy.
                        val recoveryMaterial = if (includeRecoveryAuthority) {
                            com.svaka.messenger.roster.RecoveryAuthorityMaterial.generate()
                        } else {
                            null
                        }
                        val g = FamilyGenesis.sign(
                            GenesisBody(
                                familyId = ByteArray(16).also { SecureRandom().nextBytes(it) },
                                createdAtMs = System.currentTimeMillis(), protocolVersion = 1, familyLabel = label,
                                founders = listOf(founder), policy = policy,
                                recoveryAuthorityPubSec1 = recoveryMaterial?.publicSec1?.copyOf(),
                            ),
                        ) { _, bytes -> km.signP1363LowS(rootAlias, bytes) }
                        if (recoveryMaterial != null) {
                            try {
                                val pkcs8 = recoveryMaterial.privatePkcs8
                                try {
                                    recoveryAuthorityStore.save(pkcs8)
                                } finally {
                                    pkcs8.fill(0)
                                }
                            } finally {
                                recoveryMaterial.wipe()
                            }
                        }
                        // Seal the vault envelope keyset under the founder passphrase BEFORE
                        // committing genesis, so a sealing failure aborts cleanly for retry.
                        storeRecoveryPassphrase(pass)
                        val founderTransportPub = Ed25519Transport.publicFromSeed(getOrInitTransportSeed())
                        RosterRepository(db).initializeGenesis(
                            g,
                            mapOf(
                                RosterRepository.keyOf(devId) to InitialFounderDevice(
                                    transportPubkey = founderTransportPub, transportKeyCert = byteArrayOf(1),
                                    securityLevel = 1, bootState = 0, crlCheckedAtMs = System.currentTimeMillis(),
                                    profileDelegation = byteArrayOf(1),
                                ),
                            ),
                            nowMs = System.currentTimeMillis(),
                            genesisAuditEvent = SecurityAuditRecord.create(
                                ByteArray(16).also { SecureRandom().nextBytes(it) },
                                System.currentTimeMillis(), SecurityEventType.DEVICE_ADDED, devId, memberId,
                            ) { msg -> km.signP1363LowS(rootAlias, msg) },
                        )
                        cachedDeviceIdRef.set(devId.copyOf())
                        prefs.edit()
                            .putBoolean("family_initialized", true)
                            .putString(
                                "local_member_id_hex",
                                memberId.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                            )
                            .putString(
                                "local_device_id_hex",
                                devId.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                            )
                            .apply()
                        g
                    }
                },
                biometricUnlocker = {
                    if (synchronized(vaultSessionLock) { liveVaultSession != null }) {
                        Result.success(Unit)
                    } else {
                        Result.failure(IllegalStateException("Biometric CryptoObject unlock required"))
                    }
                },
                passphraseUnlocker = { pass ->
                    withContext(Dispatchers.IO) {
                        val prefs = app.getSharedPreferences("svaka_unlock_attempts", Context.MODE_PRIVATE)
                        val attempts = prefs.getInt("recovery_attempts", 0)
                        val lastFail = prefs.getLong("recovery_last_fail", 0L)
                        val now = System.currentTimeMillis()
                        if (attempts >= 5) {
                            val backoff = (1_000L * (1L shl (attempts - 5).coerceAtMost(5))).coerceAtMost(30_000L)
                            val wait = backoff - (now - lastFail)
                            if (wait > 0) kotlinx.coroutines.delay(wait)
                        }
                        val r = verifyRecoveryPassphrase(pass)
                        if (r.isSuccess) {
                            prefs.edit().putInt("recovery_attempts", 0).putLong("recovery_last_fail", 0L).apply()
                        } else {
                            prefs.edit().putInt("recovery_attempts", attempts + 1)
                                .putLong("recovery_last_fail", System.currentTimeMillis()).apply()
                        }
                        r
                    }
                },
                backupCreator = { sink, pass ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock to create a backup")
                            }
                            val db = ensureDbOpen()
                            val svc = com.svaka.messenger.backup.BackupService(
                                db,
                                LocalBlobStore(java.io.File(app.filesDir, "blobs"), db),
                            )
                            val settings = prefs.all.entries.mapNotNull { (k, v) ->
                                (v as? String)?.let { k to it }
                            }.toMap()
                            val keysetBytes = unwrapRamKeysetOrNull()
                            try {
                                svc.writeBackup(
                                    sink = sink,
                                    passphrase = pass,
                                    settings = settings,
                                    rosterMarker = runCatching { db.rosterDao().familyMeta()?.genesisHash }.getOrNull(),
                                    envelopeKeysetBytes = keysetBytes,
                                    transportSign = { msg ->
                                        val seedCopy = getOrInitTransportSeed().copyOf()
                                        try {
                                            Ed25519Transport.sign(seedCopy, msg)
                                        } finally {
                                            seedCopy.fill(0)
                                        }
                                    },
                                ).bytesWritten
                            } finally {
                                keysetBytes?.fill(0)
                            }
                        }
                    }
                },
                backupRestorer = { source, pass ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (services.isFamilyInitialized() && lc.state.value != AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock to restore a backup")
                            }
                            val db = ensureDbOpen()
                            val svc = com.svaka.messenger.backup.BackupService(
                                db,
                                LocalBlobStore(java.io.File(app.filesDir, "blobs"), db),
                            )
                            val report = svc.restoreBackup(
                                source = source,
                                passphrase = pass,
                                restoreEnvelopePublic = if (publicEnvelopeFile.isFile) {
                                    { VaultCrypto.hybridEncrypt(loadPublicEnvelopeHandle()) }
                                } else {
                                    null
                                },
                                onEnvelopeKeysetRestored = { restoredBytes ->
                                    try {
                                        storeRecoveryPassphrase(pass, restoredBytes)
                                        openRamVaultSession(restoredBytes)
                                    } finally {
                                        restoredBytes.fill(0)
                                    }
                                },
                                applySettings = { restored ->
                                    prefs.edit().apply {
                                        for ((k, v) in restored) putString(k, v)
                                    }.apply()
                                    for ((k, v) in restored) {
                                        services.settingsVm().applyRemote(k, v)
                                    }
                                    val updatedSettings = services.settingsVm().uiState.value
                                    saveSettingsToPrefs(prefs, updatedSettings)
                                    if (services.isFamilyInitialized()) {
                                        lc.setAutoLockTimeout(updatedSettings.autoLockTimeoutMs)
                                        lc.setLockOnBackground(updatedSettings.lockOnBackground)
                                        lc.setMode(updatedSettings.lockMode)
                                    }
                                },
                            )
                            report.recordCount
                        }
                    }
                },
                recoveryKitExporter = { sink, pass ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock to export the Recovery Kit")
                            }
                            val db = ensureDbOpen()
                            val meta = db.rosterDao().familyMeta()
                                ?: throw IllegalStateException("Family genesis not initialized")
                            val genesis = FamilyGenesis.decode(meta.genesisCbor)
                            val anchored = genesis.body.recoveryAuthorityPubSec1
                                ?: throw IllegalStateException(
                                    "No recovery authority anchored in genesis — this family was created without a Recovery Kit",
                                )
                            val pkcs8 = recoveryAuthorityStore.load()
                                ?: throw IllegalStateException("Recovery authority key material is not available on this device")
                            val material = com.svaka.messenger.roster.RecoveryAuthorityMaterial(
                                anchored.copyOf(), pkcs8,
                            )
                            try {
                                val kit = com.svaka.messenger.roster.RecoveryKitManager().export(
                                    genesis = genesis,
                                    authority = material,
                                    passphrase = pass,
                                    createdAtMs = System.currentTimeMillis(),
                                )
                                require(kit.kitBytes.size <= com.svaka.messenger.roster.RecoveryKitManager.MAX_KIT_BYTES) {
                                    "Recovery Kit exceeds ${com.svaka.messenger.roster.RecoveryKitManager.MAX_KIT_BYTES} bytes"
                                }
                                require(kit.kitBytes.size <= com.svaka.messenger.roster.RecoveryKitManager.MAX_KIT_BYTES) {
                                    "Recovery Kit exceeds ${com.svaka.messenger.roster.RecoveryKitManager.MAX_KIT_BYTES} bytes"
                                }
                                sink.write(kit.kitBytes)
                                kit.kitBytes.fill(0)
                                recoveryAuthorityStore.delete()
                                kit.kitBytes.size.toLong()
                            } finally {
                                material.wipe()
                                pkcs8.fill(0)
                            }
                        }
                    }
                },
                historyBackfillHandler = { cid -> liveSession.sendHistoryBackfill(cid) },
                settingsPersist = { next ->
                    saveSettingsToPrefs(prefs, next)
                    lc.setAutoLockTimeout(next.autoLockTimeoutMs)
                    lc.setLockOnBackground(next.lockOnBackground)
                    lc.setMode(next.lockMode)
                    if (lc.state.value == AppLockState.FULLY_UNLOCKED) {
                        appScope.launch {
                            runCatching {
                                val snapshot = services.settingsVm().syncSnapshot()
                                val prev = lastSentSettings.get()
                                val changed = snapshot.filter { (k, v) -> prev[k] != v }
                                if (changed.isNotEmpty()) {
                                    val (conv, group) = liveSession.ensureSelfSyncGroup()
                                    val now = System.currentTimeMillis()
                                    for ((k, v) in changed) {
                                        liveSession.coordinator().sendChatSetting(
                                            group, conv,
                                            com.svaka.messenger.messaging.ChatSettingBody(
                                                k, v, settingsVersionCounter.incrementAndGet(), now,
                                            ),
                                        )
                                    }
                                    lastSentSettings.set(snapshot)
                                }
                            }
                        }
                    }
                },
                initialSettings = initialSettings,
                usbSyncExporter = { uri ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock to export USB sync bundle")
                            }
                            val db = ensureDbOpen()
                            val envelopes = ArrayList<ByteArray>()
                            val seen = HashSet<String>()

                            fun addUnique(frame: ByteArray) {
                                val key = MessageDigest.getInstance("SHA-256").digest(frame)
                                    .joinToString("") { "%02x".format(it.toInt() and 0xff) }
                                if (seen.add(key)) envelopes += frame
                            }

                            val due = db.messagingDao().dueOutbox(Long.MAX_VALUE, 200)
                            for (row in due) {
                                val target = row.targetDeviceId
                                if (target != null) {
                                    addUnique(
                                        SyncFrames.outboundFor(row, target) { gid ->
                                            liveSession.descriptorBytesForGroup(gid)
                                        },
                                    )
                                } else {
                                    addUnique(SyncFrames.relayFrame(row.outerEnvelopeBytes))
                                }
                            }
                            val cached = db.messagingDao().activeRelayCache(System.currentTimeMillis() / 1000L)
                            for (row in cached) {
                                addUnique(SyncFrames.relayFrame(row.outerWireBytes))
                            }
                            val out = app.contentResolver.openOutputStream(uri, "wt")
                                ?: throw IllegalStateException("Could not open USB sync export destination")
                            out.use { sink ->
                                UsbSyncBundle().write(sink, encryptedWithPassphrase = null, envelopes = envelopes).envelopeCount
                            }
                        }
                    }
                },
                usbSyncImporter = { uri ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock to import USB sync bundle")
                            }
                            ensureDbOpen()
                            val input = app.contentResolver.openInputStream(uri)
                                ?: throw IllegalStateException("Could not open USB sync bundle")
                            var imported = 0
                            input.use { src ->
                                UsbSyncBundle().read(src, passphrase = null) { _, frame ->
                                    val parsed = SyncFrames.parse(frame)
                                    when (parsed?.kind) {
                                        SyncFrames.KIND_RELAY -> {
                                            if (runCatching { liveSession.ingestRelayEnvelope(parsed.payload) }.getOrDefault(false)) {
                                                imported++
                                            }
                                        }
                                        SyncFrames.KIND_WELCOME -> {
                                            val desc = parsed.descriptorBytes
                                            if (desc != null && runCatching {
                                                    liveSession.joinGroupFromWelcome(desc, parsed.payload)
                                                }.isSuccess
                                            ) {
                                                imported++
                                            }
                                        }
                                        else -> {
                                            if (runCatching { liveSession.ingestRelayEnvelope(frame) }.getOrDefault(false)) {
                                                imported++
                                            }
                                        }
                                    }
                                }
                            }
                            imported
                        }
                    }
                },
                recoveryKitImporter = { kitBytes, pass ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            val db = ensureDbOpen()
                            val meta = db.rosterDao().familyMeta()
                            if (meta == null) {
                                // Pre-genesis fresh install: validate kit container + passphrase cleanly.
                                val magic = RecoveryKitManager.MAGIC
                                require(
                                    kitBytes.size > magic.size &&
                                        kitBytes.size <= RecoveryKitManager.MAX_KIT_BYTES &&
                                        kitBytes.copyOfRange(0, magic.size).contentEquals(magic),
                                ) { "Malformed Recovery Kit file" }
                                val sealed = recoveryWrapper.decode(kitBytes.copyOfRange(magic.size, kitBytes.size))
                                val opened = recoveryWrapper.open(sealed, pass)
                                opened.fill(0)
                                return@runCatching "Recovery Kit verified. Restore a backup or scan an invite to finish."
                            }
                            val genesis = FamilyGenesis.decode(meta.genesisCbor)
                            val opened = RecoveryKitManager().import(genesis, kitBytes, pass)
                            opened.use { okKit ->
                                val devId = resolveLocalDeviceIdOnIo()
                                require(devId.any { it != 0.toByte() }) {
                                    "Device key not initialized — scan a family invite or restore backup first"
                                }
                                val memberId = db.rosterDao().device(devId)?.memberId ?: services.localMemberId()
                                require(memberId.any { it != 0.toByte() }) {
                                    "This phone is not registered in the family yet"
                                }
                                val bundle = RecoveryKitManager().issueSuccession(
                                    genesis = genesis,
                                    opened = okKit,
                                    successorMemberId = memberId,
                                    successorDeviceId = devId,
                                    issuedAtMs = System.currentTimeMillis(),
                                )
                                RosterRepository(db).setMemberRoleTx(memberId, MemberRole.CO_ADMIN, bundle.auditEvent)
                                "Admin succession applied — this member is now CO_ADMIN"
                            }
                        }
                    }
                },
                callControllerProvider = { runCatching { callController }.getOrNull() },
                liveSessionProvider = { runCatching { liveSession }.getOrNull() },
                lanSessionCloser = { target -> runCatching { lanSyncServiceRef.get()?.closeSessionsForDevice(target) } },
                mediaDataSourceRegistry = liveMediaRegistry,
                vaultPlaintextOpener = { blobId ->
                    if (lc.state.value == AppLockState.FULLY_UNLOCKED) {
                        runCatching { openVaultBlob(blobId) }.getOrNull()
                    } else {
                        null
                    }
                },
                vaultImporter = { uriString, scopeType, folderPath ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock with biometrics to import files")
                            }
                            val uri = Uri.parse(uriString)
                            var size = -1L
                            var displayName = "vault-file"
                            app.contentResolver.query(
                                uri,
                                arrayOf(android.provider.OpenableColumns.DISPLAY_NAME, android.provider.OpenableColumns.SIZE),
                                null, null, null,
                            )?.use { c ->
                                if (c.moveToFirst()) {
                                    displayName = c.getString(0) ?: displayName
                                    size = c.getLong(1)
                                }
                            }
                            if (size <= 0) throw IllegalStateException("Could not determine picked file size")
                            val mime = app.contentResolver.getType(uri) ?: "application/octet-stream"
                            val db = ensureDbOpen()
                            val attachmentImport = AttachmentImportService(
                                store = LocalBlobStore(java.io.File(app.filesDir, "blobs"), db),
                                database = db,
                                localDeviceId = resolveLocalDeviceIdOnIo(),
                                localPublicEncryptProvider = {
                                    VaultCrypto.hybridEncrypt(loadPublicEnvelopeHandle())
                                },
                            )
                            val vaultImport = com.svaka.messenger.vault.media.VaultImportService(
                                importService = attachmentImport,
                                database = db,
                                writerDeviceId = resolveLocalDeviceIdOnIo(),
                            )
                            app.contentResolver.openInputStream(uri)?.use { input ->
                                val imported = vaultImport.importStream(
                                    source = input,
                                    plainSizeBytes = size,
                                    mimeType = mime,
                                    filename = displayName.take(256),
                                    scopeType = scopeType,
                                    scopeOwnerMemberId = if (
                                        scopeType == com.svaka.messenger.vault.media.VaultImportService.SCOPE_PERSONAL
                                    ) {
                                        services.localMemberId()
                                    } else {
                                        null
                                    },
                                    folderPath = folderPath,
                                )
                                // Distribute manifest + sealed DEK on the scope's MLS group
                                // (Family -> FAMILY group; Personal -> SELF_SYNC group).
                                runCatching {
                                    val manifest = db.vaultDao().manifest(imported.fileVersionId) ?: return@runCatching
                                    val target = if (scopeType == com.svaka.messenger.vault.media.VaultImportService.SCOPE_FAMILY) {
                                        val cid = liveSession.ensureFamilyConversation()
                                        liveSession.ensureGroupForConversation(cid) to cid
                                    } else {
                                        val (cid, gid) = liveSession.ensureSelfSyncGroup()
                                        gid to cid
                                    }
                                    liveSession.coordinator().sendVaultManifest(target.first, target.second, manifest.manifestCbor)
                                    db.vaultDao().sealedDek(imported.blobId)?.let { sealed ->
                                        liveSession.coordinator().sendVaultFileKey(
                                            target.first, target.second, imported.blobId, sealed.sealedDek, sealed.aadBytes,
                                        )
                                    }
                                }
                                imported.filename
                            } ?: throw IllegalStateException("Could not open picked file")
                        }
                    }
                },
                chatAttachmentVaultLookup = lookupAtt@{ blobId ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            val db = ensureDbOpen()
                            val vdao = db.vaultDao()
                            val blob = vdao.blob(blobId) ?: return@runCatching emptyList<Int>()
                            vdao.activeManifestsMatchingFile(blobId, blob.cipherSha256)
                                .map { it.scopeType }
                                .distinct()
                        }.getOrDefault(emptyList())
                    }
                },
                chatAttachmentSaver = saveAtt@{ blobId, scopeType, overwrite ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != AppLockState.FULLY_UNLOCKED) {
                                throw IllegalStateException("Vault locked — unlock with biometrics to save to Vault")
                            }
                            val scopeFamily = com.svaka.messenger.vault.media.VaultImportService.SCOPE_FAMILY
                            val scopePersonal = com.svaka.messenger.vault.media.VaultImportService.SCOPE_PERSONAL
                            if (scopeType != scopeFamily && scopeType != scopePersonal) {
                                throw IllegalArgumentException("Unknown vault scope")
                            }
                            val db = ensureDbOpen()
                            val vdao = db.vaultDao()
                            val blob = vdao.blob(blobId) ?: throw IllegalStateException("Attachment data is not on this phone")
                            val sealed = vdao.sealedDek(blobId) ?: throw IllegalStateException("Attachment key is not available on this phone")
                            val meta = findAttachmentMeta(db, blobId) ?: throw IllegalStateException("Attachment details not found")
                            // Same-file detection: matching blob id or ciphertext checksum (cipher_sha256)
                            // in the target scope. Refuse silent duplicates; overwrite replaces in place.
                            val existing = vdao.activeManifestsMatchingFile(blobId, blob.cipherSha256)
                                .filter { it.scopeType == scopeType }
                            if (existing.isNotEmpty() && !overwrite) {
                                val scopeName = if (scopeType == scopeFamily) "Family" else "Personal"
                                throw IllegalStateException("Same file checksum is already in $scopeName Vault — confirm overwrite")
                            }
                            val previous = existing.maxByOrNull { it.createdAtMs }
                            val nowMs = System.currentTimeMillis()
                            val fileId = previous?.fileId ?: ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
                            val manifest = com.svaka.messenger.vault.media.VaultImportService.buildManifestForBlob(
                                blobId = blobId,
                                filename = meta.filename.take(com.svaka.messenger.vault.media.VaultImportService.MAX_FILENAME),
                                mimeType = meta.mimeType,
                                plainSizeBytes = meta.plainSizeBytes,
                                cipherSizeBytes = blob.sizeBytes,
                                cipherSha256 = blob.cipherSha256,
                                fileId = fileId,
                                scopeType = scopeType,
                                scopeOwnerMemberId = if (scopeType == scopePersonal) services.localMemberId() else null,
                                folderPath = "/",
                                writerDeviceId = resolveLocalDeviceIdOnIo(),
                                createdAtMs = nowMs,
                                parentVersionHash = previous?.manifestHash,
                            )
                            db.runInTransaction {
                                val dao = db.vaultDao()
                                // Overwrite: replace existing entry(ies) for the same file with one fresh manifest.
                                for (old in existing) {
                                    dao.deleteBlobReference(
                                        com.svaka.messenger.vault.crypto.SealedDekIntake.OWNER_VAULT_MANIFEST,
                                        old.fileId,
                                        old.blobId,
                                    )
                                    dao.deleteManifest(old.fileVersionId)
                                }
                                dao.insertManifestIfAbsent(manifest)
                                dao.insertBlobReferenceIfAbsent(
                                    com.svaka.messenger.data.db.BlobReferenceEntity(
                                        ownerKind = com.svaka.messenger.vault.crypto.SealedDekIntake.OWNER_VAULT_MANIFEST,
                                        ownerId = fileId,
                                        blobId = blobId,
                                        createdAtMs = nowMs,
                                    ),
                                )
                            }
                            // Distribute manifest + sealed DEK on the scope's MLS group
                            // (Family -> FAMILY group; Personal -> SELF_SYNC group).
                            runCatching {
                                val target = if (scopeType == scopeFamily) {
                                    val cid = liveSession.ensureFamilyConversation()
                                    liveSession.ensureGroupForConversation(cid) to cid
                                } else {
                                    val (cid, gid) = liveSession.ensureSelfSyncGroup()
                                    gid to cid
                                }
                                liveSession.coordinator().sendVaultManifest(target.first, target.second, manifest.manifestCbor)
                                liveSession.coordinator().sendVaultFileKey(
                                    target.first, target.second, blobId, sealed.sealedDek, sealed.aadBytes,
                                )
                            }
                            manifest.filename
                        }
                    }
                },
                chatSearchBackend = search@{ q ->
                    val db = services.databaseOrNull() ?: return@search emptyList()
                    val match = com.svaka.messenger.messaging.MlsMessageCoordinator.ftsMatchQuery(q) ?: return@search emptyList()
                    db.messagingDao().searchFts(match, 50).mapNotNull { hex ->
                        hexToBytes(hex)?.let { db.messagingDao().message(it) }
                    }.map { m ->
                        com.svaka.messenger.ui.viewmodel.ChatSummaryRow(
                            conversationIdHex = m.conversationId.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                            title = "Match in conversation",
                            subtitle = m.textBody?.take(80) ?: "",
                            unreadCount = 0, kind = 2,
                        )
                    }
                },
                // Drain the live outbox through the same honest transport as the conversation
                // backend: success only when nothing is queued or a peer acked an item.
                chatSyncAction = {
                    withContext(Dispatchers.IO) {
                        runCatching { lanSyncAttempt?.invoke() }.getOrNull() ?: false
                    }
                },
                memberRosterProvider = {
                    val db = services.databaseOrNull()
                    if (db == null) {
                        RosterStateView(emptyList(), emptyList(), FamilyPolicy(1, 1, listOf(ByteArray(32) { 1 })), ByteArray(32))
                    } else {
                        buildRosterStateFromDb(db)
                    }
                },
                requestBiometric = { activity, title, cb ->
                    if (activity !is androidx.fragment.app.FragmentActivity) {
                        cb(false)
                    } else {
                        val executor = androidx.core.content.ContextCompat.getMainExecutor(activity)
                        val controller = BiometricVaultPromptController(activity, executor)
                        if (!controller.canAuthenticate()) {
                            cb(false)
                        } else if (sealedEnvelopeFile.isFile && !biometricInvalidatedFlag) {
                            val sealedBytes = runCatching { sealedEnvelopeFile.readBytes() }.getOrNull()
                            val sealed = sealedBytes?.let { runCatching { BiometricVaultSealer.decode(it) }.getOrNull() }
                            if (sealedBytes == null || sealed == null) {
                                cb(false)
                            } else {
                                val cipher = try {
                                    biometricKeyManager.initDecryptCipher(sealed)
                                } catch (_: BiometricKeyInvalidatedException) {
                                    biometricInvalidatedFlag = true
                                    lc.onVaultKeyInvalidated()
                                    null
                                } catch (_: Exception) {
                                    null
                                }
                                if (cipher == null) {
                                    cb(false)
                                } else {
                                    controller.authenticate(
                                        title = title,
                                        subtitle = "Confirm with strong biometrics",
                                        negativeButtonText = "Cancel",
                                        cipher = cipher,
                                    ) { res ->
                                        when (res) {
                                            is BiometricVaultPromptController.Result.Success -> {
                                                appScope.launch {
                                                    val unwrapped = try {
                                                        biometricKeyManager.openAfterAuthentication(res.cipher, sealedBytes)
                                                    } catch (_: BiometricKeyInvalidatedException) {
                                                        biometricInvalidatedFlag = true
                                                        lc.onVaultKeyInvalidated()
                                                        null
                                                    } catch (_: Exception) {
                                                        null
                                                    }
                                                    if (unwrapped == null) {
                                                        withContext(Dispatchers.Main) { cb(false) }
                                                        return@launch
                                                    }
                                                    try {
                                                        openRamVaultSession(unwrapped)
                                                    } finally {
                                                        unwrapped.fill(0)
                                                    }
                                                    withContext(Dispatchers.Main) { cb(true) }
                                                }
                                            }
                                            else -> cb(false)
                                        }
                                    }
                                }
                            }
                        } else {
                            if (biometricInvalidatedFlag) {
                                biometricKeyManager.deleteKey()
                            }
                            val cipher = runCatching {
                                biometricKeyManager.ensureKey()
                                biometricKeyManager.initEncryptCipher()
                            }.getOrElse { err ->
                                if (err is BiometricKeyInvalidatedException) lc.onVaultKeyInvalidated()
                                null
                            }
                            if (cipher == null) {
                                cb(false)
                            } else {
                                controller.authenticate(
                                    title = title,
                                    subtitle = "Confirm with strong biometrics",
                                    negativeButtonText = "Cancel",
                                    cipher = cipher,
                                ) { res ->
                                    when (res) {
                                        is BiometricVaultPromptController.Result.Success -> {
                                            appScope.launch {
                                                val keysetBytes = unwrapRamKeysetOrNull()
                                                    ?: runCatching { legacyEnvelopeStore.load() }.getOrNull()
                                                    ?: run {
                                                        val generated = VaultCrypto.generateEnvelopeKeyPair()
                                                        ByteArrayOutputStream().also { baos ->
                                                            @Suppress("DEPRECATION")
                                                            CleartextKeysetHandle.write(generated, BinaryKeysetWriter.withOutputStream(baos))
                                                        }.toByteArray()
                                                    }
                                                try {
                                                    val sealedEncoded = biometricKeyManager.sealAfterAuthentication(res.cipher, keysetBytes)
                                                    val tmp = File(app.filesDir, ".vault_envelope_biometric.sealed.tmp")
                                                    tmp.writeBytes(sealedEncoded)
                                                    if (!tmp.renameTo(sealedEnvelopeFile)) {
                                                        tmp.delete()
                                                        sealedEnvelopeFile.writeBytes(sealedEncoded)
                                                    }
                                                    biometricInvalidatedFlag = false
                                                    runCatching { legacyEnvelopeStore.delete() }
                                                    openRamVaultSession(keysetBytes)
                                                } finally {
                                                    keysetBytes.fill(0)
                                                }
                                                withContext(Dispatchers.Main) { cb(true) }
                                            }
                                        }
                                        else -> cb(false)
                                    }
                                }
                            }
                        }
                    }
                },
                joinerBootstrapStarter = { exactBytes, invite ->
                    val bridge = services.enrollmentBridge
                    bridge.startJoinerAsync {
                        check(!prefs.getBoolean("family_initialized", false)) {
                            "Device is already enrolled in a family"
                        }
                        val km = rootKm()
                        if (km.containsAlias(rootAlias)) km.deleteAlias(rootAlias)
                        val joinNonce = ByteArray(32).also { SecureRandom().nextBytes(it) }
                        val challenge = com.svaka.messenger.security.attestation.AttestationChallenge.derive(invite.inviteId, joinNonce)
                        km.generateRootKey(rootAlias, challenge, allowTeeFallback = true)
                        val info = km.readInfo(rootAlias)
                        val pubSec1 = run {
                            val pub = java.security.KeyFactory.getInstance("EC").generatePublic(
                                java.security.spec.X509EncodedKeySpec(info.publicKeyX509),
                            )
                            P256.encode(pub).uncompressed
                        }
                        val devId = P256.deviceId(pubSec1)
                        cachedDeviceIdRef.set(devId.copyOf())
                        prefs.edit().putString(
                            "local_device_id_hex",
                            devId.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                        ).apply()
                        val transportPub = Ed25519Transport.publicFromSeed(getOrInitTransportSeed())
                        val joinMlsHandle = mlsNative.createClient(devId, null).getOrThrow()
                        val mlsBatch = try {
                            val batch = mlsNative.generateKeyPackages(joinMlsHandle, 10).getOrThrow()
                            persistMlsClientState(mlsNative, joinMlsHandle)
                            batch
                        } finally {
                            mlsNative.closeClient(joinMlsHandle)
                        }
                        val mlsPubBytes = mlsBatch.publicPackagesTls.first()
                        // SignedKeyPackage wrappers (joiner-device-signed) ride the enrollment
                        // tuple so the admin sequencer can pool them for Add/Welcome. For a
                        // brand-new member the memberId is not known yet (zero placeholder);
                        // the admin verifies signature+deviceId and roster member binding.
                        val wrapperMemberId = invite.targetMemberId ?: ByteArray(16)
                        val keyPackageWrappers = mlsBatch.publicPackagesTls.map { raw ->
                            com.svaka.messenger.roster.SignedKeyPackage.create(
                                mlsKeyPackageTls = raw,
                                keystoreDevicePubSec1 = pubSec1,
                                memberId = wrapperMemberId,
                            ) { bytes -> km.signP1363LowS(rootAlias, bytes) }.encode()
                        }
                        val pushKp = P256.generateKeyPair()
                        val tuple = JoinerNetworkTuple(
                            transportPubKey32 = transportPub,
                            // UnifiedPush endpoint filled asynchronously when distributor registers.
                            pushEndpointUrl = "",
                            p256dhPub = P256.encode(pushKp.public).uncompressed,
                            authSecret = ByteArray(16).also { SecureRandom().nextBytes(it) },
                            displayName = android.os.Build.MODEL?.take(32)?.ifBlank { "Family device" } ?: "Family device",
                            keyPackagesTls = keyPackageWrappers,
                        )
                        val discovery = com.svaka.messenger.transport.NsdDiscovery(app)
                        val hint = invite.bootstrapHostHint?.takeIf { discovery.isUsableHostHint(it) }
                        val peer = if (hint == null) discovery.discoverFirst() else null
                        val host = hint ?: peer?.hostAddress ?: firstSiteLocalIpv4()
                            ?: throw IllegalStateException("Invite has no host hint and LAN discovery found no peer")
                        val client = BootstrapClient(
                            exactQrBytes = exactBytes, joinerKeystorePubSec1 = pubSec1,
                            mlsIdentityPub = mlsPubBytes, attestationChainDer = info.attestationCertificatesDer,
                            pushTupleBytes = tuple.encode(), wordList = com.svaka.messenger.enrollment.SasDerivation.loadFromAssets(app),
                            signPoPDigest = { d -> km.signDigestP1363LowS(rootAlias, d) },
                            joinClientNonceOverride = joinNonce,
                        )
                        Triple(client, host, peer?.port ?: invite.bootstrapPort)
                    }
                },
                localDeviceSigner = { bytes ->
                    runCatching {
                        val km = rootKm()
                        km.signP1363LowS(activeRootAlias(km), bytes)
                    }.getOrDefault(ByteArray(64))
                },
                localDeviceId = {
                    cachedDeviceIdRef.get()?.copyOf()
                        ?: prefs.getString("local_device_id_hex", null)?.let { hexToBytes(it) }
                        ?: ByteArray(32)
                },
                localMemberId = {
                    // Preferences only — never query Room from this provider: it is invoked
                    // during composition (FamilyViewModel creation) on the main thread.
                    val hex = prefs.getString("local_member_id_hex", null)
                    if (!hex.isNullOrBlank()) hexToBytes(hex) ?: ByteArray(16) else ByteArray(16)
                },
                isFamilyInitialized = { prefs.getBoolean("family_initialized", false) },
            )
            val mlsHandleFactory: () -> MlsClientHandle = {
                mlsHandle ?: run {
                    val devId = resolveLocalDeviceIdOnIo()
                    require(devId.any { it.toInt() != 0 }) { "Create or join a family before using MLS" }
                    val savedState = runCatching { loadMlsStateBytes() }.getOrNull()
                    try {
                        mlsNative.createClient(devId, savedState).getOrThrow().also { created ->
                            mlsHandle = created
                            if (savedState == null) {
                                persistMlsClientState(mlsNative, created)
                            }
                        }
                    } finally {
                        savedState?.fill(0)
                    }
                }
            }
            liveSession = LiveMlsSessionManager(
                databaseProvider = { ensureDbOpen() },
                engineProvider = { com.svaka.messenger.mls.api.SvakaMlsBridge(mlsNative, mlsHandleFactory()) },
                handleFactory = mlsHandleFactory,
                localDeviceIdProvider = { resolveLocalDeviceIdOnIo() },
                localMemberIdProvider = {
                    val current = services.localMemberId()
                    if (current.any { it != 0.toByte() }) {
                        current
                    } else {
                        val fromDb = runCatching {
                            ensureDbOpen().rosterDao().device(resolveLocalDeviceIdOnIo())?.memberId
                        }.getOrNull()
                        if (fromDb != null && fromDb.any { it != 0.toByte() }) {
                            prefs.edit().putString(
                                "local_member_id_hex",
                                fromDb.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                            ).apply()
                            fromDb
                        } else {
                            current
                        }
                    }
                },
                signLocalDevice = { bytes ->
                    val km = rootKm()
                    km.signP1363LowS(activeRootAlias(km), bytes)
                },
                signTransport = { msg ->
                    val seedCopy = getOrInitTransportSeed().copyOf()
                    try {
                        Ed25519Transport.sign(seedCopy, msg)
                    } finally {
                        seedCopy.fill(0)
                    }
                },
                rosterViewProvider = { buildRosterStateFromDb(ensureDbOpen()) },
                deletedMessageRecorder = { id ->
                    val hex = id.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    val store = app.getSharedPreferences("svaka_deleted_messages", Context.MODE_PRIVATE)
                    val current = store.getStringSet("ids", emptySet()) ?: emptySet()
                    store.edit().putStringSet("ids", current + hex).apply()
                },
                isMessageDeleted = { id ->
                    val hex = id.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    app.getSharedPreferences("svaka_deleted_messages", Context.MODE_PRIVATE)
                        .getStringSet("ids", emptySet())?.contains(hex) == true
                },
                onClientStateMutated = { h -> persistMlsClientState(mlsNative, h) },
            )
            // Calls: controller in the main process, WebRTC engine in the isolated :calls
            // process bound lazily over Binder on first use (keeps the idle main process
            // free of WebRTC). MLS CALL_SESSION/CALL_SIGNAL envelopes route into the
            // controller; Telecom mirrors ringing/answer/hangup into the controller.
            var boundCallEngine: com.svaka.messenger.ipc.CallProcessEngine? = null
            var callBindRequested = false
            val callEngineCallback = object : com.svaka.messenger.ipc.ICallProcessCallback.Stub() {
                override fun onLocalIceCandidate(callSessionId: ByteArray?, peerDeviceId: ByteArray?, candidateJson: String?) {
                    if (callSessionId != null && peerDeviceId != null && candidateJson != null) {
                        runCatching { callController.onLocalIceCandidate(callSessionId, peerDeviceId, candidateJson) }
                    }
                }

                override fun onLocalDescriptionCreated(callSessionId: ByteArray?, peerDeviceId: ByteArray?, sdpType: String?, sdp: String?) {
                    if (callSessionId != null && peerDeviceId != null && sdpType != null && sdp != null) {
                        runCatching { callController.onLocalDescription(callSessionId, peerDeviceId, sdpType, sdp) }
                    }
                }

                override fun onPeerConnectionState(callSessionId: ByteArray?, peerDeviceId: ByteArray?, state: Int, detail: String?) {
                    if (callSessionId != null && peerDeviceId != null) {
                        runCatching { callController.onPeerConnectionState(callSessionId, peerDeviceId, state, detail.orEmpty()) }
                    }
                }

                override fun onQualityStats(callSessionId: ByteArray?, peerDeviceId: ByteArray?, statsCbor: ByteArray?) {
                    if (callSessionId != null && peerDeviceId != null && statsCbor != null) {
                        runCatching { callController.onQualityStats(callSessionId, peerDeviceId, statsCbor) }
                    }
                }

                override fun onForegroundServiceStateChanged(active: Boolean, isCamera: Boolean) = Unit
            }
            val callConnection = object : android.content.ServiceConnection {
                override fun onServiceConnected(name: android.content.ComponentName?, binder: android.os.IBinder?) {
                    val remote = binder?.let { com.svaka.messenger.ipc.ICallProcess.Stub.asInterface(it) }
                        ?: return
                    val engine = com.svaka.messenger.ipc.AidlCallProcessEngine(remote)
                    boundCallEngine = engine
                    runCatching { engine.registerCallback(callEngineCallback) }
                    runCatching { callController.onEngineReady() }
                }

                override fun onServiceDisconnected(name: android.content.ComponentName?) {
                    boundCallEngine = null
                    runCatching { callController.onProcessDied() }
                }
            }
            callController = com.svaka.messenger.calls.CallController(
                engineProvider = {
                    boundCallEngine ?: run {
                        if (!callBindRequested) {
                            callBindRequested = true
                            runCatching {
                                app.bindService(
                                    android.content.Intent(app, com.svaka.messenger.calls.CallsForegroundService::class.java),
                                    callConnection,
                                    Context.BIND_AUTO_CREATE,
                                )
                            }
                        }
                        null
                    }
                },
                sendControl = { conversationId, kind, body ->
                    val coordinator = liveSession.coordinator()
                    val groupId = liveSession.ensureGroupForConversation(conversationId)
                    coordinator.sendEnvelope(
                        groupId,
                        conversationId,
                        com.svaka.messenger.messaging.AppEnvelope(
                            msgId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                            conversationId = conversationId,
                            senderDeviceId = services.localDeviceId(),
                            senderMemberId = services.localMemberId(),
                            lamportClock = coordinator.nextLamport(conversationId),
                            replyToMsgId = null,
                            expiresAtUnixMs = null,
                            kind = kind,
                            bodyBytes = body,
                        ),
                    )
                },
                localDeviceIdProvider = { resolveLocalDeviceIdOnIo() },
                rosterProvider = { buildRosterStateFromDb(ensureDbOpen()) },
                signByHost = { bytes ->
                    val km = rootKm()
                    km.signP1363LowS(activeRootAlias(km), bytes)
                },
                onIncomingRing = { sessionId, peerId, isVideo ->
                    com.svaka.messenger.calls.SvakaConnectionService.ringIncoming(app, sessionId, peerId, isVideo)
                },
                onOutgoing = { sessionId, peerId, isVideo ->
                    com.svaka.messenger.calls.SvakaConnectionService.placeOutgoing(app, sessionId, peerId, isVideo)
                },
                onSendCallPush = { sessionId, targets ->
                    appScope.launch {
                        val seed = getOrInitTransportSeed().copyOf()
                        val localDev = resolveLocalDeviceIdOnIo()
                        val nowSec = System.currentTimeMillis() / 1000L
                        try {
                            for (target in targets) {
                                runCatching {
                                    val pt = ensureDbOpen().rosterDao().pushTarget(target) ?: return@runCatching
                                    if (pt.endpointUrl.isBlank()) return@runCatching
                                    val cap = com.svaka.messenger.push.PushCapability(pt.endpointUrl, pt.p256dhPub, pt.authSecret)
                                    val ticketId = ByteArray(16).also { SecureRandom().nextBytes(it) }
                                    val ticket = com.svaka.messenger.push.PushTicketCodec.createSigned(
                                        ticketId = ticketId,
                                        kind = com.svaka.messenger.push.PushTicket.Kind.CALL_INVITE,
                                        originDeviceId = localDev,
                                        callSessionId = sessionId,
                                        createdAtUnixSec = nowSec,
                                        endpointHints = ByteArray(0),
                                        privateSeed32 = seed,
                                    )
                                    // TTL: 30s, Urgency: high (PushHttpHeaders.forKind(CALL_INVITE)).
                                    com.svaka.messenger.push.OkHttpPushSender().sendSync(
                                        cap, ticket.encode(), com.svaka.messenger.push.PushTicket.Kind.CALL_INVITE,
                                    )
                                }
                            }
                        } finally {
                            seed.fill(0)
                        }
                    }
                },
            )
            liveSession.onCallControl = { sender, kind, body, conv ->
                runCatching { callController.handleControl(sender, kind, body, conv) }
            }
            liveSession.onVaultSync = { sender, kind, body, conv ->
                runCatching {
                    com.svaka.messenger.vault.media.VaultManifestSync(
                        database = ensureDbOpen(),
                        localMemberId = { services.localMemberId() },
                    ).handleIncoming(sender, kind, body, conv)
                }
            }
            liveSession.localPublicEncryptProvider = {
                VaultCrypto.hybridEncrypt(loadPublicEnvelopeHandle())
            }
            liveSession.onChatSetting = { sender, body, _ ->
                runCatching {
                    val owner = buildRosterStateFromDb(ensureDbOpen()).device(sender)?.memberId
                    if (owner != null && owner.contentEquals(services.localMemberId())) {
                        if (services.settingsVm().applyRemote(body.key, body.value)) {
                            lastSentSettings.updateAndGet { it + (body.key to body.value) }
                            val updated = services.settingsVm().uiState.value
                            saveSettingsToPrefs(prefs, updated)
                            lc.setAutoLockTimeout(updated.autoLockTimeoutMs)
                            lc.setLockOnBackground(updated.lockOnBackground)
                            lc.setMode(updated.lockMode)
                        }
                    }
                }
            }
            com.svaka.messenger.calls.SvakaConnectionService.controller = callController
            // LAN sync: lazily-started authenticated sync server (advertised via NSD with
            // opaque dev+SPKI TXT) + outbound push to a discovered peer. Both stay inert
            // until the vault is unlocked and sync is actually requested.

            fun ensureLanSync(): com.svaka.messenger.messaging.LanSyncService? {
                lanSyncServiceRef.get()?.let { return it }
                if (lc.state.value != AppLockState.FULLY_UNLOCKED) return null
                val localDev = resolveLocalDeviceIdOnIo()
                if (localDev.all { it == 0.toByte() }) return null
                val db = ensureDbOpen()
                val kp = P256.generateKeyPair()
                val cert = com.svaka.messenger.transport.SelfSignedTlsCertificate.create(kp, "svaka-sync", validityDays = 365)
                val spkiSha = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
                val transport = com.svaka.messenger.transport.LanTlsTransport(
                    localDeviceId = localDev,
                    tlsKeyPair = kp,
                    tlsCert = cert,
                    transportSeed32 = getOrInitTransportSeed().copyOf(),
                    rosterTransportPub = { devId ->
                        runCatching {
                            db.rosterDao().device(devId)?.takeIf { it.status == 1 }?.transportPubkey
                        }.getOrNull()
                    },
                )
                val svc = com.svaka.messenger.messaging.LanSyncService(liveSession, transport)
                val port = runCatching { svc.startServer() }.getOrNull() ?: return null

                fun hexOf(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                com.svaka.messenger.transport.NsdAdvertiser(app).register(
                    com.svaka.messenger.transport.SvakaNsd.serviceNameFor(localDev),
                    port,
                    com.svaka.messenger.messaging.LanSyncService.SYNC_SERVICE_TYPE,
                    mapOf("dev" to hexOf(localDev), "spki" to hexOf(spkiSha)),
                )
                lanSyncServiceRef.set(svc)

                return svc
            }
            // UnifiedPush intake + call ring path (wired with StrictStagingStore when Strict/Startup locked).
            val sharedPushRateLimiter = com.svaka.messenger.push.PushWakeRateLimiter()
            com.svaka.messenger.push.PushRuntimeHooks.intakeProvider = {
                runCatching {
                    val lockedStrict = lc.state.value == AppLockState.STRICT_LOCKED || lc.state.value == AppLockState.STARTUP_LOCKED
                    if (lockedStrict) {
                        PushIntakeCoordinator(
                            store = com.svaka.messenger.push.KeystorePushKeyStore(app),
                            database = null,
                            isActiveRosterDevice = { false },
                            originTransportPubKey = { null },
                            rateLimiter = sharedPushRateLimiter,
                            stagingStore = strictStaging,
                            isStrictLocked = { true },
                        )
                    } else {
                        val db = ensureDbOpen()
                        val roster = buildRosterStateFromDb(db)
                        PushIntakeCoordinator(
                            store = com.svaka.messenger.push.KeystorePushKeyStore(app),
                            database = db,
                            isActiveRosterDevice = { id -> runCatching { roster.isActiveDevice(id) }.getOrDefault(false) },
                            originTransportPubKey = { id ->
                                runCatching { db.rosterDao().device(id)?.transportPubkey }.getOrNull()
                            },
                            rateLimiter = sharedPushRateLimiter,
                            stagingStore = strictStaging,
                            isStrictLocked = {
                                lc.state.value == AppLockState.STRICT_LOCKED || lc.state.value == AppLockState.STARTUP_LOCKED
                            },
                        )
                    }
                }.getOrNull()
            }
            com.svaka.messenger.push.PushRuntimeHooks.callRingHandler = { wake ->
                runCatching { callController.onPushCallWake(wake.callSessionId, wake.originDeviceId) }
            }
            com.svaka.messenger.push.PushRuntimeHooks.suspendSyncRunner = {
                runCatching { lanSyncAttempt?.invoke() ?: false }.getOrDefault(false)
            }
            lanSyncAttempt = {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val svc = ensureLanSync() ?: return@runCatching false
                        val peer = com.svaka.messenger.transport.NsdDiscovery(app)
                            .discoverFirst(3_000L, com.svaka.messenger.messaging.LanSyncService.SYNC_SERVICE_TYPE)
                            ?: return@runCatching false
                        val devId = peer.txt["dev"]?.let { hexToBytes(it) } ?: return@runCatching false
                        if (devId.contentEquals(resolveLocalDeviceIdOnIo())) return@runCatching false
                        val device = ensureDbOpen().rosterDao().device(devId)?.takeIf { it.status == 1 }
                            ?: return@runCatching false
                        // Never trust the NSD TXT spki pin: verify the roster-stored cross-cert
                        // (signed by the device's hardware keystore) and take the TLS SPKI from it.
                        val crossCert = runCatching {
                            com.svaka.messenger.transport.TransportCrossCert.decodeAndVerify(
                                device.transportKeyCert,
                                device.keystorePubkeySec1,
                                System.currentTimeMillis(),
                            )
                        }.getOrNull() ?: return@runCatching false
                        if (!crossCert.deviceId.contentEquals(devId)) return@runCatching false
                        if (!crossCert.transportPubkeyEd25519.contentEquals(device.transportPubkey)) return@runCatching false
                        val spki = crossCert.tlsSpkiSha256
                        val pub = device.transportPubkey
                        val descriptor = com.svaka.messenger.transport.DeviceDescriptor(
                            deviceId = devId,
                            host = peer.hostAddress,
                            port = peer.port,
                            tlsSpkiSha256 = spki,
                            transportPublicKey32 = pub,
                        )
                        svc.pushOutboxTo(descriptor) > 0
                    }.getOrDefault(false)
                }
            }
            // Before-encrypt commit catch-up: throttled non-blocking LAN SyncHello exchange.
            val lastCatchUpAt = java.util.concurrent.atomic.AtomicLong(0L)
            liveSession.beforeEncryptCatchUp = {
                val now = System.currentTimeMillis()
                if (lc.state.value == AppLockState.FULLY_UNLOCKED && now - lastCatchUpAt.get() > 45_000L) {
                    lastCatchUpAt.set(now)
                    appScope.launch { runCatching { lanSyncAttempt?.invoke() } }
                }
            }
            // Joiner enrollment commit hook: persist family_initialized + targetMemberId + kick off sync.
            services.enrollmentBridge.onJoinCommitted = { invite ->
                val edit = prefs.edit().putBoolean("family_initialized", true)
                invite.targetMemberId?.let { mid ->
                    edit.putString("local_member_id_hex", mid.joinToString("") { "%02x".format(it.toInt() and 0xff) })
                }
                edit.apply()
                appScope.launch { lanSyncAttempt?.invoke() }
            }
            // Supervised background startup tasks (zero main-thread I/O / Keystore / Telecom IPC).
            appScope.launch {
                VoiceNoteRecorder.sweepOrphanedTempFiles(app.cacheDir)
                runCatching {
                    if (crlSnapshotFile.isFile) crlCache.restoreSnapshot(crlSnapshotFile.readBytes())
                }
                if (com.svaka.messenger.security.attestation.CrlCache.shouldRefresh(crlCache, System.currentTimeMillis())) {
                    runCatching {
                        val fetcher = com.svaka.messenger.security.attestation.GoogleAttestationStatusFetcher(
                            fetchBytes = { url ->
                                val request = okhttp3.Request.Builder().url(url).get().build()
                                okhttp3.OkHttpClient().newCall(request).execute().use { resp ->
                                    check(resp.isSuccessful) { "attestation status HTTP ${resp.code}" }
                                    resp.body!!.bytes()
                                }
                            },
                        )
                        fetcher.refreshInto(crlCache)
                        runCatching { crlSnapshotFile.writeBytes(crlCache.encodeSnapshot()) }
                    }
                }
                runCatching { getOrInitTransportSeed() }
                runCatching { resolveLocalDeviceIdOnIo() }
                com.svaka.messenger.calls.SvakaConnectionService.registerPhoneAccount(app)
            }
            return services
        }

        private fun loadSettingsFromPrefs(prefs: SharedPreferences): SettingsUiState {
            val defaults = SettingsUiState()
            val lockMode = prefs.getString("lockMode", null)
                ?.let { runCatching { LockMode.valueOf(it) }.getOrNull() }
                ?: prefs.getString("mode", null)?.let { runCatching { LockMode.valueOf(it) }.getOrNull() }
                ?: defaults.lockMode
            val autoLockTimeoutMs = prefs.getString("autoLockTimeoutMs", null)?.toLongOrNull()
                ?.takeIf { LockTimeouts.isValid(it) }
                ?: defaults.autoLockTimeoutMs
            val lockOnBackground = prefs.getString("lockOnBackground", null)?.toBooleanStrictOrNull()
                ?: defaults.lockOnBackground
            val readReceiptsDefault = prefs.getString("readReceiptsDefault", null)?.toBooleanStrictOrNull()
                ?: defaults.readReceiptsDefault
            val typingIndicatorsDefault = prefs.getString("typingIndicatorsDefault", null)?.toBooleanStrictOrNull()
                ?: defaults.typingIndicatorsDefault
            val deliveryDetailPerDevice = prefs.getString("deliveryDetailPerDevice", null)?.toBooleanStrictOrNull()
                ?: defaults.deliveryDetailPerDevice
            val notificationPrivacy = prefs.getString("notificationPrivacy", null)
                ?.let { runCatching { NotificationPrivacyLevel.valueOf(it) }.getOrNull() }
                ?: defaults.notificationPrivacy
            val oledBlack = prefs.getString("oledBlack", null)?.toBooleanStrictOrNull()
                ?: defaults.oledBlack
            val amberAccent = prefs.getString("amberAccent", null)?.toBooleanStrictOrNull()
                ?: defaults.amberAccent
            val stunUrlsText = prefs.getString("stunUrlsText", null)?.take(512)
                ?: defaults.stunUrlsText
            val ntfyDistributorUrl = prefs.getString("ntfyDistributorUrl", null)?.take(1024)
                ?: defaults.ntfyDistributorUrl
            return SettingsUiState(
                readReceiptsDefault = readReceiptsDefault,
                typingIndicatorsDefault = typingIndicatorsDefault,
                deliveryDetailPerDevice = deliveryDetailPerDevice,
                notificationPrivacy = notificationPrivacy,
                lockMode = lockMode,
                autoLockTimeoutMs = autoLockTimeoutMs,
                lockOnBackground = lockOnBackground,
                oledBlack = oledBlack,
                amberAccent = amberAccent,
                stunUrlsText = stunUrlsText,
                ntfyDistributorUrl = ntfyDistributorUrl,
            )
        }

        private fun saveSettingsToPrefs(prefs: SharedPreferences, s: SettingsUiState) {
            prefs.edit()
                .putString("readReceiptsDefault", s.readReceiptsDefault.toString())
                .putString("typingIndicatorsDefault", s.typingIndicatorsDefault.toString())
                .putString("deliveryDetailPerDevice", s.deliveryDetailPerDevice.toString())
                .putString("notificationPrivacy", s.notificationPrivacy.name)
                .putString("lockMode", s.lockMode.name)
                .putString("autoLockTimeoutMs", s.autoLockTimeoutMs.toString())
                .putString("lockOnBackground", s.lockOnBackground.toString())
                .putString("oledBlack", s.oledBlack.toString())
                .putString("amberAccent", s.amberAccent.toString())
                .putString("stunUrlsText", s.stunUrlsText)
                .putString("ntfyDistributorUrl", s.ntfyDistributorUrl)
                .apply()
        }

        private fun firstSiteLocalIpv4(): String? = runCatching {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces()
            val list = ifaces.toList()
            for (ni in list) {
                val addrs = ni.inetAddresses.toList()
                for (a in addrs) {
                    if (!a.isLoopbackAddress && a is java.net.Inet4Address && a.isSiteLocalAddress) return a.hostAddress
                }
            }
            null
        }.getOrNull()

        private fun rootPublicSec1(km: DeviceRootKeyManager, alias: String = "svaka.device.root"): ByteArray {
            val der = km.readInfo(alias).publicKeyX509
            val pub = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(der))
            return P256.encode(pub).uncompressed
        }

        private data class AttachmentMeta(val filename: String, val mimeType: String, val plainSizeBytes: Long)

        private fun findAttachmentMeta(db: SvakaDatabase, blobId: String): AttachmentMeta? {
            for (row in db.messagingDao().attachmentMetaRows()) {
                val payload = row.payloadCbor ?: continue
                if (row.kind == 2) {
                    val m = runCatching { com.svaka.messenger.messaging.FileMetaPayload.decode(payload) }.getOrNull() ?: continue
                    if (m.blobId == blobId) return AttachmentMeta(m.filename, m.mimeType, m.plainSizeBytes)
                } else if (row.kind == 4) {
                    val m = runCatching { com.svaka.messenger.messaging.VoiceNoteMetaPayload.decode(payload) }.getOrNull() ?: continue
                    if (m.blobId == blobId) return AttachmentMeta("voice-note.m4a", m.mimeType, m.plainSizeBytes)
                }
            }
            return null
        }

        private fun buildRosterStateFromDb(db: SvakaDatabase): RosterStateView {
            val members = db.rosterDao().members().map {
                com.svaka.messenger.roster.RosterMemberView(
                    it.memberId, runCatching { MemberRole.fromWire(it.role) }.getOrDefault(MemberRole.MEMBER),
                    if (it.status == 1) com.svaka.messenger.roster.MemberStatus.ACTIVE else com.svaka.messenger.roster.MemberStatus.REMOVED,
                )
            }
            val devices = db.rosterDao().members().flatMap { m ->
                db.rosterDao().allDevicesOfMember(m.memberId).map { d ->
                    runCatching {
                        com.svaka.messenger.roster.RosterDeviceView(
                            d.deviceId, d.memberId, d.keystorePubkeySec1,
                            if (d.status == 1) com.svaka.messenger.roster.DeviceStatus.ACTIVE else com.svaka.messenger.roster.DeviceStatus.REVOKED,
                        )
                    }.getOrNull()
                }.filterNotNull()
            }
            return RosterStateView(
                members, devices,
                FamilyPolicy(1, 1, devices.firstOrNull()?.deviceId?.let { listOf(it) } ?: listOf(ByteArray(32) { 1 })),
                db.rosterDao().familyMeta()?.genesisHash ?: ByteArray(32),
            )
        }
    }
}
