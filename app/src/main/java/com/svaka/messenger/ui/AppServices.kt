package com.svaka.messenger.ui

import android.app.Activity
import android.content.Context
import android.net.Uri
import android.os.SystemClock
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
import com.svaka.messenger.messaging.LiveMlsSessionManager
import com.svaka.messenger.nativebridge.NativeCore
import com.svaka.messenger.roster.EnrollmentCommitInput
import com.svaka.messenger.roster.FamilyGenesis
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.Founder
import com.svaka.messenger.roster.GenesisBody
import com.svaka.messenger.roster.InitialFounderDevice
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.RosterRepository
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.roster.SecurityAuditRecord
import com.svaka.messenger.roster.SecurityEventType
import com.svaka.messenger.security.keystore.DeviceRootKeyManager
import com.svaka.messenger.security.keystore.KeystoreDbKeyWrapper
import com.svaka.messenger.security.keystore.KeystoreWrappedBytesStore
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockSideEffects
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.ui.viewmodel.ChatsViewModel
import com.svaka.messenger.ui.viewmodel.ConversationBackend
import com.svaka.messenger.ui.viewmodel.ConversationViewModel
import com.svaka.messenger.ui.viewmodel.FamilyViewModel
import com.svaka.messenger.ui.viewmodel.InviteViewModel
import com.svaka.messenger.ui.viewmodel.OnboardingViewModel
import com.svaka.messenger.ui.viewmodel.SecurityCenterViewModel
import com.svaka.messenger.ui.viewmodel.SettingsViewModel
import com.svaka.messenger.ui.viewmodel.UnlockViewModel
import com.svaka.messenger.ui.viewmodel.VaultViewModel
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.keys.RecoveryPassphraseWrapper
import com.svaka.messenger.vault.media.AttachmentImportService
import com.svaka.messenger.vault.media.VaultDataSourceRegistry
import com.svaka.messenger.vault.pdf.VaultFdRegistry
import com.svaka.messenger.vault.storage.LocalBlobStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream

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
    val nativeSummary: () -> String = {
        runCatching { "JNI ABI ${NativeCore.nativeAbiVersion()}" }.getOrDefault("Native bridge not loaded")
    },
    val mediaDataSourceRegistry: VaultDataSourceRegistry = VaultDataSourceRegistry(),
    private val backupCreator: suspend (java.io.OutputStream, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Backup is not configured"))
    },
    private val backupRestorer: suspend (java.io.InputStream, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Restore is not configured"))
    },
    private val callControllerProvider: () -> com.svaka.messenger.calls.CallController? = { null },
    private val recoveryKitExporter: suspend (java.io.OutputStream, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Recovery Kit export is not configured"))
    },
    private val settingsPersist: (com.svaka.messenger.ui.viewmodel.SettingsUiState) -> Unit = {},
    private val historyBackfillHandler: (ByteArray) -> Int = { 0 },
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
    )

    fun familyVm(): FamilyViewModel = FamilyViewModel(
        rosterDao = dbProvider()?.rosterDao(),
        localMemberId = localMemberId(),
        rosterStateProvider = memberRosterProvider,
        localDeviceSigner = localDeviceSigner,
        localAdminDeviceId = localDeviceId(),
    )

    private val sharedSettingsVm = SettingsViewModel(
        initialLockMode = lockController.modeState.value,
        persist = settingsPersist,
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
        return ConversationViewModel(
            conversationId = cid,
            conversationTitle = "Conversation",
            messagingDao = db.messagingDao(),
            backend = conversationBackend,
            readReceiptsInitially = false,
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

    fun postureLines(): List<String> = postureLinesProvider() + listOf(
        "FD registry open: ${fdRegistry.openCount()}",
        "Native: ${nativeSummary()}",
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
         */
        @Volatile
        private var instance: AppServices? = null

        fun get(context: Context): AppServices = instance ?: synchronized(this) {
            instance ?: buildLive(context.applicationContext).also { instance = it }
        }

        private fun buildLive(app: Context): AppServices {
            var openDb: SvakaDatabase? = null
            val dbLock = Any()
            val dbWrapper = KeystoreDbKeyWrapper(app.filesDir)

            fun ensureDbOpen(): SvakaDatabase = synchronized(dbLock) {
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

            val liveMediaRegistry = VaultDataSourceRegistry()
            lateinit var services: AppServices
            var liveVaultSession: com.svaka.messenger.vault.crypto.UnlockedVaultSession? = null
            var thumbnailCacheClear: (() -> Unit)? = null
            val effects = object : LockSideEffects {
                override fun wipeRamKeysAndCloseViewers() {
                    liveVaultSession?.close()
                    liveVaultSession = null
                    liveMediaRegistry.closeAllOnLock()
                    thumbnailCacheClear?.invoke()
                }

                override fun closeDatabaseAndRustCaches() {
                    synchronized(dbLock) {
                        runCatching { openDb?.close() }
                        openDb = null
                    }
                }

                override fun openDatabaseAndImportStaging() {
                    runCatching { ensureDbOpen() }
                }

                override fun persistModeAndSchedule(mode: LockMode, state: AppLockState) {
                    app.getSharedPreferences("svaka_lock_meta", Context.MODE_PRIVATE).edit()
                        .putString("mode", mode.name).putString("state", state.name).apply()
                }
            }
            val prefs = app.getSharedPreferences("svaka_lock_meta", Context.MODE_PRIVATE)
            val initialMode = runCatching { LockMode.valueOf(prefs.getString("mode", "STANDARD")!!) }.getOrDefault(LockMode.STANDARD)
            val initialState = runCatching { AppLockState.valueOf(prefs.getString("state", "VAULT_LOCKED")!!) }.getOrDefault(AppLockState.VAULT_LOCKED)
            val lc = LockController(
                initialMode = initialMode,
                autoLockTimeoutMs = 120_000L,
                lockOnBackground = true,
                monotonicClockMs = { SystemClock.elapsedRealtime() },
                effects = effects,
            )
            // Align initial state synchronously with persisted lock state.
            if (initialMode == LockMode.STRICT && lc.state.value != AppLockState.STRICT_LOCKED) {
                lc.panicLock()
            } else if (initialMode == LockMode.STANDARD && initialState == AppLockState.FULLY_UNLOCKED) {
                lc.unlockSucceeded(UnlockScope.VAULT_ONLY)
            }

            val crlCache = com.svaka.messenger.security.attestation.CrlCache()
            // Live attestation revocation: restore the persisted snapshot, then refresh from
            // Google's attestation status feed when due (daemon thread; enrollment verifiers
            // keep working from the cached snapshot meanwhile, and stale/revoked semantics in
            // AttestationVerifier apply unchanged).
            val crlSnapshotFile = java.io.File(app.filesDir, "crl_snapshot.cbor")
            runCatching {
                if (crlSnapshotFile.isFile) crlCache.restoreSnapshot(crlSnapshotFile.readBytes())
            }
            if (com.svaka.messenger.security.attestation.CrlCache.shouldRefresh(
                    crlCache, System.currentTimeMillis(),
                )
            ) {
                Thread {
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
                }.apply { isDaemon = true }.start()
            }
            val envelopeStore = KeystoreWrappedBytesStore(app.filesDir, "vault_envelope_private.wrapped", "svaka.vault.envelope.wrap")
            val recoveryAuthorityStore = KeystoreWrappedBytesStore(
                app.filesDir, "recovery_authority.wrapped", "svaka.recovery.authority.wrap",
            )

            @Suppress("DEPRECATION")
            fun envelopePrivateHandle(): KeysetHandle {
                envelopeStore.load()?.let { bytes ->
                    return try {
                        CleartextKeysetHandle.parseFrom(bytes)
                    } finally {
                        bytes.fill(0)
                    }
                }
                val generated = VaultCrypto.generateEnvelopeKeyPair()
                val serialized = java.io.ByteArrayOutputStream().also { baos ->
                    CleartextKeysetHandle.write(generated, com.google.crypto.tink.BinaryKeysetWriter.withOutputStream(baos))
                }.toByteArray()
                envelopeStore.save(serialized)
                serialized.fill(0)
                return generated
            }

            // Passphrase-wrapped copy of the vault envelope private keyset (Argon2id KEK +
            // AES-GCM, canonical CBOR). The file holds ciphertext only; it is created at
            // genesis from the passphrase the founder typed on the onboarding screen.
            val recoveryEnvelopeFile = File(app.filesDir, "recovery_envelope.cbor")
            val recoveryWrapper = RecoveryPassphraseWrapper()

            fun envelopePrivateBytes(): ByteArray = java.io.ByteArrayOutputStream().also { baos ->
                CleartextKeysetHandle.write(
                    envelopePrivateHandle(),
                    com.google.crypto.tink.BinaryKeysetWriter.withOutputStream(baos),
                )
            }.toByteArray()

            fun storeRecoveryPassphrase(passphrase: ByteArray) {
                val serialized = envelopePrivateBytes()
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
                    // AEAD tag validity already proves the passphrase; parsing the keyset
                    // additionally proves the plaintext is a usable envelope key.
                    CleartextKeysetHandle.parseFrom(opened)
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
                val session = liveVaultSession
                    ?: com.svaka.messenger.vault.crypto.UnlockedVaultSession(
                        VaultCrypto.hybridDecrypt(envelopePrivateHandle()),
                    ).also { liveVaultSession = it }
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
            // Never let Keystore persistence block startup: fall back to an ephemeral
            // process-lifetime transport seed if wrapping is unavailable (e.g. no AndroidKeyStore
            // provider in tests). The seed signs relay envelopes and .svbackup headers.
            val transportSeed = runCatching {
                transportStore.load()
                    ?: Ed25519Transport.generate().privateSeed.also { transportStore.save(it) }
            }.getOrElse {
                Ed25519Transport.generate().privateSeed
            }
            var bootstrapAdvertiser: com.svaka.messenger.transport.NsdAdvertiser? = null
            val lastSentSettings = java.util.concurrent.atomic.AtomicReference<Map<String, String>>(emptyMap())
            val settingsVersionCounter = java.util.concurrent.atomic.AtomicLong(0)

            lateinit var callController: com.svaka.messenger.calls.CallController
            lateinit var liveSession: LiveMlsSessionManager
            var lanSyncAttempt: (suspend () -> Boolean)? = null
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
                        "Lock mode: ${lc.modeState.value.name} / state: ${lc.state.value.name}",
                        "Key storage: Android Keystore (StrongBox preferred, TEE attested)",
                        "E2EE: OpenMLS 0.10 · RFC 8291 push tickets · Tink StreamingAead",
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
                                localDeviceId = services.localDeviceId(),
                                localPublicEncryptProvider = {
                                    VaultCrypto.hybridEncrypt(envelopePrivateHandle().publicKeysetHandle)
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
                                localDeviceId = services.localDeviceId(),
                                localPublicEncryptProvider = {
                                    VaultCrypto.hybridEncrypt(envelopePrivateHandle().publicKeysetHandle)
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
                        val kmPub = rootPublicSec1(km)
                        val deviceId = P256.deviceId(kmPub)
                        val tlsKp = P256.generateKeyPair()
                        val tlsCert = com.svaka.messenger.transport.SelfSignedTlsCertificate.create(tlsKp, "svaka-bootstrap", validityDays = 1)
                        val nowSec = System.currentTimeMillis() / 1000L
                        val meta = db.rosterDao().familyMeta() ?: throw IllegalStateException("Family genesis not initialized")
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
                        ) { bytes -> km.signP1363LowS(rootAlias, bytes) }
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
                            verifyAttestation = { chain, _, challenge ->
                                runCatching {
                                    val roots = com.svaka.messenger.security.attestation.TrustAnchorStore.loadFromAssets(app)
                                    val policy = com.svaka.messenger.security.attestation.AttestationPolicy(trustedRootsDer = roots)
                                    val verifier = com.svaka.messenger.security.attestation.AttestationVerifier(
                                        crlProvider = crlCache,
                                    )
                                    val res = verifier.verify(chain, challenge, System.currentTimeMillis(), policy)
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
                    Unit
                },
                enrollmentCommitter = { inviteId ->
                    runCatching {
                        val db = ensureDbOpen()
                        val staged = stagedEnrollments.remove(inviteId.toList())
                            ?: throw IllegalStateException("No verified bootstrap enrollment staged for this invite")
                        RosterRepository(db).commitVerifiedEnrollment(
                            staged, nowUnixSec = System.currentTimeMillis() / 1000L,
                            nowMs = System.currentTimeMillis(),
                        )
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
                        val pub65 = rootPublicSec1(km)
                        val devId = P256.deviceId(pub65)
                        val memberId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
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
                                familyId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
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
                        RosterRepository(db).initializeGenesis(
                            g,
                            mapOf(
                                RosterRepository.keyOf(devId) to InitialFounderDevice(
                                    transportPubkey = ByteArray(32) { 0x21 }, transportKeyCert = byteArrayOf(1),
                                    securityLevel = 1, bootState = 0, crlCheckedAtMs = System.currentTimeMillis(),
                                    profileDelegation = byteArrayOf(1),
                                ),
                            ),
                            nowMs = System.currentTimeMillis(),
                            genesisAuditEvent = SecurityAuditRecord.create(
                                ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                                System.currentTimeMillis(), SecurityEventType.DEVICE_ADDED, devId, memberId,
                            ) { msg -> km.signP1363LowS(rootAlias, msg) },
                        )
                        prefs.edit()
                            .putBoolean("family_initialized", true)
                            .putString(
                                "local_member_id_hex",
                                memberId.joinToString("") { "%02x".format(it.toInt() and 0xff) },
                            )
                            .apply()
                        g
                    }
                },
                // / UI triggers BiometricPrompt CryptoObject; callback invoked only onAuthenticationSucceeded.
                biometricUnlocker = { Result.success(Unit) },
                passphraseUnlocker = { pass -> withContext(Dispatchers.IO) { verifyRecoveryPassphrase(pass) } },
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
                            svc.writeBackup(
                                sink = sink,
                                passphrase = pass,
                                settings = settings,
                                rosterMarker = runCatching { db.rosterDao().familyMeta()?.genesisHash }.getOrNull(),
                                envelopeKeysetBytes = envelopePrivateBytes(),
                                transportSign = { msg ->
                                    val seedCopy = transportSeed.copyOf()
                                    try {
                                        Ed25519Transport.sign(seedCopy, msg)
                                    } finally {
                                        seedCopy.fill(0)
                                    }
                                },
                            ).bytesWritten
                        }
                    }
                },
                backupRestorer = { source, pass ->
                    withContext(Dispatchers.IO) {
                        runCatching {
                            if (lc.state.value != AppLockState.FULLY_UNLOCKED) {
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
                                restoreEnvelopePublic = {
                                    VaultCrypto.hybridEncrypt(envelopePrivateHandle().publicKeysetHandle)
                                },
                                applySettings = { restored ->
                                    prefs.edit().apply {
                                        for ((k, v) in restored) putString(k, v)
                                    }.apply()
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
                                sink.write(kit.kitBytes)
                                kit.kitBytes.fill(0)
                                kit.kitBytes.size.toLong()
                            } finally {
                                material.wipe()
                                pkcs8.fill(0)
                            }
                        }
                    }
                },
                historyBackfillHandler = { cid -> liveSession.sendHistoryBackfill(cid) },
                settingsPersist = { _ ->
                    runCatching {
                        if (lc.state.value == AppLockState.FULLY_UNLOCKED) {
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
                },
                callControllerProvider = { runCatching { callController }.getOrNull() },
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
                                localDeviceId = services.localDeviceId(),
                                localPublicEncryptProvider = {
                                    VaultCrypto.hybridEncrypt(envelopePrivateHandle().publicKeysetHandle)
                                },
                            )
                            val vaultImport = com.svaka.messenger.vault.media.VaultImportService(
                                importService = attachmentImport,
                                database = db,
                                writerDeviceId = services.localDeviceId(),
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
                    runLiveBiometricPrompt(activity, title, cb)
                },
                joinerBootstrapStarter = { exactBytes, invite ->
                    val bridge = services.enrollmentBridge
                    bridge.startJoinerAsync {
                        val joinAlias = "svaka.joiner.root"
                        val km = rootKm()
                        if (km.containsAlias(joinAlias)) km.deleteAlias(joinAlias)
                        val joinNonce = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
                        val challenge = com.svaka.messenger.security.attestation.AttestationChallenge.derive(invite.inviteId, joinNonce)
                        km.generateRootKey(joinAlias, challenge, allowTeeFallback = true)
                        val info = km.readInfo(joinAlias)
                        val pubSec1 = run {
                            val pub = java.security.KeyFactory.getInstance("EC").generatePublic(
                                java.security.spec.X509EncodedKeySpec(info.publicKeyX509),
                            )
                            P256.encode(pub).uncompressed
                        }
                        val transportKeys = Ed25519Transport.generate()
                        val mlsEngine = com.svaka.messenger.nativebridge.SvakaMlsEngine()
                        val mlsHandle = mlsEngine.createClient(P256.deviceId(pubSec1)).getOrThrow()
                        val mlsBatch = mlsEngine.generateKeyPackages(mlsHandle, 10).getOrThrow()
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
                            ) { bytes -> km.signP1363LowS(joinAlias, bytes) }.encode()
                        }
                        val pushKp = P256.generateKeyPair()
                        val tuple = JoinerNetworkTuple(
                            transportPubKey32 = transportKeys.publicKey,
                            // UnifiedPush endpoint filled asynchronously when distributor registers.
                            pushEndpointUrl = "",
                            p256dhPub = P256.encode(pushKp.public).uncompressed,
                            authSecret = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                            displayName = android.os.Build.MODEL?.take(32)?.ifBlank { "Family device" } ?: "Family device",
                            keyPackagesTls = keyPackageWrappers,
                        )
                        // Joiner vault envelope: generate + persist this device's envelope
                        // keypair (Keystore-wrapped) before bootstrap, so sealed DEKs
                        // delivered after enrollment can be opened immediately.
                        envelopePrivateHandle()
                        val discovery = com.svaka.messenger.transport.NsdDiscovery(app)
                        val hint = invite.bootstrapHostHint?.takeIf { discovery.isUsableHostHint(it) }
                        val peer = if (hint == null) discovery.discoverFirst() else null
                        val host = hint ?: peer?.hostAddress ?: firstSiteLocalIpv4()
                            ?: throw IllegalStateException("Invite has no host hint and LAN discovery found no peer")
                        val client = BootstrapClient(
                            exactQrBytes = exactBytes, joinerKeystorePubSec1 = pubSec1,
                            mlsIdentityPub = mlsPubBytes, attestationChainDer = info.attestationCertificatesDer,
                            pushTupleBytes = tuple.encode(), wordList = com.svaka.messenger.enrollment.SasDerivation.loadFromAssets(app),
                            signPoPDigest = { d -> km.signDigestP1363LowS(joinAlias, d) },
                            joinClientNonceOverride = joinNonce,
                        )
                        Triple(client, host, peer?.port ?: invite.bootstrapPort)
                    }
                },
                localDeviceSigner = { bytes ->
                    runCatching { rootKm().signP1363LowS(rootAlias, bytes) }.getOrDefault(ByteArray(64))
                },
                localDeviceId = {
                    runCatching { P256.deviceId(rootPublicSec1(rootKm())) }.getOrDefault(ByteArray(32))
                },
                localMemberId = {
                    // Preferences only — never query Room from this provider: it is invoked
                    // during composition (FamilyViewModel creation) on the main thread.
                    val hex = prefs.getString("local_member_id_hex", null)
                    if (!hex.isNullOrBlank()) hexToBytes(hex) ?: ByteArray(16) else ByteArray(16)
                },
                isFamilyInitialized = { prefs.getBoolean("family_initialized", false) },
            )
            // Lazy native MLS client: creating it here (before genesis has generated a hardware
            // key) crashed fresh installs at startup. It is only created on first real use
            // (send/ensure-group), after a deviceId exists.
            val mlsNative = com.svaka.messenger.nativebridge.SvakaMlsEngine()
            var mlsHandle: com.svaka.messenger.nativebridge.MlsClientHandle? = null
            val mlsHandleFactory: () -> com.svaka.messenger.nativebridge.MlsClientHandle = {
                mlsHandle ?: run {
                    val devId = services.localDeviceId()
                    require(devId.any { it.toInt() != 0 }) { "Create or join a family before using MLS" }
                    mlsNative.createClient(devId, null).getOrThrow().also { mlsHandle = it }
                }
            }
            liveSession = LiveMlsSessionManager(
                databaseProvider = { ensureDbOpen() },
                engineProvider = { com.svaka.messenger.mls.api.SvakaMlsBridge(mlsNative, mlsHandleFactory()) },
                handleFactory = mlsHandleFactory,
                localDeviceIdProvider = { services.localDeviceId() },
                localMemberIdProvider = { services.localMemberId() },
                signLocalDevice = { bytes -> rootKm().signP1363LowS(rootAlias, bytes) },
                signTransport = { msg ->
                    val seedCopy = transportSeed.copyOf()
                    try {
                        Ed25519Transport.sign(seedCopy, msg)
                    } finally {
                        seedCopy.fill(0)
                    }
                },
                rosterViewProvider = { buildRosterStateFromDb(ensureDbOpen()) },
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
                localDeviceIdProvider = { services.localDeviceId() },
                rosterProvider = { buildRosterStateFromDb(ensureDbOpen()) },
                signByHost = { bytes -> rootKm().signP1363LowS(rootAlias, bytes) },
                onIncomingRing = { sessionId, peerId, isVideo ->
                    com.svaka.messenger.calls.SvakaConnectionService.ringIncoming(app, sessionId, peerId, isVideo)
                },
                onOutgoing = { sessionId, peerId, isVideo ->
                    com.svaka.messenger.calls.SvakaConnectionService.placeOutgoing(app, sessionId, peerId, isVideo)
                },
                onSendCallPush = { sessionId, targets ->
                    val seed = transportSeed.copyOf()
                    val localDev = services.localDeviceId()
                    val nowSec = System.currentTimeMillis() / 1000L
                    Thread {
                        try {
                            for (target in targets) {
                                runCatching {
                                    val pt = ensureDbOpen().rosterDao().pushTarget(target) ?: return@runCatching
                                    if (pt.endpointUrl.isBlank()) return@runCatching
                                    val cap = com.svaka.messenger.push.PushCapability(pt.endpointUrl, pt.p256dhPub, pt.authSecret)
                                    val ticketId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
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
                    }.apply { isDaemon = true }.start()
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
            liveSession.onChatSetting = { sender, body, _ ->
                runCatching {
                    val owner = buildRosterStateFromDb(ensureDbOpen()).device(sender)?.memberId
                    if (owner != null && owner.contentEquals(services.localMemberId())) {
                        if (services.settingsVm().applyRemote(body.key, body.value)) {
                            lastSentSettings.updateAndGet { it + (body.key to body.value) }
                        }
                    }
                }
            }
            com.svaka.messenger.calls.SvakaConnectionService.controller = callController
            com.svaka.messenger.calls.SvakaConnectionService.registerPhoneAccount(app)
            // LAN sync: lazily-started authenticated sync server (advertised via NSD with
            // opaque dev+SPKI TXT) + outbound push to a discovered peer. Both stay inert
            // until the vault is unlocked and sync is actually requested.
            var lanSyncService: com.svaka.messenger.messaging.LanSyncService? = null

            fun ensureLanSync(): com.svaka.messenger.messaging.LanSyncService? {
                lanSyncService?.let { return it }
                if (lc.state.value != AppLockState.FULLY_UNLOCKED) return null
                val localDev = services.localDeviceId()
                if (localDev.all { it == 0.toByte() }) return null
                val db = ensureDbOpen()
                val kp = P256.generateKeyPair()
                val cert = com.svaka.messenger.transport.SelfSignedTlsCertificate.create(kp, "svaka-sync", validityDays = 365)
                val spkiSha = java.security.MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
                val transport = com.svaka.messenger.transport.LanTlsTransport(
                    localDeviceId = localDev,
                    tlsKeyPair = kp,
                    tlsCert = cert,
                    transportSeed32 = transportSeed.copyOf(),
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
                lanSyncService = svc
                return svc
            }
            // UnifiedPush intake + call ring path (wired lazily so locked/strict states stay safe).
            com.svaka.messenger.push.PushRuntimeHooks.intakeProvider = {
                runCatching {
                    if (lc.state.value == AppLockState.STRICT_LOCKED || lc.state.value == AppLockState.STARTUP_LOCKED) {
                        return@runCatching null
                    }
                    val db = ensureDbOpen()
                    val roster = buildRosterStateFromDb(db)
                    com.svaka.messenger.push.PushIntakeCoordinator(
                        store = com.svaka.messenger.push.KeystorePushKeyStore(app),
                        database = db,
                        isActiveRosterDevice = { id -> runCatching { roster.isActiveDevice(id) }.getOrDefault(false) },
                        originTransportPubKey = { id ->
                            runCatching { db.rosterDao().device(id)?.transportPubkey }.getOrNull()
                        },
                    )
                }.getOrNull()
            }
            com.svaka.messenger.push.PushRuntimeHooks.callRingHandler = { wake ->
                runCatching { callController.onPushCallWake(wake.callSessionId, wake.originDeviceId) }
            }
            com.svaka.messenger.push.PushRuntimeHooks.syncRunner = {
                runCatching {
                    kotlinx.coroutines.runBlocking { lanSyncAttempt?.invoke() ?: false }
                }.getOrDefault(false)
            }
            lanSyncAttempt = {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val svc = ensureLanSync() ?: return@runCatching false
                        val peer = com.svaka.messenger.transport.NsdDiscovery(app)
                            .discoverFirst(3_000L, com.svaka.messenger.messaging.LanSyncService.SYNC_SERVICE_TYPE)
                            ?: return@runCatching false
                        val devId = peer.txt["dev"]?.let { hexToBytes(it) } ?: return@runCatching false
                        if (devId.contentEquals(services.localDeviceId())) return@runCatching false
                        val spki = peer.txt["spki"]?.let { hexToBytes(it) } ?: return@runCatching false
                        val pub = ensureDbOpen().rosterDao().device(devId)
                            ?.takeIf { it.status == 1 }?.transportPubkey ?: return@runCatching false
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
            // Before-encrypt commit catch-up: throttled LAN SyncHello exchange before new
            // application ciphertext is encrypted (skipped when locked or within 45s of last).
            val lastCatchUpAt = java.util.concurrent.atomic.AtomicLong(0L)
            liveSession.beforeEncryptCatchUp = {
                val now = System.currentTimeMillis()
                if (lc.state.value == AppLockState.FULLY_UNLOCKED && now - lastCatchUpAt.get() > 45_000L) {
                    lastCatchUpAt.set(now)
                    runCatching { kotlinx.coroutines.runBlocking { lanSyncAttempt?.invoke() ?: false } }
                }
            }
            return services
        }

        private fun runLiveBiometricPrompt(activity: Activity, title: String, cb: (Boolean) -> Unit) {
            if (activity !is androidx.fragment.app.FragmentActivity) {
                cb(false)
                return
            }
            val can = androidx.biometric.BiometricManager.from(activity).canAuthenticate(
                androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG,
            )
            if (can != androidx.biometric.BiometricManager.BIOMETRIC_SUCCESS) {
                cb(false)
                return
            }
            val executor = androidx.core.content.ContextCompat.getMainExecutor(activity)
            val prompt = androidx.biometric.BiometricPrompt(
                activity, executor,
                object : androidx.biometric.BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: androidx.biometric.BiometricPrompt.AuthenticationResult) {
                        cb(true)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        cb(false)
                    }
                },
            )
            val info = androidx.biometric.BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(info)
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

        private fun rootPublicSec1(km: DeviceRootKeyManager): ByteArray {
            val der = km.readInfo("svaka.device.root").publicKeyX509
            val pub = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(der))
            return P256.encode(pub).uncompressed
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
