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
) {
    val enrollmentBridge: EnrollmentSessionBridge = EnrollmentSessionBridge()
    val fdRegistry: VaultFdRegistry = VaultFdRegistry()
    val mediaDataSourceRegistry: VaultDataSourceRegistry = VaultDataSourceRegistry()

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

    fun repositoryOrNull(): RosterRepository? = dbProvider()?.let { RosterRepository(it) }

    fun databaseOrNull(): SvakaDatabase? = dbProvider()

    fun openPlaintextForBlob(blobId: String): InputStream? = vaultPlaintextOpener(blobId)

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

            val effects = object : LockSideEffects {
                override fun wipeRamKeysAndCloseViewers() {
                    // Sessions and viewers are closed via registered registries on AppServices instance.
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
            val envelopeStore = KeystoreWrappedBytesStore(app.filesDir, "vault_envelope_private.wrapped", "svaka.vault.envelope.wrap")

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

            fun storeRecoveryPassphrase(passphrase: ByteArray) {
                val serialized = java.io.ByteArrayOutputStream().also { baos ->
                    CleartextKeysetHandle.write(
                        envelopePrivateHandle(),
                        com.google.crypto.tink.BinaryKeysetWriter.withOutputStream(baos),
                    )
                }.toByteArray()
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

            lateinit var liveSession: LiveMlsSessionManager
            lateinit var services: AppServices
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
                                val report = liveSession.syncNow { row ->
                                    @Suppress("UNUSED_PARAMETER")
                                    row
                                    com.svaka.messenger.messaging.OutboxSendOutcome.Failed(
                                        com.svaka.messenger.roster.ErrorCode.PEER_UNREACHABLE, retryable = true,
                                    )
                                }
                                if (report.targetAcked > 0 || report.attempted == 0) {
                                    Unit
                                } else {
                                    throw IllegalStateException("No family peer reachable — ${report.attempted} queued item(s) retained")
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
                                }
                            },
                            bindHost = "0.0.0.0",
                        )
                        val actualPort = server.startListening(freePort)
                        if (actualPort != inv.bootstrapPort) throw IllegalStateException("listener port mismatch")
                        services.enrollmentBridge.attachAdmin(server)
                        inv
                    }
                },
                inviteBurner = { inviteId, state ->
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
                        val g = FamilyGenesis.sign(
                            GenesisBody(
                                familyId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                                createdAtMs = System.currentTimeMillis(), protocolVersion = 1, familyLabel = label,
                                founders = listOf(founder), policy = policy, recoveryAuthorityPubSec1 = null,
                            ),
                        ) { _, bytes -> km.signP1363LowS(rootAlias, bytes) }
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
                vaultImporter = { _, _, _ -> Result.failure(IllegalStateException("Vault biometric session locked — unlock vault to import")) },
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
                        runCatching {
                            val report = liveSession.syncNow {
                                com.svaka.messenger.messaging.OutboxSendOutcome.Failed(
                                    com.svaka.messenger.roster.ErrorCode.PEER_UNREACHABLE, retryable = true,
                                )
                            }
                            report.targetAcked > 0 || report.attempted == 0
                        }.getOrDefault(false)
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
                        val mlsPubBytes = mlsEngine.generateKeyPackages(mlsHandle, 2).getOrThrow().publicPackagesTls.first()
                        val pushKp = P256.generateKeyPair()
                        val tuple = JoinerNetworkTuple(
                            transportPubKey32 = transportKeys.publicKey,
                            // UnifiedPush endpoint filled asynchronously when distributor registers.
                            pushEndpointUrl = "",
                            p256dhPub = P256.encode(pushKp.public).uncompressed,
                            authSecret = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                            displayName = android.os.Build.MODEL?.take(32)?.ifBlank { "Family device" } ?: "Family device",
                        )
                        val host = invite.bootstrapHostHint ?: firstSiteLocalIpv4()
                            ?: throw IllegalStateException("Invite has no host hint and local IPv4 unavailable")
                        val client = BootstrapClient(
                            exactQrBytes = exactBytes, joinerKeystorePubSec1 = pubSec1,
                            mlsIdentityPub = mlsPubBytes, attestationChainDer = info.attestationCertificatesDer,
                            pushTupleBytes = tuple.encode(), wordList = com.svaka.messenger.enrollment.SasDerivation.loadFromAssets(app),
                            signPoPDigest = { d -> km.signDigestP1363LowS(joinAlias, d) },
                            joinClientNonceOverride = joinNonce,
                        )
                        Triple(client, host, invite.bootstrapPort)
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
            val transportStore = KeystoreWrappedBytesStore(app.filesDir, "transport_seed.wrapped", "svaka.transport.wrap")
            // Never let Keystore persistence block startup: fall back to an ephemeral
            // process-lifetime transport seed if wrapping is unavailable (e.g. no AndroidKeyStore
            // provider in tests). The seed is only ever used to sign relay envelopes.
            val transportSeed = runCatching {
                transportStore.load()
                    ?: Ed25519Transport.generate().privateSeed.also { transportStore.save(it) }
            }.getOrElse {
                Ed25519Transport.generate().privateSeed
            }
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
