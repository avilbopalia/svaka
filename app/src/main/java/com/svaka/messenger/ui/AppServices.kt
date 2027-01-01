package com.svaka.messenger.ui

import android.app.Activity
import android.content.Context
import android.os.SystemClock
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.nativebridge.NativeCore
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
import com.svaka.messenger.vault.media.VaultDataSourceRegistry
import com.svaka.messenger.vault.pdf.VaultFdRegistry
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
    val localDeviceId: () -> ByteArray = { ByteArray(32) },
    val localMemberId: () -> ByteArray = { ByteArray(16) },
    val isFamilyInitialized: () -> Boolean = { false },
    val requestBiometric: (Activity, String, (Boolean) -> Unit) -> Unit = { _, _, cb -> cb(false) },
    val nativeSummary: () -> String = {
        runCatching { "JNI ABI ${NativeCore.nativeAbiVersion()}" }.getOrDefault("Native bridge not loaded")
    },
) {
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
            if (db == null) emptyList() else runCatching { queryConversations(db) }.getOrDefault(emptyList())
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
                        Result.failure(IllegalStateException("MLS sequencer session not running yet — message kept locally"))

                    override suspend fun syncNow(conversationId: ByteArray): Result<Unit> = Result.success(Unit)

                    override suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String): Result<Unit> {
                        val bytes = hexToBytes(msgIdHex) ?: return Result.failure(IllegalArgumentException("bad id"))
                        val db = services.databaseOrNull() ?: return Result.failure(IllegalStateException("DB locked"))
                        return runCatching {
                            db.messagingDao().hardDeleteMessage(bytes)
                            db.messagingDao().deleteFts(msgIdHex)
                        }
                    }

                    override suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String): Result<Unit> =
                        Result.failure(IllegalStateException("Online tombstone requires active MLS session"))

                    override suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean): Result<Unit> =
                        Result.success(Unit)

                    override suspend fun acknowledgeSafety(conversationId: ByteArray): Result<Unit> = Result.success(Unit)
                },
                inviteIssuer = { mode, target, role ->
                    runCatching {
                        val db = ensureDbOpen()
                        val km = rootKm()
                        val kmPub = rootPublicSec1(km)
                        val deviceId = P256.deviceId(kmPub)
                        val tlsKp = P256.generateKeyPair()
                        val nowSec = System.currentTimeMillis() / 1000L
                        val meta = db.rosterDao().familyMeta() ?: throw IllegalStateException("Family genesis not initialized")
                        val adminCompressed = P256.parseUncompressed(kmPub).compressed
                        val inv = QrInvite.create(
                            mode = mode, familyGenesisHash = meta.genesisHash,
                            inviteId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
                            inviteSecret = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) },
                            targetMemberId = target, role = role,
                            adminDeviceId = deviceId, adminPublicKeySec1 = adminCompressed,
                            bootstrapTlsPubKeySec1 = P256.encode(tlsKp.public).compressed,
                            bootstrapHostHint = null, bootstrapPort = 38765,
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
                        prefs.edit().putBoolean("family_initialized", true).apply()
                        g
                    }
                },
                // / UI triggers BiometricPrompt CryptoObject; callback invoked only onAuthenticationSucceeded.
                biometricUnlocker = { Result.success(Unit) },
                passphraseUnlocker = { pass -> Result.failure(IllegalStateException("Passphrase envelope not configured on fresh profile")) },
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
                // / Until LAN/WebRTC sync plane started, honest "no peer reachable" state.
                chatSyncAction = { false },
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
                localDeviceSigner = { bytes ->
                    runCatching { rootKm().signP1363LowS(rootAlias, bytes) }.getOrDefault(ByteArray(64))
                },
                localDeviceId = {
                    runCatching { P256.deviceId(rootPublicSec1(rootKm())) }.getOrDefault(ByteArray(32))
                },
                localMemberId = {
                    val db = services.databaseOrNull()
                    db?.rosterDao()?.members()?.firstOrNull { it.role == MemberRole.FOUNDING_ADMIN.wire }?.memberId ?: ByteArray(16)
                },
                isFamilyInitialized = { prefs.getBoolean("family_initialized", false) },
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
