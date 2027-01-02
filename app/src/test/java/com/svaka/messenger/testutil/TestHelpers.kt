package com.svaka.messenger.testutil

import android.content.Context
import androidx.room.Room
import com.svaka.messenger.calls.AudioRoute
import com.svaka.messenger.calls.CallController
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.ipc.CallProcessEngine
import com.svaka.messenger.ipc.ICallProcessCallback
import com.svaka.messenger.ipc.ISyncNetCallback
import com.svaka.messenger.ipc.SyncNetProcessEngine
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.GroupMeta
import com.svaka.messenger.nativebridge.KeyPackageBatch
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.nativebridge.StagedTxToken
import com.svaka.messenger.roster.FamilyGenesis
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.Founder
import com.svaka.messenger.roster.GenesisBody
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockSideEffects
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.ui.AppServices
import com.svaka.messenger.ui.viewmodel.ChatSummaryRow
import com.svaka.messenger.ui.viewmodel.ConversationBackend
import com.svaka.messenger.ui.viewmodel.SettingsUiState
import java.security.KeyPair
import java.security.MessageDigest

object TestHelpers {
    fun deterministicBytes(size: Int, seedByte: Int): ByteArray =
        ByteArray(size) { i -> ((seedByte + i * 31) and 0xff).toByte() }

    /** Fast deterministic KDF for JVM backup tests (avoids native Argon2 JNI dependency). */
    fun jvmTestKdf(
        passphrase: ByteArray,
        salt: ByteArray,
        params: Argon2Params,
        outLen: Int,
    ): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val out = ByteArray(outLen)
        var offset = 0
        var counter = 0
        while (offset < outLen) {
            md.reset()
            md.update(passphrase)
            md.update(salt)
            md.update(params.memoryKiB.toString().toByteArray(Charsets.UTF_8))
            md.update(params.iterations.toString().toByteArray(Charsets.UTF_8))
            md.update(counter.toByte())
            val block = md.digest()
            val take = minOf(block.size, outLen - offset)
            System.arraycopy(block, 0, out, offset, take)
            offset += take
            counter++
        }
        return out
    }

    fun createInMemoryDb(context: Context): SvakaDatabase =
        Room.inMemoryDatabaseBuilder(context, SvakaDatabase::class.java)
            .allowMainThreadQueries()
            .build()

    fun makeSignedGenesis(
        founderKeyPair: KeyPair = P256.generateKeyPair(),
        recoveryKeyPair: KeyPair? = P256.generateKeyPair(),
        familyLabel: String = "Test Family",
        displayName: String = "Founder",
        createdAtMs: Long = 1_700_000_000_000L,
    ): FamilyGenesis {
        val pub = P256.encode(founderKeyPair.public).uncompressed
        val devId = P256.deviceId(pub)
        val memberId = deterministicBytes(16, 0x11)
        val founder = Founder(devId, memberId, pub, displayName)
        val recPub = recoveryKeyPair?.let { P256.encode(it.public).uncompressed }
        val body = GenesisBody(
            familyId = deterministicBytes(16, 0x22),
            createdAtMs = createdAtMs,
            protocolVersion = GenesisBody.PROTOCOL_VERSION,
            familyLabel = familyLabel,
            founders = listOf(founder),
            policy = FamilyPolicy(1, 1, listOf(devId)),
            recoveryAuthorityPubSec1 = recPub,
        )
        return FamilyGenesis.sign(body) { _, signingBytes ->
            P256.signRaw(founderKeyPair.private, signingBytes)
        }
    }

    fun makeTestAppServices(
        context: Context,
        db: SvakaDatabase? = null,
        initialMode: LockMode = LockMode.STANDARD,
        familyInitialized: Boolean = false,
        lockEffects: FakeLockSideEffects = FakeLockSideEffects(),
        monotonicClockMs: () -> Long = { 10_000L },
        genesisCreator: suspend (String, String, Boolean, ByteArray) -> Result<FamilyGenesis> = { lbl, name, _, _ ->
            Result.success(makeSignedGenesis(familyLabel = lbl, displayName = name))
        },
        biometricUnlocker: suspend (UnlockScope) -> Result<Unit> = { Result.success(Unit) },
        passphraseUnlocker: suspend (ByteArray) -> Result<Unit> = { Result.success(Unit) },
        requestBiometric: (android.app.Activity, String, (Boolean) -> Unit) -> Unit = { _, _, cb -> cb(true) },
        initialSettings: SettingsUiState? = null,
        settingsPersist: (SettingsUiState) -> Unit = {},
        usbSyncExporter: suspend (android.net.Uri) -> Result<Long> = { Result.success(64L) },
        usbSyncImporter: suspend (android.net.Uri) -> Result<Int> = { Result.success(2) },
        callControllerProvider: () -> CallController? = { null },
        rosterProvider: () -> RosterStateView = {
            val kp = P256.generateKeyPair()
            val pub = P256.encode(kp.public).uncompressed
            val dev = P256.deviceId(pub)
            RosterStateView(emptyList(), emptyList(), FamilyPolicy(1, 1, listOf(dev)), ByteArray(32))
        },
    ): AppServices {
        val lockController = LockController(
            initialMode = initialMode,
            autoLockTimeoutMs = 120_000L,
            lockOnBackground = true,
            monotonicClockMs = monotonicClockMs,
            effects = lockEffects,
        )
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public)
        val devId = P256.deviceId(pub.uncompressed)
        val memberId = deterministicBytes(16, 0x44)
        val backend = object : ConversationBackend {
            override suspend fun sendText(conversationId: ByteArray, text: String) = Result.success(Unit)

            override suspend fun syncNow(conversationId: ByteArray) = Result.success(Unit)

            override suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String) = Result.success(Unit)

            override suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String) = Result.success(Unit)

            override suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean) = Result.success(Unit)

            override suspend fun acknowledgeSafety(conversationId: ByteArray) = Result.success(Unit)
        }
        return AppServices(
            context = context,
            lockController = lockController,
            dbProvider = { db },
            postureLinesProvider = { listOf("Test posture") },
            conversationBackend = backend,
            inviteIssuer = { mode, target, role ->
                val tlsKp = P256.generateKeyPair()
                val tlsPub = P256.encode(tlsKp.public).compressed
                Result.success(
                    QrInvite.create(
                        mode = mode,
                        familyGenesisHash = deterministicBytes(32, 0x05),
                        inviteId = deterministicBytes(16, 0x06),
                        inviteSecret = deterministicBytes(32, 0x07),
                        targetMemberId = target,
                        role = role,
                        adminDeviceId = devId,
                        adminPublicKeySec1 = pub.compressed,
                        bootstrapTlsPubKeySec1 = tlsPub,
                        bootstrapHostHint = "192.168.1.10",
                        bootstrapPort = 4443,
                        issuedAtUnixSec = 1_700_000_000L,
                        expiryUnixSec = 1_700_000_300L,
                    ) { P256.signRaw(kp.private, it) },
                )
            },
            inviteBurner = { _, _ -> },
            enrollmentCommitter = { Result.success(Unit) },
            genesisCreator = genesisCreator,
            biometricUnlocker = biometricUnlocker,
            passphraseUnlocker = passphraseUnlocker,
            vaultImporter = { _, _, _ -> Result.success("doc.pdf") },
            chatSearchBackend = { emptyList<ChatSummaryRow>() },
            chatSyncAction = { true },
            memberRosterProvider = rosterProvider,
            localDeviceSigner = { P256.signRaw(kp.private, it) },
            localDeviceId = { devId },
            localMemberId = { memberId },
            isFamilyInitialized = { familyInitialized },
            requestBiometric = requestBiometric,
            initialSettings = initialSettings,
            settingsPersist = settingsPersist,
            usbSyncExporter = usbSyncExporter,
            usbSyncImporter = usbSyncImporter,
            callControllerProvider = callControllerProvider,
        )
    }
}

class FakeLockSideEffects : LockSideEffects {
    val calls = ArrayList<String>()

    override fun wipeRamKeysAndCloseViewers() {
        calls += "wipeRam"
    }

    override fun closeDatabaseAndRustCaches() {
        calls += "closeDb"
    }

    override fun openDatabaseAndImportStaging() {
        calls += "openDb"
    }

    override fun persistModeAndSchedule(mode: LockMode, state: AppLockState) {
        calls += "persist:${mode.name}:${state.name}"
    }
}

class FakeMlsEngine : MlsEngine {
    val committedTokens = ArrayList<Long>()
    val abortedTokens = ArrayList<Long>()
    val reloadedGroups = ArrayList<Pair<ByteArray, Long>>()
    var commitResultOverride: ((StagedTxToken) -> Result<GroupMeta>)? = null
    var reloadResultOverride: ((ByteArray, Long, ByteArray) -> Result<GroupMeta>)? = null

    override fun createClient(deviceId: ByteArray, initialStateBlob: ByteArray?): Result<MlsClientHandle> =
        Result.success(MlsClientHandle(1L))

    override fun closeClient(handle: MlsClientHandle) = Unit

    override fun generateKeyPackages(handle: MlsClientHandle, count: Int): Result<KeyPackageBatch> =
        Result.failure(UnsupportedOperationException("unused in fake"))

    override fun stageCreateGroup(
        handle: MlsClientHandle,
        groupId: ByteArray,
        initialMembersSignedKeyPackages: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("unused in fake"))

    override fun stageJoinFromWelcome(
        handle: MlsClientHandle,
        welcomeMlsBytes: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("unused in fake"))

    override fun stageOutgoingApplication(
        handle: MlsClientHandle,
        groupId: ByteArray,
        plaintext: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("unused in fake"))

    override fun stageProcessIncoming(
        handle: MlsClientHandle,
        groupId: ByteArray,
        mlsMessageBytes: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("unused in fake"))

    override fun stageAddMembers(
        handle: MlsClientHandle,
        groupId: ByteArray,
        signedKeyPackagesCanonical: List<ByteArray>,
        expectedDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("unused in fake"))

    override fun stageRemoveDevices(
        handle: MlsClientHandle,
        groupId: ByteArray,
        targetDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("unused in fake"))

    override fun stageSelfUpdate(
        handle: MlsClientHandle,
        groupId: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> = Result.failure(UnsupportedOperationException("unused in fake"))

    override fun commitStaged(handle: MlsClientHandle, txToken: StagedTxToken): Result<GroupMeta> {
        committedTokens += txToken.token
        commitResultOverride?.let { return it(txToken) }
        return Result.success(
            GroupMeta(
                groupId = ByteArray(32),
                epoch = 1uL,
                storageVersion = txToken.token,
                lastCommitSeq = 0L,
                lastCommitHash = ByteArray(32),
                leafDeviceIds = emptyList(),
            ),
        )
    }

    override fun abortStaged(handle: MlsClientHandle, txToken: StagedTxToken) {
        abortedTokens += txToken.token
    }

    override fun reloadGroupFromStorage(
        handle: MlsClientHandle,
        groupId: ByteArray,
        storageVersion: Long,
        statePayload: ByteArray,
    ): Result<GroupMeta> {
        reloadedGroups += groupId.copyOf() to storageVersion
        reloadResultOverride?.let { return it(groupId, storageVersion, statePayload) }
        return Result.success(
            GroupMeta(
                groupId = groupId.copyOf(),
                epoch = 1uL,
                storageVersion = storageVersion,
                lastCommitSeq = 0L,
                lastCommitHash = ByteArray(32),
                leafDeviceIds = emptyList(),
            ),
        )
    }

    override fun inspectTreeDeviceIds(handle: MlsClientHandle, groupId: ByteArray): Result<List<ByteArray>> =
        Result.success(emptyList())

    override fun currentGroupAuthenticator(handle: MlsClientHandle, groupId: ByteArray): Result<ByteArray> =
        Result.success(ByteArray(32))

    override fun exportState(handle: MlsClientHandle): Result<ByteArray> = Result.success(ByteArray(0))
}

class FakeCallProcessEngine : CallProcessEngine {
    val calls = ArrayList<String>()
    var callback: ICallProcessCallback? = null
    var startReturnCode: Int = 1

    override fun startPeerSession(
        callSessionId: ByteArray,
        selfDeviceId: ByteArray,
        isVideo: Boolean,
        iceServersConfig: ByteArray,
    ): Int {
        calls += "startPeerSession:$isVideo"
        return startReturnCode
    }

    override fun createOffer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
        calls += "createOffer:${peerDeviceId.take(4).joinToString("") { "%02x".format(it) }}"
    }

    override fun createAnswer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
        calls += "createAnswer:${peerDeviceId.take(4).joinToString("") { "%02x".format(it) }}"
    }

    override fun applyRemoteSdp(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String) {
        calls += "applyRemoteSdp:$sdpType"
    }

    override fun addRemoteIceCandidate(callSessionId: ByteArray, peerDeviceId: ByteArray, candidateJson: String) {
        calls += "addRemoteIceCandidate"
    }

    override fun setMicrophoneMuted(callSessionId: ByteArray, muted: Boolean) {
        calls += "setMicrophoneMuted:$muted"
    }

    override fun setCameraEnabled(callSessionId: ByteArray, enabled: Boolean) {
        calls += "setCameraEnabled:$enabled"
    }

    override fun switchCamera(callSessionId: ByteArray) {
        calls += "switchCamera"
    }

    override fun setAudioRoute(route: AudioRoute) {
        calls += "setAudioRoute:${route.name}"
    }

    override fun closePeer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
        calls += "closePeer"
    }

    override fun shutdownCallSession(callSessionId: ByteArray) {
        calls += "shutdownCallSession"
    }

    override fun registerCallback(cb: ICallProcessCallback?) {
        callback = cb
        calls += "registerCallback"
    }
}

class FakeSyncNetProcessEngine : SyncNetProcessEngine {
    val sentFrames = ArrayList<Pair<String, Int>>()
    val stoppedSessions = ArrayList<String>()
    var callback: ISyncNetCallback? = null

    override fun startDataChannelSync(sessionHandleId: String, localDeviceId: ByteArray, iceServersConfig: ByteArray) = Unit

    override fun applySignalingSdp(sessionHandleId: String, type: String, sdp: String) = Unit

    override fun addIceCandidate(sessionHandleId: String, candidateJson: String) = Unit

    override fun sendDataFrame(sessionHandleId: String, frameBytes: ByteArray) {
        sentFrames += sessionHandleId to frameBytes.size
    }

    override fun stopSession(sessionHandleId: String) {
        stoppedSessions += sessionHandleId
    }

    override fun registerCallback(cb: ISyncNetCallback?) {
        callback = cb
    }
}
