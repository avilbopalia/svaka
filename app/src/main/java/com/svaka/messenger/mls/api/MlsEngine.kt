package com.svaka.messenger.mls.api

import com.svaka.messenger.nativebridge.GroupMeta
import com.svaka.messenger.nativebridge.KeyPackageBatch
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.nativebridge.StagedTxToken

/**
 * Synchronous MLS bridge contract. Every method is blocking and must only be called on
 * the single `mlsDispatcher` thread. No method has a suspension point between the caller's
 * SQL transaction commit and [commitStaged]/[abortStaged].
 */
interface MlsEngine {
    fun createClient(
        deviceId: ByteArray,
        initialStateBlob: ByteArray?,
    ): Result<MlsClientHandle>

    fun closeClient(handle: MlsClientHandle)

    fun generateKeyPackages(
        handle: MlsClientHandle,
        count: Int,
    ): Result<KeyPackageBatch>

    fun stageCreateGroup(
        handle: MlsClientHandle,
        groupId: ByteArray,
        initialMembersSignedKeyPackages: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome>

    fun stageJoinFromWelcome(
        handle: MlsClientHandle,
        welcomeMlsBytes: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome>

    fun stageOutgoingApplication(
        handle: MlsClientHandle,
        groupId: ByteArray,
        plaintext: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome>

    fun stageProcessIncoming(
        handle: MlsClientHandle,
        groupId: ByteArray,
        mlsMessageBytes: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome>

    fun stageAddMembers(
        handle: MlsClientHandle,
        groupId: ByteArray,
        signedKeyPackagesCanonical: List<ByteArray>,
        expectedDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome>

    fun stageRemoveDevices(
        handle: MlsClientHandle,
        groupId: ByteArray,
        targetDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome>

    fun stageSelfUpdate(
        handle: MlsClientHandle,
        groupId: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome>

    fun commitStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    ): Result<GroupMeta>

    fun abortStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    )

    fun reloadGroupFromStorage(
        handle: MlsClientHandle,
        groupId: ByteArray,
        storageVersion: Long,
        statePayload: ByteArray,
    ): Result<GroupMeta>

    fun inspectTreeDeviceIds(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ): Result<List<ByteArray>>

    fun currentGroupAuthenticator(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ): Result<ByteArray>

    fun exportState(handle: MlsClientHandle): Result<ByteArray>
}

/** Adapter that binds the low-level validating JNI wrapper to a single native client handle. */
class SvakaMlsBridge(
    private val engine: com.svaka.messenger.nativebridge.SvakaMlsEngine,
    val handle: MlsClientHandle,
) : MlsEngine {
    override fun createClient(
        deviceId: ByteArray,
        initialStateBlob: ByteArray?,
    ): Result<MlsClientHandle> = throw UnsupportedOperationException("client already created")

    override fun closeClient(handle: MlsClientHandle) = engine.closeClient(handle)

    override fun generateKeyPackages(
        handle: MlsClientHandle,
        count: Int,
    ) = engine.generateKeyPackages(handle, count)

    override fun stageCreateGroup(
        handle: MlsClientHandle,
        groupId: ByteArray,
        initialMembersSignedKeyPackages: List<ByteArray>,
        conversationId: ByteArray,
    ) = engine.stageCreateGroup(handle, groupId, initialMembersSignedKeyPackages, conversationId)

    override fun stageJoinFromWelcome(
        handle: MlsClientHandle,
        welcomeMlsBytes: ByteArray,
        conversationId: ByteArray,
    ) = engine.stageJoinFromWelcome(handle, welcomeMlsBytes, conversationId)

    override fun stageOutgoingApplication(
        handle: MlsClientHandle,
        groupId: ByteArray,
        plaintext: ByteArray,
        conversationId: ByteArray,
    ) = engine.stageOutgoingApplication(handle, groupId, plaintext, conversationId)

    override fun stageProcessIncoming(
        handle: MlsClientHandle,
        groupId: ByteArray,
        mlsMessageBytes: ByteArray,
        conversationId: ByteArray,
    ) = engine.stageProcessIncoming(handle, groupId, mlsMessageBytes, conversationId)

    override fun stageAddMembers(
        handle: MlsClientHandle,
        groupId: ByteArray,
        signedKeyPackagesCanonical: List<ByteArray>,
        expectedDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ) = engine.stageAddMembers(handle, groupId, signedKeyPackagesCanonical, expectedDeviceIds, conversationId)

    override fun stageRemoveDevices(
        handle: MlsClientHandle,
        groupId: ByteArray,
        targetDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ) = engine.stageRemoveDevices(handle, groupId, targetDeviceIds, conversationId)

    override fun stageSelfUpdate(
        handle: MlsClientHandle,
        groupId: ByteArray,
        conversationId: ByteArray,
    ) = engine.stageSelfUpdate(handle, groupId, conversationId)

    override fun commitStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    ) = engine.commitStaged(handle, txToken)

    override fun abortStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    ) = engine.abortStaged(handle, txToken)

    override fun reloadGroupFromStorage(
        handle: MlsClientHandle,
        groupId: ByteArray,
        storageVersion: Long,
        statePayload: ByteArray,
    ) = engine.reloadGroupFromStorage(handle, groupId, storageVersion, statePayload)

    override fun inspectTreeDeviceIds(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ) = engine.inspectTreeDeviceIds(handle, groupId)

    override fun currentGroupAuthenticator(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ) = engine.currentGroupAuthenticator(handle, groupId)

    override fun exportState(handle: MlsClientHandle) = engine.exportState(handle)
}
