package com.svaka.messenger.nativebridge

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

@JvmInline
value class MlsClientHandle(val id: Long)

@JvmInline
value class StagedTxToken(val token: Long)

data class GroupMeta(
    val groupId: ByteArray,
    val epoch: ULong,
    val storageVersion: Long,
    val lastCommitSeq: Long,
    val lastCommitHash: ByteArray,
    val leafDeviceIds: List<ByteArray>,
) {
    override fun equals(other: Any?): Boolean {
        if (other !is GroupMeta) return false
        if (leafDeviceIds.size != other.leafDeviceIds.size) return false
        return groupId.contentEquals(other.groupId) &&
            epoch == other.epoch &&
            storageVersion == other.storageVersion &&
            lastCommitSeq == other.lastCommitSeq &&
            lastCommitHash.contentEquals(other.lastCommitHash) &&
            leafDeviceIds.indices.all { leafDeviceIds[it].contentEquals(other.leafDeviceIds[it]) }
    }

    override fun hashCode(): Int {
        var r = groupId.contentHashCode()
        r = 31 * r + epoch.hashCode()
        r = 31 * r + storageVersion.hashCode()
        r = 31 * r + lastCommitSeq.hashCode()
        r = 31 * r + lastCommitHash.contentHashCode()
        r = 31 * r + leafDeviceIds.fold(1) { acc, b -> 31 * acc + b.contentHashCode() }
        return r
    }
}

data class DecodedAppMessage(
    val groupId: ByteArray,
    val senderLeafIndex: UInt,
    val senderDeviceId: ByteArray,
    val plaintextBytes: ByteArray,
    val mlsCiphertextHash: ByteArray,
)

enum class ArtifactKind(val wire: Int) {
    COMMIT(1),
    WELCOME(2),
    PROPOSAL(3),
    APPLICATION(4),
    EXTERNAL_COMMIT(5),
    ;

    companion object {
        fun fromWire(v: Int): ArtifactKind =
            entries.firstOrNull { it.wire == v }
                ?: throw MlsBridgeException(3009, "unknown artifact kind $v")
    }
}

data class OutboundMlsArtifact(
    val kind: ArtifactKind,
    val wireBytes: ByteArray,
    val targetDeviceIds: List<ByteArray>,
)

data class KeyPackageBatch(
    val publicPackagesTls: List<ByteArray>,
    val lastResortPublicTls: ByteArray,
)

data class StagedOutcome(
    val txToken: StagedTxToken,
    val groupId: ByteArray,
    val conversationId: ByteArray,
    val newGroup: Boolean,
    val baseStorageVersion: Long,
    val nextStorageVersion: Long,
    val nextEpoch: ULong,
    val commitSeqIfCommit: Long?,
    val commitHashIfCommit: ByteArray?,
    val beforeDeviceIds: List<ByteArray>,
    val afterDeviceIds: List<ByteArray>,
    val decodedAppMessages: List<DecodedAppMessage>,
    val outboundArtifacts: List<OutboundMlsArtifact>,
    val statePayloadBytes: ByteArray,
    val consumedKeyPackageHashes: List<ByteArray>,
    val localCommitPendingMerged: Boolean,
    val selfCommitCiphertextHash: ByteArray?,
    val selfCommitWireBytes: ByteArray?,
)

/**
 * Synchronous, validating MLS bridge. Every method must be called on the single
 * `mlsDispatcher` thread; no method suspends and no native handle is ever persisted.
 */
class SvakaMlsEngine {
    private object Op {
        const val CREATE_CLIENT = 1
        const val CLOSE_CLIENT = 2
        const val GENERATE_KEY_PACKAGES = 3
        const val STAGE_CREATE_GROUP = 4
        const val STAGE_JOIN_FROM_WELCOME = 5
        const val STAGE_OUTGOING_APPLICATION = 6
        const val STAGE_PROCESS_INCOMING = 7
        const val STAGE_ADD_MEMBERS = 8
        const val STAGE_REMOVE_DEVICES = 9
        const val STAGE_SELF_UPDATE = 10
        const val COMMIT_STAGED = 11
        const val ABORT_STAGED = 12
        const val RELOAD_GROUP = 13
        const val INSPECT_TREE = 14
        const val CURRENT_AUTHENTICATOR = 15
        const val EXPORT_STATE = 16
    }

    companion object {
        const val MAX_ABSOLUTE_BYTES = 16 * 1024 * 1024
        const val MAX_FRAME_BYTES = 1024 * 1024
        const val MAX_STATE_BYTES = 4 * 1024 * 1024
        const val MAX_KEY_PACKAGE_BYTES = 256 * 1024
        const val MAX_KEY_PACKAGES = 64
        const val MAX_DEVICE_ID_BYTES = 32
        const val MAX_GROUP_ID_BYTES = 32
        const val MAX_CONVERSATION_ID_BYTES = 64
        const val GROUP_ID_BYTES = 32
        const val DEVICE_ID_BYTES = 32
    }

    fun createClient(
        deviceId: ByteArray,
        initialStateBlob: ByteArray? = null,
    ): Result<MlsClientHandle> =
        runCatching {
            requireSize(deviceId, DEVICE_ID_BYTES, DEVICE_ID_BYTES, "deviceId")
            val state = initialStateBlob ?: ByteArray(0)
            if (state.isNotEmpty()) requireSize(state, 1, MAX_STATE_BYTES, "initialStateBlob")
            val w = Writer()
            w.bytes(deviceId)
            w.bytes(state)
            val r = call(0, Op.CREATE_CLIENT, w.toByteArray())
            MlsClientHandle(r.long())
        }

    fun closeClient(handle: MlsClientHandle) {
        runCatching { call(handle.id, Op.CLOSE_CLIENT, ByteArray(0)) }
    }

    fun generateKeyPackages(
        handle: MlsClientHandle,
        count: Int,
    ): Result<KeyPackageBatch> =
        runCatching {
            require(count in 1..MAX_KEY_PACKAGES) { "key package count out of range" }
            val w = Writer().int(count)
            val r = call(handle.id, Op.GENERATE_KEY_PACKAGES, w.toByteArray())
            val n = r.int()
            require(n in 1..MAX_KEY_PACKAGES) { "invalid key package count from native" }
            val list = ArrayList<ByteArray>(n)
            repeat(n) { list += r.bytes(MAX_KEY_PACKAGE_BYTES + 64) }
            val last = r.bytes(MAX_KEY_PACKAGE_BYTES + 64)
            r.requireEnd()
            KeyPackageBatch(list, last)
        }

    fun lastResortKeyPackage(handle: MlsClientHandle): Result<ByteArray> =
        runCatching {
            val batch = generateKeyPackages(handle, 1).getOrThrow()
            batch.lastResortPublicTls
        }

    fun stageCreateGroup(
        handle: MlsClientHandle,
        groupId: ByteArray,
        initialMembersSignedKeyPackages: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            // A new group has no other members at creation; additions use stageAddMembers so the
            // Welcome/Commit are generated by OpenMLS with a real commit.
            require(initialMembersSignedKeyPackages.isEmpty()) { "initial members must be added via stageAddMembers" }
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            requireSize(conversationId, 1, MAX_CONVERSATION_ID_BYTES, "conversationId")
            val w = Writer().bytes(groupId).bytes(conversationId)
            decodeOutcome(call(handle.id, Op.STAGE_CREATE_GROUP, w.toByteArray()))
        }

    fun stageJoinFromWelcome(
        handle: MlsClientHandle,
        welcomeMlsBytes: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            requireSize(welcomeMlsBytes, 1, MAX_FRAME_BYTES, "welcomeMlsBytes")
            val w = Writer().bytes(welcomeMlsBytes).bytes(ByteArray(0))
            decodeOutcome(call(handle.id, Op.STAGE_JOIN_FROM_WELCOME, w.toByteArray()))
        }

    fun stageJoinFromWelcome(
        handle: MlsClientHandle,
        welcomeMlsBytes: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            requireSize(welcomeMlsBytes, 1, MAX_FRAME_BYTES, "welcomeMlsBytes")
            requireSize(conversationId, 1, MAX_CONVERSATION_ID_BYTES, "conversationId")
            val w = Writer().bytes(welcomeMlsBytes).bytes(conversationId)
            decodeOutcome(call(handle.id, Op.STAGE_JOIN_FROM_WELCOME, w.toByteArray()))
        }

    fun stageOutgoingApplication(
        handle: MlsClientHandle,
        groupId: ByteArray,
        plaintext: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            requireSize(plaintext, 1, MAX_FRAME_BYTES, "plaintext")
            requireSize(conversationId, 1, MAX_CONVERSATION_ID_BYTES, "conversationId")
            val w = Writer().bytes(groupId).bytes(plaintext).bytes(conversationId)
            decodeOutcome(call(handle.id, Op.STAGE_OUTGOING_APPLICATION, w.toByteArray()))
        }

    fun stageProcessIncoming(
        handle: MlsClientHandle,
        groupId: ByteArray,
        mlsMessageBytes: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            requireSize(mlsMessageBytes, 1, MAX_FRAME_BYTES, "mlsMessageBytes")
            requireSize(conversationId, 1, MAX_CONVERSATION_ID_BYTES, "conversationId")
            val w = Writer().bytes(groupId).bytes(mlsMessageBytes).bytes(conversationId)
            decodeOutcome(call(handle.id, Op.STAGE_PROCESS_INCOMING, w.toByteArray()))
        }

    fun stageAddMembers(
        handle: MlsClientHandle,
        groupId: ByteArray,
        signedKeyPackagesCanonical: List<ByteArray>,
        expectedDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            requireSize(conversationId, 1, MAX_CONVERSATION_ID_BYTES, "conversationId")
            require(signedKeyPackagesCanonical.isNotEmpty() && signedKeyPackagesCanonical.size <= MAX_KEY_PACKAGES) {
                "invalid key package count"
            }
            require(signedKeyPackagesCanonical.size == expectedDeviceIds.size) { "expectedDeviceIds count mismatch" }
            signedKeyPackagesCanonical.forEach { requireSize(it, 1, MAX_KEY_PACKAGE_BYTES, "keyPackage") }
            expectedDeviceIds.forEach { requireSize(it, DEVICE_ID_BYTES, DEVICE_ID_BYTES, "expectedDeviceId") }
            val w = Writer().bytes(groupId).bytes(conversationId).int(signedKeyPackagesCanonical.size)
            signedKeyPackagesCanonical.forEach { w.bytes(it) }
            expectedDeviceIds.forEach { w.bytes(it) }
            decodeOutcome(call(handle.id, Op.STAGE_ADD_MEMBERS, w.toByteArray()))
        }

    fun stageRemoveDevices(
        handle: MlsClientHandle,
        groupId: ByteArray,
        targetDeviceIds: List<ByteArray>,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            requireSize(conversationId, 1, MAX_CONVERSATION_ID_BYTES, "conversationId")
            require(targetDeviceIds.isNotEmpty() && targetDeviceIds.size <= 256) { "invalid removal list" }
            targetDeviceIds.forEach { requireSize(it, DEVICE_ID_BYTES, DEVICE_ID_BYTES, "deviceId") }
            val w = Writer().bytes(groupId).bytes(conversationId).int(targetDeviceIds.size)
            targetDeviceIds.forEach { w.bytes(it) }
            decodeOutcome(call(handle.id, Op.STAGE_REMOVE_DEVICES, w.toByteArray()))
        }

    fun stageSelfUpdate(
        handle: MlsClientHandle,
        groupId: ByteArray,
        conversationId: ByteArray,
    ): Result<StagedOutcome> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            requireSize(conversationId, 1, MAX_CONVERSATION_ID_BYTES, "conversationId")
            val w = Writer().bytes(groupId).bytes(conversationId)
            decodeOutcome(call(handle.id, Op.STAGE_SELF_UPDATE, w.toByteArray()))
        }

    fun commitStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    ): Result<GroupMeta> =
        runCatching {
            val w = Writer().long(txToken.token)
            decodeMeta(call(handle.id, Op.COMMIT_STAGED, w.toByteArray()))
        }

    fun abortStaged(
        handle: MlsClientHandle,
        txToken: StagedTxToken,
    ) {
        runCatching {
            val w = Writer().long(txToken.token)
            call(handle.id, Op.ABORT_STAGED, w.toByteArray())
        }
    }

    fun reloadGroupFromStorage(
        handle: MlsClientHandle,
        groupId: ByteArray,
        storageVersion: Long,
        statePayload: ByteArray,
    ): Result<GroupMeta> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            require(storageVersion >= 1) { "invalid storage version" }
            requireSize(statePayload, 1, MAX_STATE_BYTES, "statePayload")
            val w = Writer().bytes(groupId).long(storageVersion).bytes(statePayload)
            decodeMeta(call(handle.id, Op.RELOAD_GROUP, w.toByteArray()))
        }

    fun inspectTreeDeviceIds(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ): Result<List<ByteArray>> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            val w = Writer().bytes(groupId)
            val r = call(handle.id, Op.INSPECT_TREE, w.toByteArray())
            val n = r.int()
            require(n in 0..4096) { "invalid member count" }
            val out = ArrayList<ByteArray>(n)
            repeat(n) { out += r.bytes(MAX_DEVICE_ID_BYTES) }
            r.requireEnd()
            out
        }

    fun currentGroupAuthenticator(
        handle: MlsClientHandle,
        groupId: ByteArray,
    ): Result<ByteArray> =
        runCatching {
            requireSize(groupId, GROUP_ID_BYTES, GROUP_ID_BYTES, "groupId")
            val w = Writer().bytes(groupId)
            val r = call(handle.id, Op.CURRENT_AUTHENTICATOR, w.toByteArray())
            val out = r.bytes(64)
            require(out.size == 32) { "unexpected authenticator length" }
            r.requireEnd()
            out
        }

    fun exportState(handle: MlsClientHandle): Result<ByteArray> =
        runCatching {
            val r = call(handle.id, Op.EXPORT_STATE, ByteArray(0))
            val out = r.bytes(MAX_STATE_BYTES)
            r.requireEnd()
            out
        }

    private fun call(
        handle: Long,
        opcode: Int,
        args: ByteArray,
    ): Reader {
        val response = NativeMlsJni.call(handle, opcode, args)
        if (response.isEmpty()) throw MlsBridgeException(3009, "empty native response")
        val r = Reader(response)
        return when (r.byte()) {
            0 -> r
            1 -> {
                val code = r.unsignedShort()
                val msg = r.utf8(r.int())
                throw MlsBridgeException(code, msg)
            }
            else -> throw MlsBridgeException(3009, "unknown native response status")
        }
    }

    private fun decodeMeta(r: Reader): GroupMeta {
        val groupId = r.bytes(GROUP_ID_BYTES)
        val epoch = r.ulong()
        val version = r.long()
        val commitSeq = r.long()
        // Rust encode_meta writes the 32-byte hash raw (no length prefix).
        val commitHash = r.rawBytes(32)
        val n = r.int()
        require(n in 0..4096) { "invalid leaf count" }
        val leaves = ArrayList<ByteArray>(n)
        repeat(n) { leaves += r.bytes(DEVICE_ID_BYTES) }
        r.requireEnd()
        return GroupMeta(groupId, epoch, version, commitSeq, commitHash, leaves)
    }

    private fun decodeOutcome(r: Reader): StagedOutcome {
        val token = r.long()
        val groupId = r.bytes(GROUP_ID_BYTES)
        val conversationId = r.bytes(MAX_CONVERSATION_ID_BYTES)
        val newGroup = r.byte() != 0
        val baseVersion = r.long()
        val nextVersion = r.long()
        val epoch = r.ulong()
        val commitSeq = if (r.byte() != 0) r.long() else null
        val commitHash = if (r.byte() != 0) r.rawBytes(32) else null
        val before = r.byteList(4096, DEVICE_ID_BYTES)
        val after = r.byteList(4096, DEVICE_ID_BYTES)
        val decodedCount = r.int()
        require(decodedCount in 0..1024) { "invalid decoded count" }
        val decoded = ArrayList<DecodedAppMessage>(decodedCount)
        repeat(decodedCount) {
            decoded +=
                DecodedAppMessage(
                    groupId = r.bytes(GROUP_ID_BYTES),
                    senderLeafIndex = r.int().toUInt(),
                    senderDeviceId = r.bytes(DEVICE_ID_BYTES),
                    plaintextBytes = r.bytes(MAX_FRAME_BYTES),
                    mlsCiphertextHash = r.rawBytes(32),
                )
        }
        val artifactCount = r.int()
        require(artifactCount in 0..64) { "invalid artifact count" }
        val artifacts = ArrayList<OutboundMlsArtifact>(artifactCount)
        repeat(artifactCount) {
            val kind = ArtifactKind.fromWire(r.byte())
            val wire = r.bytes(MAX_FRAME_BYTES)
            val targets = r.byteList(4096, DEVICE_ID_BYTES)
            artifacts += OutboundMlsArtifact(kind, wire, targets)
        }
        val state = r.bytes(MAX_STATE_BYTES)
        val consumed = r.byteList(1024, 64)
        val merged = r.byte() != 0
        val selfHash = if (r.byte() != 0) r.rawBytes(32) else null
        val selfWire = if (r.byte() != 0) r.bytes(MAX_FRAME_BYTES) else null
        r.requireEnd()
        return StagedOutcome(
            StagedTxToken(token), groupId, conversationId, newGroup, baseVersion, nextVersion,
            epoch, commitSeq, commitHash, before, after, decoded, artifacts, state,
            consumed, merged, selfHash, selfWire,
        )
    }

    private fun requireSize(
        value: ByteArray,
        min: Int,
        max: Int,
        name: String,
    ) {
        require(value.size in min..max) { "$name length ${value.size} outside $min..$max" }
    }
}

private class Writer {
    private val out = java.io.ByteArrayOutputStream()

    fun byte(v: Int) = apply { out.write(v and 0xff) }

    fun int(v: Int) = apply { out.write(ByteBuffer.allocate(4).putInt(v).array()) }

    fun long(v: Long) = apply { out.write(ByteBuffer.allocate(8).putLong(v).array()) }

    fun bytes(b: ByteArray) =
        apply {
            int(b.size)
            out.write(b)
        }

    fun toByteArray(): ByteArray = out.toByteArray()
}

private class Reader(private val data: ByteArray) {
    private var pos = 0

    private fun need(n: Int) {
        if (n < 0 || pos > data.size - n) throw MlsBridgeException(3009, "truncated native response")
    }

    fun byte(): Int {
        need(1)
        return data[pos++].toInt() and 0xff
    }

    fun int(): Int {
        need(4)
        val v =
            ((data[pos].toInt() and 0xff) shl 24) or ((data[pos + 1].toInt() and 0xff) shl 16) or
                ((data[pos + 2].toInt() and 0xff) shl 8) or (data[pos + 3].toInt() and 0xff)
        pos += 4
        return v
    }

    fun unsignedShort(): Int = (byte() shl 8) or byte()

    fun long(): Long {
        need(8)
        var v = 0L
        repeat(8) { v = (v shl 8) or (data[pos++].toLong() and 0xff) }
        return v
    }

    fun ulong(): ULong = long().toULong()

    fun bytes(max: Int): ByteArray {
        val n = int()
        if (n < 0 || n > max || n > SvakaMlsEngine.MAX_ABSOLUTE_BYTES) {
            throw MlsBridgeException(3009, "response field exceeds cap")
        }
        need(n)
        val out = data.copyOfRange(pos, pos + n)
        pos += n
        return out
    }

    /** Reads exactly [n] raw bytes with no length prefix (Rust `extend_from_slice` hash fields). */
    fun rawBytes(n: Int): ByteArray {
        need(n)
        val out = data.copyOfRange(pos, pos + n)
        pos += n
        return out
    }

    fun byteList(
        maxItems: Int,
        maxBytes: Int,
    ): List<ByteArray> {
        val n = int()
        if (n < 0 || n > maxItems) throw MlsBridgeException(3009, "response list exceeds cap")
        val out = ArrayList<ByteArray>(n)
        repeat(n) { out += bytes(maxBytes) }
        return out
    }

    fun utf8(n: Int): String {
        if (n < 0 || n > 4096) throw MlsBridgeException(3009, "response text exceeds cap")
        need(n)
        val decoder =
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
        val s = decoder.decode(ByteBuffer.wrap(data, pos, n)).toString()
        pos += n
        return s
    }

    fun requireEnd() {
        if (pos != data.size) throw MlsBridgeException(3009, "trailing bytes in native response")
    }
}
