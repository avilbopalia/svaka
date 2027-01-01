package com.svaka.messenger

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.svaka.messenger.nativebridge.ArtifactKind
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.SvakaMlsEngine
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.security.kdf.Argon2idKdf
import com.svaka.messenger.security.kdf.KdfParamsUnsafeException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

/** Executes real arm64 `libsvaka_jni.so` inside the installed app process. */
@RunWith(AndroidJUnit4::class)
class NativeMlsAndKdfInstrumentedTest {
    @Test
    fun argon2id_jni_bridge_matches_independent_c_reference_vector_and_bounds() {
        val salt = ByteArray(16) { it.toByte() }
        val out = Argon2idKdf.derive(
            password = "svaka-kdf-test-vector".toByteArray(Charsets.UTF_8),
            salt = salt,
            params = Argon2Params(memoryKiB = 16 * 1024, iterations = 3, parallelism = 1),
            outputBytes = 32,
        )
        val hex = out.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        assertEquals("86d1364c3b4fc25e64732c0531c1214b653118043f6e0264a36e21196b57bf26", hex)
        out.fill(0)

        try {
            Argon2Params(memoryKiB = 16 * 1024, iterations = 1, parallelism = 1)
            fail("iterations=1 accepted")
        } catch (_: KdfParamsUnsafeException) {
        }
        try {
            Argon2idKdf.derive("password".toByteArray(), salt, Argon2Params(4 * 1024, 3, 1), 32)
            fail("4 MiB KDF memory accepted")
        } catch (_: KdfParamsUnsafeException) {
        }
    }

    @Test
    fun openmls_jni_two_leaf_roundtrip_and_abort_staged_on_device() {
        val engine = SvakaMlsEngine()
        val groupId = ByteArray(32) { (it + 3).toByte() }
        val convId = ByteArray(16) { (it + 9).toByte() }
        val aDev = ByteArray(32) { 0x11 }
        val bDev = ByteArray(32) { 0x22 }
        var aHandle: MlsClientHandle? = null
        var bHandle: MlsClientHandle? = null
        try {
            val a = engine.createClient(aDev).getOrThrow()
            val b = engine.createClient(bDev).getOrThrow()
            aHandle = a
            bHandle = b

            val created = engine.stageCreateGroup(a, groupId, emptyList(), convId).getOrThrow()
            val metaA = engine.commitStaged(a, created.txToken).getOrThrow()
            assertEquals(1L, metaA.storageVersion)

            val kpBatch = engine.generateKeyPackages(b, 2).getOrThrow()
            val added = engine.stageAddMembers(a, groupId, listOf(kpBatch.publicPackagesTls.first()), convId).getOrThrow()
            val welcomeArtifact = added.outboundArtifacts.first { it.kind == ArtifactKind.WELCOME }
            engine.commitStaged(a, added.txToken).getOrThrow()

            val joined = engine.stageJoinFromWelcome(b, welcomeArtifact.wireBytes, convId).getOrThrow()
            val metaB = engine.commitStaged(b, joined.txToken).getOrThrow()
            assertTrue(metaB.storageVersion >= 1)

            val text1 = "Aborted message must not publish".toByteArray()
            val stagedAbort = engine.stageOutgoingApplication(a, groupId, text1, convId).getOrThrow()
            engine.abortStaged(a, stagedAbort.txToken)

            val text2 = "Hello from A to B over real OpenMLS JNI".toByteArray()
            val sent = engine.stageOutgoingApplication(a, groupId, text2, convId).getOrThrow()
            val appArtifact = sent.outboundArtifacts.first { it.kind == ArtifactKind.APPLICATION }
            engine.commitStaged(a, sent.txToken).getOrThrow()

            val recv = engine.stageProcessIncoming(b, groupId, appArtifact.wireBytes, convId).getOrThrow()
            val msg = recv.decodedAppMessages.first()
            assertArrayEquals(text2, msg.plaintextBytes)
            engine.commitStaged(b, recv.txToken).getOrThrow()
        } finally {
            aHandle?.let { engine.closeClient(it) }
            bHandle?.let { engine.closeClient(it) }
        }
    }
}
