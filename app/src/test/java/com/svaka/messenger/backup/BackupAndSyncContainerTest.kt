package com.svaka.messenger.backup

import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.sync.UsbSyncBundle
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest

class BackupAndSyncContainerTest {
    @Rule
    @JvmField
    val temp = TemporaryFolder()

    private var kdfCalls = 0

    private fun fakeKdf(password: ByteArray, salt: ByteArray, params: Argon2Params, outLen: Int): ByteArray {
        kdfCalls++
        val md = MessageDigest.getInstance("SHA-512")
        md.update(password)
        md.update(salt)
        md.update(ByteBuffer.allocate(12).putInt(params.memoryKiB).putInt(params.iterations).putInt(params.parallelism).array())
        val base = md.digest()
        return ByteArray(outLen) { base[it % base.size] }
    }

    private val transport = Ed25519Transport.generate()
    private val pass = "strong offline backup passphrase".toByteArray()

    private fun container(maxRecord: Long = BackupContainer.MAX_RECORD_BYTES) =
        BackupContainer(kdf = ::fakeKdf, maxRecordBytes = maxRecord)

    private class InMemorySink : BackupRestoreSink {
        val records = mutableListOf<Triple<BackupRecordType, ByteArray, ByteArray>>()
        var committed = false
        var aborted = false

        override fun beginRestore(header: BackupHeader) = Unit

        override fun writeRecord(type: BackupRecordType, itemId: ByteArray, payload: ByteArray, recordIndex: Long) {
            records.add(Triple(type, itemId, payload))
        }

        override fun commitRestore() {
            committed = true
        }

        override fun abortRestore() {
            aborted = true
        }
    }

    @Test
    fun backup_roundtrip_multimegabyte_and_streaming_staging_restore() {
        val payloadA = ByteArray(3 * 1024 * 1024 + 123) { ((it * 31) and 0xff).toByte() }
        val payloadB = "message history batch".toByteArray()
        val payloadC = ByteArray(700_000) { 0x42.toByte() }
        val sources = listOf(
            BackupRecordSource(BackupRecordType.BLOB_CHUNK, ByteArray(32) { 1 }, payloadA.size.toLong()) { payloadA.inputStream() },
            BackupRecordSource(BackupRecordType.MESSAGE_HISTORY, ByteArray(32) { 2 }, payloadB.size.toLong()) { payloadB.inputStream() },
            BackupRecordSource(BackupRecordType.BLOB_CHUNK, ByteArray(32) { 3 }, payloadC.size.toLong()) { payloadC.inputStream() },
        )
        val file = temp.newFile("test.svbackup")
        val opts = BackupContainer.WriteOptions(
            passphrase = pass, scopeFlags = 0b101,
            transportSign = { Ed25519Transport.sign(transport.privateSeed, it) },
        )
        val sink1 = InMemorySink()
        val report = container().writeAndVerifyPostPass(file, sources, opts, transport.publicKey, sink1)
        assertEquals(3L, report.recordCount)
        assertTrue(file.length() > 3 * 1024 * 1024L)
        assertTrue(sink1.committed)
        assertFalse(sink1.aborted)
        assertArrayEquals(payloadA, sink1.records[0].third)
        assertArrayEquals(payloadB, sink1.records[1].third)

        val hdr = container().readHeader(file.inputStream())
        assertEquals(0b101, hdr.scopeFlags)
        assertEquals(3L, hdr.recordCount)
        assertTrue(Ed25519Transport.verify(transport.publicKey, hdr.unsignedBytes(), hdr.signature))
    }

    @Test
    fun wrong_passphrase_tamper_trailing_and_unknown_signer_policies() {
        val sources = listOf(
            BackupRecordSource(BackupRecordType.ROSTER_SNAPSHOT, ByteArray(32) { 5 }, 1000L) { ByteArray(1000) { 9 }.inputStream() },
        )
        val file = temp.newFile("secure.svbackup")
        container().write(file, sources, BackupContainer.WriteOptions(pass, 1, transportSign = { m -> Ed25519Transport.sign(transport.privateSeed, m) }))
        val raw = file.readBytes()

        val sinkWrong = InMemorySink()
        try {
            container().verifyBackup(file, "wrong passphrase 123".toByteArray(), sinkWrong, transport.publicKey)
            fail("wrong passphrase opened backup")
        } catch (e: BackupException) {
            assertEquals(ErrorCode.BACKUP_AUTH_FAILED, e.code)
        }
        assertTrue(sinkWrong.aborted && !sinkWrong.committed)

        val tamperedFile = temp.newFile("tampered.svbackup")
        tamperedFile.writeBytes(
            raw.copyOf().also { it[BackupHeader.HEADER_BYTES + 120] = (it[BackupHeader.HEADER_BYTES + 120].toInt() xor 1).toByte() },
        )
        val sinkTamper = InMemorySink()
        try {
            container().verifyBackup(tamperedFile, pass, sinkTamper, transport.publicKey)
            fail("tampered ciphertext accepted")
        } catch (e: BackupException) {
            assertEquals(ErrorCode.BACKUP_AUTH_FAILED, e.code)
        }
        assertTrue(sinkTamper.aborted)

        val callsBefore = kdfCalls
        val hdrTamper = raw.copyOf()
        hdrTamper[45] = (hdrTamper[45].toInt() xor 1).toByte()
        try {
            container().verifyBackup(ByteArrayInputStream(hdrTamper), pass, InMemorySink(), transport.publicKey)
            fail("header tamper accepted")
        } catch (e: BackupException) {
            assertEquals(ErrorCode.BACKUP_AUTH_FAILED, e.code)
        }
        assertEquals(callsBefore, kdfCalls)

        val strictUnknown = InMemorySink()
        try {
            container().verifyBackup(file, pass, strictUnknown, expectedTransportPub = null, allowUnknownSigner = false)
            fail("unknown signer accepted in strict mode")
        } catch (e: BackupException) {
            assertEquals(ErrorCode.BACKUP_AUTH_FAILED, e.code)
        }
        val laxSink = InMemorySink()
        val laxReport = container().verifyBackup(file, pass, laxSink, expectedTransportPub = null, allowUnknownSigner = true)
        assertFalse(laxReport.headerSignerKnown)
        assertEquals(1, laxReport.warnings.size)
        assertTrue(laxSink.committed)

        val trailing = temp.newFile("trailing.svbackup")
        trailing.writeBytes(raw + byteArrayOf(1, 2, 3, 4))
        try {
            container().verifyBackup(trailing, pass, InMemorySink(), transport.publicKey)
            fail("trailing garbage accepted")
        } catch (e: BackupException) {
            assertEquals(ErrorCode.BACKUP_AUTH_FAILED, e.code)
        }
    }

    @Test
    fun unsafe_kdf_header_parameters_rejected_before_kdf_runs() {
        val rawFile = temp.newFile("unsafe.svbackup")
        container().write(
            rawFile,
            listOf(BackupRecordSource(BackupRecordType.MESSAGE_HISTORY, ByteArray(32) { 1 }, 4) { byteArrayOf(1, 2, 3, 4).inputStream() }),
            BackupContainer.WriteOptions(pass, 0, memoryKiB = 32 * 1024, iterations = 3, transportSign = { m -> Ed25519Transport.sign(transport.privateSeed, m) }),
        )
        for ((offset, newInt) in listOf(26 to 4 * 1024, 26 to 1024 * 1024, 30 to 1, 30 to 50)) {
            val bytes = rawFile.readBytes()
            ByteBuffer.wrap(bytes).putInt(offset, newInt)
            kdfCalls = 0
            try {
                container().verifyBackup(ByteArrayInputStream(bytes), pass, InMemorySink(), transport.publicKey)
                fail("unsafe KDF params $offset=$newInt accepted")
            } catch (e: BackupException) {
                assertEquals(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, e.code)
            }
            assertEquals(0, kdfCalls)
        }
    }

    @Test
    fun usbsync_unencrypted_and_encrypted_roundtrip_and_pre_kdf_guards() {
        val envs = listOf(ByteArray(100) { 1 }, ByteArray(250) { 2 }, byteArrayOf(3, 3, 3))
        val sync = UsbSyncBundle(kdf = ::fakeKdf)

        val plainOut = ByteArrayOutputStream()
        val s1 = sync.write(plainOut, null, envs)
        assertEquals(3L, s1.envelopeCount)
        assertEquals("SVSYN1", String(plainOut.toByteArray(), 0, 6, Charsets.US_ASCII))
        val gotPlain = ArrayList<ByteArray>()
        sync.read(plainOut.toByteArray().inputStream(), null) { _, rec -> gotPlain.add(rec) }
        assertEquals(3, gotPlain.size)
        assertTrue(gotPlain[1].contentEquals(envs[1]))

        val encFile = temp.newFile("bundle.svsync")
        sync.writeFile(encFile, pass, envs, memoryKiB = 16 * 1024, iterations = 2)
        val gotEnc = ArrayList<ByteArray>()
        sync.readFile(encFile, pass) { _, rec -> gotEnc.add(rec) }
        assertEquals(3, gotEnc.size)
        assertTrue(gotEnc[0].contentEquals(envs[0]))

        val staged = ArrayList<ByteArray>()
        try {
            sync.readFile(encFile, "wrong passphrase".toByteArray()) { _, r -> staged.add(r) }
            fail("wrong bundle passphrase accepted")
        } catch (e: BackupException) {
            assertEquals(ErrorCode.BACKUP_AUTH_FAILED, e.code)
        }

        val raw = encFile.readBytes()
        for (badMem in listOf(1024, 300 * 1024)) {
            val t = raw.copyOf()
            ByteBuffer.wrap(t).putInt(9 + 36 + 16, badMem)
            kdfCalls = 0
            try {
                sync.read(t.inputStream(), pass) { _, _ -> }
                fail("unsafe sync KDF mem=$badMem accepted")
            } catch (e: BackupException) {
                assertEquals(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, e.code)
            }
            assertEquals(0, kdfCalls)
        }

        val t2 = raw.copyOf()
        t2[12] = (t2[12].toInt() + 1).toByte()
        try {
            sync.read(t2.inputStream(), pass) { _, _ -> }
            fail("corrupt envelopeCount accepted")
        } catch (e: BackupException) {
            assertTrue(e.code == ErrorCode.BACKUP_AUTH_FAILED)
        }

        try {
            sync.write(ByteArrayOutputStream(), null, listOf(ByteArray(0)))
            fail("empty record accepted")
        } catch (e: BackupException) {
            assertEquals(ErrorCode.FRAME_TOO_LARGE, e.code)
        }
    }
}
