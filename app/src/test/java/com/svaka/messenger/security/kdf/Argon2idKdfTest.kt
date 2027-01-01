package com.svaka.messenger.security.kdf

import com.svaka.messenger.nativebridge.MlsBridgeException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class Argon2idKdfTest {
    @Test
    fun parameter_bounds_match_productmap_backup_limits_before_kdf() {
        assertThrows(KdfParamsUnsafeException::class.java) { Argon2Params(4_000_000, 2, 1) }
        assertThrows(KdfParamsUnsafeException::class.java) { Argon2Params(64 * 1024, 1_000_000, 1) }
        assertThrows(KdfParamsUnsafeException::class.java) { Argon2Params(8 * 1024 - 1, 2, 1) }
        assertThrows(KdfParamsUnsafeException::class.java) { Argon2Params(512 * 1024 + 1, 2, 1) }
        assertThrows(KdfParamsUnsafeException::class.java) { Argon2Params(64 * 1024, 1, 1) }
        assertThrows(KdfParamsUnsafeException::class.java) { Argon2Params(64 * 1024, 11, 1) }
        assertThrows(KdfParamsUnsafeException::class.java) { Argon2Params(64 * 1024, 2, 2) }
        assertEquals(64 * 1024, Argon2Params.RECOVERY_DEFAULT.memoryKiB)
        assertEquals(3, Argon2Params.RECOVERY_DEFAULT.iterations)
        assertThrows(KdfParamsUnsafeException::class.java) {
            Argon2Params.forBackupHeader(8 * 1024, 2, 1)
        }
        assertThrows(KdfParamsUnsafeException::class.java) {
            Argon2Params.forBackupHeader(16 * 1024, 1, 1)
        }
        assertThrows(KdfParamsUnsafeException::class.java) {
            Argon2Params.forBackupHeader(16 * 1024, 2, 2)
        }
        val ok = Argon2Params.forBackupHeader(16 * 1024, 2, 1)
        assertEquals(16 * 1024, ok.memoryKiB)
        assertThrows(KdfParamsUnsafeException::class.java) {
            Argon2Params.forBackupHeader(512 * 1024 + 1, 2, 1)
        }
    }

    @Test
    fun request_encoding_is_bounded_big_endian_and_validates_lengths() {
        val password = "passphrase".toByteArray()
        val salt = ByteArray(16) { (it + 1).toByte() }
        val params = Argon2Params(64 * 1024, 3, 1)
        val req = Argon2idKdf.encodeRequest(password, salt, params, 32)
        val buf = ByteBuffer.wrap(req)
        assertEquals(1.toByte(), buf.get())
        assertEquals(64 * 1024, buf.int)
        assertEquals(3, buf.int)
        assertEquals(1, buf.int)
        assertEquals(32, buf.int)
        assertEquals(16, buf.int)
        val saltOut = ByteArray(16).also { buf.get(it) }
        assertArrayEquals(salt, saltOut)
        assertEquals(password.size, buf.int)
        val pwdOut = ByteArray(password.size).also { buf.get(it) }
        assertArrayEquals(password, pwdOut)
        assertTrue(!buf.hasRemaining())
        assertEquals(1 + 20 + 4 + 16 + password.size, req.size)

        val paramsValid = Argon2Params(8 * 1024, 2, 1)
        assertThrows(IllegalArgumentException::class.java) {
            Argon2idKdf.encodeRequest(ByteArray(0), salt, paramsValid, 32)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Argon2idKdf.encodeRequest(ByteArray(4097), salt, paramsValid, 32)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Argon2idKdf.encodeRequest(password, ByteArray(15), paramsValid, 32)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Argon2idKdf.encodeRequest(password, ByteArray(65), paramsValid, 32)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Argon2idKdf.encodeRequest(password, salt, paramsValid, 15)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Argon2idKdf.encodeRequest(password, salt, paramsValid, 65)
        }
    }

    @Test
    fun response_decoder_returns_output_and_maps_bridge_errors() {
        val out = ByteArray(32) { (it * 3 + 1).toByte() }
        assertArrayEquals(out, Argon2idKdf.decodeResponse(byteArrayOf(0) + out, 32))
        assertThrows(IllegalStateException::class.java) {
            Argon2idKdf.decodeResponse(byteArrayOf(0) + out.copyOf(31), 32)
        }
        val msg = "argon2 memory out of bounds".toByteArray()
        val err = ByteBuffer.allocate(7 + msg.size).put(1).putShort(4002).putInt(msg.size).put(msg).array()
        val ex = assertThrows(MlsBridgeException::class.java) { Argon2idKdf.decodeResponse(err, 32) }
        assertEquals(4002, ex.code)
        assertTrue(ex.message!!.contains("argon2 memory out of bounds"))
        assertThrows(IllegalStateException::class.java) { Argon2idKdf.decodeResponse(ByteArray(0), 32) }
        assertThrows(IllegalStateException::class.java) { Argon2idKdf.decodeResponse(byteArrayOf(9, 1), 32) }
    }

    @Test
    fun rust_request_contract_constants_are_documented_for_bridge() {
        // Guards accidental spacing drift in the JNI request: fields are header(1) + 5 ints + salt + pwd.
        val header = 1 + 5 * 4
        val req = Argon2idKdf.encodeRequest("abcd".toByteArray(), ByteArray(16), Argon2Params(8192, 2, 1), 32)
        assertEquals(header + 4 + 16 + 4, req.size)
        assertEquals(1.toByte(), req[0])
        val kdfBackup = Argon2Params.BACKUP_MAX_MEMORY_KIB
        assertEquals(512 * 1024, kdfBackup)
    }
}
