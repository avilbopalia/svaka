package com.svaka.messenger.security.lock

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files

class StrictStagingStoreTest {
    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("svaka-staging").toFile()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun store(max: Long = 100_000, free: Long = 1_000_000) =
        StrictStagingStore(dir, maxBytes = max, minFreeBytes = 256, freeSpace = { free })

    @Test
    fun frames_roundtrip_in_order_and_survive_rotation() {
        val s = store()
        val frames = (0 until 5).map { i -> ByteArray(1000 + i) { (i + it).toByte() } }
        for (f in frames) assertEquals(StagingAppendResult.ACCEPTED, s.append(f))
        assertTrue(s.totalCompleteBytes() > 0)
        val read = s.segments().flatMap { s.readCompleteFrames(it).frames }
        assertEquals(frames.size, read.size)
        for (i in frames.indices) assertArrayEquals(frames[i], read[i])
        assertFalse(s.segments().any { s.readCompleteFrames(it).truncatedTail })
    }

    @Test
    fun cap_and_low_disk_backpressure_never_accept_partial_frames() {
        val s = store(max = 16 + 300 + 10, free = 1_000_000)
        assertEquals(StagingAppendResult.ACCEPTED, s.append(ByteArray(300) { 7 }))
        val before = s.totalCompleteBytes()
        assertEquals(StagingAppendResult.REJECTED_CAP, s.append(ByteArray(300) { 8 }))
        assertEquals(before, s.totalCompleteBytes())
        assertTrue(s.shouldBackpressure())
        val low = store(free = 200)
        assertEquals(StagingAppendResult.REJECTED_LOW_DISK, low.append(ByteArray(100) { 1 }))
        assertTrue(low.shouldBackpressure())
        assertEquals(StagingAppendResult.REJECTED_FRAME_TOO_LARGE, store().append(ByteArray(0)))
    }

    @Test
    fun truncated_tail_after_crash_is_ignored_and_recovery_imports_only_complete_frames() {
        val s = store()
        val a = ByteArray(500) { 1 }
        val b = ByteArray(700) { 2 }
        val c = ByteArray(900) { 3 }
        s.append(a)
        s.append(b)
        // Simulate a crash mid-frame by appending a header + only part of payload to the active segment.
        val seg = s.segments().single()
        RandomAccessFile(seg, "rw").use { raf ->
            raf.seek(raf.length())
            raf.write("SVSG".toByteArray())
            raf.write(byteArrayOf(1, 0, 0, 0))
            raf.write(byteArrayOf(0, 0, 2, 0)) // length 512
            raf.write(byteArrayOf(0, 0, 0, 0))
            raf.write(ByteArray(100) { 9 })
        }
        val read = s.readCompleteFrames(seg)
        assertTrue(read.truncatedTail)
        assertEquals(2, read.frames.size)

        // Import must stop-delete whole segment only after all complete frames were accepted.
        val seen = mutableListOf<Int>()
        val summary = s.importAndDelete { frame ->
            seen += frame.size
            true
        }
        assertEquals(2, summary.framesImported)
        assertEquals(1, summary.segmentsDeleted)
        assertEquals(listOf(500, 700), seen)
        assertEquals(0, s.segmentCount())
        // New appends start cleanly after recovery.
        assertEquals(StagingAppendResult.ACCEPTED, s.append(c))
    }

    @Test
    fun bad_crc_tail_stops_import_and_keeps_segment_until_processed() {
        val s = store()
        val a = ByteArray(400) { 5 }
        s.append(a)
        val seg = s.segments().single()
        val raw = seg.readBytes()
        raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 0xff).toByte()
        seg.writeBytes(raw)
        val r = s.readCompleteFrames(seg)
        assertTrue(r.truncatedTail)
        assertTrue(r.frames.isEmpty())
        // Processor rejection aborts import without deleting unprocessed segment.
        val s2 =
            StrictStagingStore(File(dir, "second").apply { mkdirs() }, maxBytes = 100_000, minFreeBytes = 256, freeSpace = { 1_000_000 })
        s2.append(a)
        val summary = s2.importAndDelete { false }
        assertTrue(summary.aborted)
        assertEquals(1, s2.segmentCount())
    }
}
