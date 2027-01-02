package com.svaka.messenger.security.lock

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.util.UUID
import java.util.zip.CRC32

enum class StagingAppendResult { ACCEPTED, REJECTED_CAP, REJECTED_LOW_DISK, REJECTED_FRAME_TOO_LARGE }

/**
 * Bounded Strict Mode ciphertext staging (productmap 8.6 Algorithm I, 8.4 storage layout).
 *
 * Only already-E2EE outer envelope bytes reach disk; no MLS decryption occurs while Strict-locked.
 * Each segment is an append-only sequence of frames:
 *   magic `SVSG` (4) | version (1) | reserved (3) | payload length (u32 BE) | CRC32(payload) (u32 BE) | payload
 * A crash can truncate only the final frame; [readCompleteFrames] stops at the first incomplete or
 * bad-CRC frame and ignores that tail.
 */
class StrictStagingStore(
    val directory: File,
    private val maxBytes: Long = DEFAULT_MAX_BYTES,
    private val minFreeBytes: Long = DEFAULT_MIN_FREE_BYTES,
    private val freeSpace: () -> Long = { directory.usableSpace },
    private val uuid: () -> String = { UUID.randomUUID().toString().lowercase() },
) {
    init {
        require(maxBytes > 0) { "maxBytes must be positive" }
        directory.mkdirs()
    }

    data class SegmentSummary(val file: File, val completeBytes: Long, val frames: Int)

    @Synchronized
    fun totalCompleteBytes(): Long = segments().sumOf { completeBytes(it) }

    @Synchronized
    fun segmentCount(): Int = segments().size

    fun segments(): List<File> =
        directory.listFiles { f -> f.isFile && f.name.endsWith(SEGMENT_SUFFIX) }
            ?.sortedWith(compareBy<File> { it.lastModified() }.thenBy { it.name })
            .orEmpty()

    /** Appends one envelope as a complete frame, rotating to a new segment when needed. */
    @Synchronized
    fun append(envelope: ByteArray): StagingAppendResult {
        if (envelope.isEmpty() || envelope.size > MAX_FRAME_BYTES) return StagingAppendResult.REJECTED_FRAME_TOO_LARGE
        val frameSize = HEADER_BYTES + envelope.size
        val current = segments().sumOf { it.length() }
        if (freeSpace() - frameSize < minFreeBytes) return StagingAppendResult.REJECTED_LOW_DISK
        if (current + frameSize > maxBytes) return StagingAppendResult.REJECTED_CAP

        directory.mkdirs()
        val segment = activeSegment()
        val header = ByteBuffer.allocate(HEADER_BYTES)
        header.put(MAGIC)
        header.put(VERSION)
        header.put(0)
        header.put(0)
        header.put(0)
        header.putInt(envelope.size)
        val crc = CRC32().also { it.update(envelope) }.value.toInt()
        header.putInt(crc)
        val bytes = ByteBuffer.allocate(frameSize)
        bytes.put(header.array())
        bytes.put(envelope)
        bytes.flip()
        try {
            FileChannel.open(
                segment.toPath(),
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
                StandardOpenOption.APPEND,
            ).use { ch ->
                while (bytes.hasRemaining()) ch.write(bytes)
                ch.force(false)
            }
            return StagingAppendResult.ACCEPTED
        } catch (e: Exception) {
            // Do not report acceptance; a partial tail will be discarded on read.
            throw e
        }
    }

    private fun activeSegment(): File {
        val existing = segments().lastOrNull { f ->
            val frames = readCompleteFrames(f)
            f.length() == frames.completeBytes && frames.completeBytes < SEGMENT_ROTATE_BYTES
        }
        return existing ?: File(directory, "${uuid()}$SEGMENT_SUFFIX")
    }

    data class ReadResult(val frames: List<ByteArray>, val completeBytes: Long, val truncatedTail: Boolean)

    fun readCompleteFrames(segment: File): ReadResult {
        val out = ArrayList<ByteArray>()
        var offset = 0L
        var truncated = false
        try {
            RandomAccessFile(segment, "r").use { raf ->
                val len = raf.length()
                while (offset + HEADER_BYTES <= len) {
                    raf.seek(offset)
                    val header = ByteArray(HEADER_BYTES)
                    raf.readFully(header)
                    val buf = ByteBuffer.wrap(header)
                    val magic = ByteArray(4).also { buf.get(it) }
                    val version = buf.get()
                    val reserved = ByteArray(3).also { buf.get(it) }
                    val payloadLen = buf.int
                    val expectedCrc = buf.int
                    if (!magic.contentEquals(MAGIC) || version != VERSION || reserved.any { it != 0.toByte() }) {
                        truncated = true
                        break
                    }
                    if (payloadLen <= 0 || payloadLen > MAX_FRAME_BYTES) {
                        truncated = true
                        break
                    }
                    val frameEnd = offset + HEADER_BYTES + payloadLen
                    if (frameEnd > len) {
                        truncated = true
                        break
                    }
                    val payload = ByteArray(payloadLen)
                    raf.readFully(payload)
                    val crc = CRC32().also { it.update(payload) }.value.toInt()
                    if (crc != expectedCrc) {
                        truncated = true
                        break
                    }
                    out += payload
                    offset = frameEnd
                }
                if (offset < len) truncated = true
            }
        } catch (_: Exception) {
            truncated = true
        }
        return ReadResult(out, offset, truncated)
    }

    @Synchronized
    fun completeBytes(segment: File): Long = readCompleteFrames(segment).completeBytes

    /** Imports frames in order; a segment is deleted only after its processor returns true. */
    @Synchronized
    fun importAndDelete(processor: (ByteArray) -> Boolean): ImportSummary {
        var imported = 0
        var deleted = 0
        var aborted = false
        for (segment in segments()) {
            if (aborted) break
            val frames = readCompleteFrames(segment)
            for (frame in frames.frames) {
                if (!processor(frame)) {
                    aborted = true
                    break
                }
                imported++
            }
            if (!aborted) {
                if (segment.delete()) deleted++
            }
        }
        return ImportSummary(imported, deleted, aborted)
    }

    data class ImportSummary(val framesImported: Int, val segmentsDeleted: Int, val aborted: Boolean)

    /** Bounds staging directory bytes before accepting new sessions. */
    @Synchronized
    fun shouldBackpressure(): Boolean =
        totalCompleteBytes() + HEADER_BYTES > maxBytes || freeSpace() < minFreeBytes

    companion object {
        const val DEFAULT_MAX_BYTES = 50L * 1024 * 1024
        const val DEFAULT_MIN_FREE_BYTES = 256L * 1024 * 1024
        const val MAX_FRAME_BYTES = 8 * 1024 * 1024
        private const val HEADER_BYTES = 16
        private const val SEGMENT_ROTATE_BYTES = 4L * 1024 * 1024
        private const val SEGMENT_SUFFIX = ".stg"
        private val MAGIC = byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'S'.code.toByte(), 'G'.code.toByte())
        private const val VERSION: Byte = 1
    }
}
