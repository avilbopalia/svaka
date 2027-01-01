package com.svaka.messenger.vault.media

import android.media.MediaRecorder
import android.os.Build
import android.os.SystemClock
import java.io.File
import java.util.UUID

data class RecordedVoiceNote(
    val file: File,
    val durationMs: Long,
    val plainSizeBytes: Long,
    val mimeType: String = VoiceNoteMime.MP4_AAC,
)

object VoiceNoteMime {
    const val MP4_AAC = "audio/mp4"
}

/**
 * Voice-note recorder (FF-10): MediaRecorder AAC-LC (44.1 kHz mono, 64 kbps) into an app-private
 * cache temp file. The plaintext temp file is deleted by the caller after import+encryption
 * (see `AppServices.importVoiceNoteFile`); cancel deletes without sending. Never records in
 * background by itself — UI owns start/stop taps and the RECORD_AUDIO permission prompt.
 */
class VoiceNoteRecorder(private val context: android.content.Context) {
    private val cacheDir: File = context.cacheDir
    private var recorder: MediaRecorder? = null
    private var outputFile: File? = null
    private var startedAtElapsedMs = 0L
    private var pausedAccumMs = 0L
    private var pauseStartedAtMs = 0L
    private var paused = false

    val isRecording: Boolean get() = recorder != null && outputFile != null
    val isPaused: Boolean get() = paused

    @Synchronized
    fun start(): File {
        check(recorder == null) { "recording already in progress" }
        cacheDir.mkdirs()
        val file = File(cacheDir, "voice-${UUID.randomUUID()}.m4a")

        @Suppress("DEPRECATION")
        val mr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) MediaRecorder(context) else MediaRecorder()
        mr.setAudioSource(MediaRecorder.AudioSource.MIC)
        mr.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
        mr.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
        mr.setAudioSamplingRate(44_100)
        mr.setAudioChannels(1)
        mr.setAudioEncodingBitRate(64_000)
        mr.setOutputFile(file.absolutePath)
        mr.prepare()
        mr.start()
        recorder = mr
        outputFile = file
        startedAtElapsedMs = SystemClock.elapsedRealtime()
        pausedAccumMs = 0
        paused = false
        return file
    }

    @Synchronized
    fun pause() {
        val mr = recorder ?: return
        if (paused) return
        mr.pause()
        paused = true
        pauseStartedAtMs = SystemClock.elapsedRealtime()
    }

    @Synchronized
    fun resume() {
        val mr = recorder ?: return
        if (!paused) return
        mr.resume()
        pausedAccumMs += SystemClock.elapsedRealtime() - pauseStartedAtMs
        paused = false
    }

    fun elapsedMs(): Long {
        val started = startedAtElapsedMs
        if (started == 0L) return 0L
        val now = SystemClock.elapsedRealtime()
        val pausedExtra = if (paused) now - pauseStartedAtMs else 0L
        return maxOf(0L, now - started - pausedAccumMs - pausedExtra)
    }

    /** Stops recording and returns the temp file + duration. Caller must delete after import. */
    @Synchronized
    fun stop(): RecordedVoiceNote {
        val mr = recorder ?: throw IllegalStateException("not recording")
        val file = outputFile ?: throw IllegalStateException("no output file")
        val duration = elapsedMs()
        try {
            if (paused) {
                mr.resume()
                paused = false
            }
            mr.stop()
        } finally {
            runCatching { mr.release() }
            recorder = null
            outputFile = null
        }
        check(file.isFile && file.length() > 0) { "empty voice recording" }
        require(duration in 1..3_600_000L) { "voice duration out of bounds" }
        return RecordedVoiceNote(file = file, durationMs = duration, plainSizeBytes = file.length())
    }

    /** Discards the current recording without sending (cancel button). */
    @Synchronized
    fun cancel() {
        val mr = recorder
        val file = outputFile
        recorder = null
        outputFile = null
        paused = false
        if (mr != null) {
            runCatching { mr.stop() }
            runCatching { mr.release() }
        }
        file?.delete()
    }

    companion object {
        fun create(context: android.content.Context): VoiceNoteRecorder = VoiceNoteRecorder(context)
    }
}
