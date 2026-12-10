package com.appcontrol.pro.v2.permanentdelete

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.SecureRandom

/**
 * Injectable IO seams for the wipe engine (probe / writer / clock /
 * sleeper), so purpose-proof tests can drive the exact production logic
 * with a temp-dir harness and a scripted free-space probe.
 *
 * Pure JVM: no Android imports in this file.
 */

/** Measures storage. The Android implementation uses StatFs. */
fun interface FreeSpaceProbe {
    fun snapshot(): StorageSnapshot
}

/** Outcome of writing one temp file. */
data class WriteOutcome(
    /** Bytes actually written (may be < target on ENOSPC or cancel). */
    val bytesWritten: Long,
    /** True when the storage reported "no space left" — treated as full. */
    val hitNoSpace: Boolean,
    /** True when [TempFileWriter.writeChunk] stopped due to cancellation. */
    val cancelled: Boolean,
)

/**
 * Writes one random-data temp file of up to [targetBytes].
 * Implementations must only ever create/write the given [file] (a new
 * temp file inside the dedicated wipe directory) and must fsync before
 * returning so the bytes really reach the storage.
 */
fun interface TempFileWriter {
    fun writeChunk(
        file: File,
        targetBytes: Long,
        shouldContinue: () -> Boolean,
        onBytesWritten: (Long) -> Unit,
    ): WriteOutcome
}

/**
 * Production writer: [SecureRandom] data through [WipeConfig.bufferBytes]
 * buffers, fsync per file. ENOSPC ("No space left on device") is reported
 * as [WriteOutcome.hitNoSpace] instead of throwing, so the engine can
 * treat it as "storage full" and finish the fill cleanly.
 */
class SecureRandomTempFileWriter(
    private val config: WipeConfig = WipeConfig(),
    private val random: SecureRandom = SecureRandom(),
) : TempFileWriter {

    override fun writeChunk(
        file: File,
        targetBytes: Long,
        shouldContinue: () -> Boolean,
        onBytesWritten: (Long) -> Unit,
    ): WriteOutcome {
        val buffer = ByteArray(config.bufferBytes.coerceAtLeast(1))
        var written = 0L
        var hitNoSpace = false
        var cancelled = false
        FileOutputStream(file).use { out ->
            try {
                while (written < targetBytes) {
                    if (!shouldContinue()) {
                        cancelled = true
                        break
                    }
                    val chunk = minOf(buffer.size.toLong(), targetBytes - written).toInt()
                    random.nextBytes(buffer)
                    out.write(buffer, 0, chunk)
                    written += chunk
                    onBytesWritten(written)
                }
                out.flush()
                // fsync: the overwrite only counts once bytes are on the
                // storage medium, not just in the page cache.
                runCatching { out.fd.sync() }
            } catch (e: IOException) {
                if (isNoSpace(e)) {
                    hitNoSpace = true
                    runCatching { out.fd.sync() }
                } else {
                    throw e
                }
            }
        }
        return WriteOutcome(
            bytesWritten = written,
            hitNoSpace = hitNoSpace,
            cancelled = cancelled,
        )
    }

    companion object {
        /** ENOSPC detection across Android/Linux message spellings. */
        fun isNoSpace(e: Throwable): Boolean {
            var cause: Throwable? = e
            while (cause != null) {
                val message = cause.message.orEmpty()
                if (
                    message.contains("No space left", ignoreCase = true) ||
                    message.contains("ENOSPC", ignoreCase = true) ||
                    message.contains("not enough space", ignoreCase = true)
                ) {
                    return true
                }
                cause = cause.cause
            }
            return false
        }
    }
}
