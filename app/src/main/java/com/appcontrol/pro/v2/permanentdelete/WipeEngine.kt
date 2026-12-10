package com.appcontrol.pro.v2.permanentdelete

import java.io.File
import java.io.IOException

/**
 * Permanent Delete wipe engine — the seven-step flow (design ref 08):
 *
 * 1. Storage Analysis — measure total/free, derive usable free space
 *    (free − safety margin).
 * 2. Existing File Protection — only new temp files inside the dedicated
 *    [workDir] are ever created; nothing else on the phone is touched.
 * 3. Random Data Overwriting — fill usable free space with random-data
 *    temp files (64–256 MB, fsync per file) until only the safety
 *    margin remains. ENOSPC is treated as "full", never as a crash.
 * 4. Dynamic Storage Recheck — after a short wait, re-measure; if new
 *    free space appeared above margin + threshold (other apps freed
 *    space meanwhile), fill again. Bounded per mode, stops when stable.
 * 5. Multiple Passes — delete the pass's temp files so their blocks
 *    recycle, then repeat (Deep = 2, Advanced = 3).
 * 6. Temporary File Cleanup — finally-block removal of every temp file;
 *    [cleanupLeftovers] covers the process-died case on next launch.
 * 7. Sanitization Report — bytes written, passes, recheck loops,
 *    duration and per-pass coverage proof (written / usable at pass
 *    start). Never claims 100% physical erasure (flash wear-leveling).
 *
 * The safety margin is `max(256 MiB, 0.5% of total)` so the storage is
 * never driven to literal 0 bytes free — other apps and Android itself
 * keep working during the wipe.
 *
 * Pure JVM and fully injectable (probe / writer / clock / sleeper) for
 * purpose-proof unit tests. Cancellation is cooperative: [isCancelled]
 * is polled between write buffers and between engine steps; a cancelled
 * run still cleans up its temp files before returning.
 */
class WipeEngine(
    private val workDir: File,
    private val probe: FreeSpaceProbe,
    private val writer: TempFileWriter,
    private val config: WipeConfig = WipeConfig(),
    private val clock: () -> Long = System::currentTimeMillis,
    private val sleeper: (Long) -> Unit = { ms -> Thread.sleep(ms) },
) {

    /**
     * Runs a full wipe. Blocking — call from a background dispatcher.
     * [onProgress] is invoked on the calling thread.
     */
    fun run(
        mode: WipeMode,
        isCancelled: () -> Boolean,
        onProgress: (WipeProgress) -> Unit,
    ): SanitizationReport {
        val startedAt = clock()
        val warnings = mutableListOf<String>()
        var totalWritten = 0L
        var totalRecheckLoops = 0
        val passResults = mutableListOf<PassResult>()
        var cleaned = 0
        var cancelled = false
        var initial = StorageSnapshot(totalBytes = 0, freeBytes = 0)
        var margin = config.minMarginBytes

        fun emit(
            phase: WipePhase,
            pass: Int,
            recheckLoop: Int,
            writtenThisPass: Long,
            usableAtPassStart: Long,
            freeBytes: Long,
            bytesWrittenTotal: Long = totalWritten,
        ) {
            onProgress(
                WipeProgress(
                    phase = phase,
                    mode = mode,
                    pass = pass,
                    totalPasses = mode.passes,
                    recheckLoop = recheckLoop,
                    bytesWrittenTotal = bytesWrittenTotal,
                    bytesWrittenThisPass = writtenThisPass,
                    usableAtPassStart = usableAtPassStart,
                    currentFreeBytes = freeBytes,
                    marginBytes = margin,
                    startedAtMs = startedAt,
                ),
            )
        }

        try {
            // -- Step 1: Storage Analysis ---------------------------------
            initial = probe.snapshot()
            margin = config.marginFor(initial.totalBytes)
            emit(WipePhase.STORAGE_ANALYSIS, 1, 0, 0, usable(initial.freeBytes, margin), initial.freeBytes)

            // -- Step 2: Existing File Protection -------------------------
            // The wipe only ever creates files with our prefix inside the
            // dedicated directory. Preparing it here (and removing stale
            // leftovers from a previous crashed run) is the protection
            // boundary: existing files elsewhere are never opened.
            ensureWorkDir()
            val stale = deleteTempFiles()
            if (stale > 0) {
                warnings += "Removed $stale leftover temporary file(s) from an earlier interrupted wipe."
            }
            emit(WipePhase.FILE_PROTECTION, 1, 0, 0, usable(initial.freeBytes, margin), probe.snapshot().freeBytes)

            // -- Steps 3–5: passes with dynamic recheck -------------------
            for (pass in 1..mode.passes) {
                if (isCancelled()) {
                    cancelled = true
                    break
                }
                if (pass > 1) {
                    // Step 5: Multiple Passes — previous pass files were
                    // deleted at the end of that pass, so their blocks are
                    // free again for this pass to overwrite differently.
                    val freeNow = probe.snapshot().freeBytes
                    emit(WipePhase.MULTIPLE_PASSES, pass, 0, 0, usable(freeNow, margin), freeNow)
                }

                val passStart = probe.snapshot()
                val usableAtStart = usable(passStart.freeBytes, margin)
                var writtenThisPass = 0L
                var hitFull = false
                var recheckLoops = 0

                // Step 3: initial fill.
                val firstFill = fillOnce(
                    mode = mode,
                    pass = pass,
                    usableAtPassStart = usableAtStart,
                    margin = margin,
                    writtenThisPassBefore = { writtenThisPass },
                    totalWrittenBefore = { totalWritten },
                    onWritten = { delta ->
                        writtenThisPass += delta
                        totalWritten += delta
                    },
                    isCancelled = isCancelled,
                    emit = { phase, loop, written, total, usableStart, free ->
                        emit(phase, pass, loop, written, usableStart, free, total)
                    },
                )
                hitFull = hitFull || firstFill.hitFull
                if (firstFill.cancelled) {
                    cancelled = true
                }

                // Step 4: Dynamic Storage Recheck loops.
                while (!cancelled && recheckLoops < mode.maxRecheckLoops) {
                    if (isCancelled()) {
                        cancelled = true
                        break
                    }
                    recheckLoops++
                    totalRecheckLoops++
                    emit(
                        WipePhase.RECHECK, pass, recheckLoops, writtenThisPass,
                        usableAtStart, probe.snapshot().freeBytes,
                    )
                    sleeper(config.recheckDelayMs)
                    if (isCancelled()) {
                        cancelled = true
                        break
                    }
                    val rechecked = probe.snapshot()
                    val newSpace = rechecked.freeBytes - margin
                    if (newSpace <= config.recheckThresholdBytes) {
                        // Stable: nothing meaningful reappeared.
                        break
                    }
                    val refill = fillOnce(
                        mode = mode,
                        pass = pass,
                        usableAtPassStart = usableAtStart,
                        margin = margin,
                        writtenThisPassBefore = { writtenThisPass },
                    totalWrittenBefore = { totalWritten },
                        onWritten = { delta ->
                            writtenThisPass += delta
                            totalWritten += delta
                        },
                        isCancelled = isCancelled,
                        emit = { phase, loop, written, total, usableStart, free ->
                            emit(phase, pass, loop, written, usableStart, free, total)
                        },
                        recheckLoop = recheckLoops,
                    )
                    hitFull = hitFull || refill.hitFull
                    if (refill.cancelled) cancelled = true
                    if (refill.bytesWritten <= 0L && !refill.cancelled) {
                        // Probe said space exists but nothing could be
                        // written — stop instead of spinning.
                        break
                    }
                }

                passResults += PassResult(
                    pass = pass,
                    bytesWritten = writtenThisPass,
                    usableAtStart = usableAtStart,
                    recheckLoops = recheckLoops,
                    hitStorageFull = hitFull,
                )

                // Recycle this pass's blocks before the next pass (and
                // before cleanup accounting). On cancel the finally
                // block below performs the same removal.
                if (pass < mode.passes && !cancelled) {
                    deleteTempFiles()
                }
                if (cancelled) break
            }
        } catch (e: IOException) {
            // A non-ENOSPC IO failure (e.g. storage unmounted) ends the
            // run honestly; cleanup still happens in finally.
            android.util.Log.w("WipeEngine", "Wipe stopped early", e)
            warnings += "The wipe stopped early because of a storage " +
                "problem. Temporary files were removed."
            cancelled = true
        } finally {
            // -- Step 6: Temporary File Cleanup ---------------------------
            runCatching {
                emit(
                    WipePhase.CLEANUP,
                    passResults.size.coerceAtLeast(1),
                    0,
                    passResults.lastOrNull()?.bytesWritten ?: 0,
                    passResults.lastOrNull()?.usableAtStart ?: 0,
                    probe.snapshot().freeBytes,
                )
            }
            cleaned = deleteTempFiles()
        }

        // -- Step 7: Sanitization Report ----------------------------------
        val report = SanitizationReport(
            mode = mode,
            cancelled = cancelled,
            totalBytesWritten = totalWritten,
            passes = passResults,
            totalRecheckLoops = totalRecheckLoops,
            durationMs = (clock() - startedAt).coerceAtLeast(0),
            totalStorageBytes = initial.totalBytes,
            freeAtStartBytes = initial.freeBytes,
            marginBytes = margin,
            tempFilesCleaned = cleaned,
            warnings = warnings,
        )
        runCatching {
            emit(
                WipePhase.REPORT,
                report.passesCompleted.coerceAtLeast(1),
                0,
                passResults.lastOrNull()?.bytesWritten ?: 0,
                passResults.lastOrNull()?.usableAtStart ?: 0,
                probe.snapshot().freeBytes,
            )
        }
        return report
    }

    private data class FillResult(
        val bytesWritten: Long,
        val hitFull: Boolean,
        val cancelled: Boolean,
    )

    /**
     * Fills usable free space once: writes temp files until free space
     * reaches the safety margin, the storage reports full (ENOSPC), or
     * cancellation lands. Each file is `min(maxChunk, remaining)` bytes,
     * so files are 64–256 MB except a possible final partial file.
     */
    private fun fillOnce(
        mode: WipeMode,
        pass: Int,
        usableAtPassStart: Long,
        margin: Long,
        writtenThisPassBefore: () -> Long,
        totalWrittenBefore: () -> Long,
        onWritten: (Long) -> Unit,
        isCancelled: () -> Boolean,
        // (phase, recheckLoop, writtenThisPass, writtenTotal, usableAtStart, freeBytes)
        emit: (WipePhase, Int, Long, Long, Long, Long) -> Unit,
        recheckLoop: Int = 0,
    ): FillResult {
        var written = 0L
        var hitFull = false
        var cancelled = false
        var fileIndex = nextFileIndex()
        while (true) {
            if (isCancelled()) {
                cancelled = true
                break
            }
            val free = probe.snapshot().freeBytes
            val remaining = free - margin
            if (remaining <= 0L) break
            // A tiny remainder below the minimum chunk is still written
            // as one final partial file; anything larger uses full-size
            // chunks (64–256 MB with production config).
            val target = minOf(config.maxChunkBytes, remaining)
            val file = File(workDir, tempFileName(pass, fileIndex++))
            val outcome = writer.writeChunk(
                file = file,
                targetBytes = target,
                shouldContinue = { !isCancelled() },
                onBytesWritten = { fileBytes ->
                    // writtenThisPassBefore() already includes this fill's
                    // completed files (onWritten runs per finished file);
                    // add only the in-flight file's bytes.
                    emit(
                        WipePhase.OVERWRITING,
                        recheckLoop,
                        writtenThisPassBefore() + fileBytes,
                        totalWrittenBefore() + fileBytes,
                        usableAtPassStart,
                        probe.snapshot().freeBytes,
                    )
                },
            )
            written += outcome.bytesWritten
            onWritten(outcome.bytesWritten)
            emit(
                WipePhase.OVERWRITING,
                recheckLoop,
                writtenThisPassBefore(),
                totalWrittenBefore(),
                usableAtPassStart,
                probe.snapshot().freeBytes,
            )
            if (outcome.cancelled) {
                cancelled = true
                break
            }
            if (outcome.hitNoSpace) {
                // ENOSPC = storage full: the fill goal is reached.
                hitFull = true
                break
            }
            if (outcome.bytesWritten <= 0L) {
                // No progress possible; avoid an infinite loop.
                hitFull = true
                break
            }
        }
        return FillResult(bytesWritten = written, hitFull = hitFull, cancelled = cancelled)
    }

    private fun usable(freeBytes: Long, margin: Long): Long =
        (freeBytes - margin).coerceAtLeast(0L)

    private fun ensureWorkDir() {
        if (!workDir.exists()) workDir.mkdirs()
    }

    /** Next free temp-file index so names never collide across fills. */
    private fun nextFileIndex(): Int {
        val existing = workDir.listFiles { f -> f.name.startsWith(TEMP_PREFIX) }.orEmpty()
        return existing.size
    }

    private fun tempFileName(pass: Int, index: Int): String =
        "${TEMP_PREFIX}p${pass}_${index}_${clock()}.tmp"

    /**
     * Deletes only this engine's own temp files (prefix-guarded) inside
     * [workDir]. Returns how many were removed. Other files — including
     * foreign files inside the directory — are never touched.
     */
    private fun deleteTempFiles(): Int = deleteTempFilesIn(workDir)

    companion object {
        /** Every wipe temp file starts with this prefix — the safety guard. */
        const val TEMP_PREFIX: String = "pd_wipe_"

        /**
         * Cleanup-on-next-launch: removes leftover wipe temp files after
         * the process died mid-wipe. Prefix-guarded, so it can never
         * delete anything else. Returns the number of files removed.
         */
        fun cleanupLeftovers(workDir: File): Int = deleteTempFilesIn(workDir)

        private fun deleteTempFilesIn(workDir: File): Int {
            val files = workDir.listFiles { f ->
                f.isFile && f.name.startsWith(TEMP_PREFIX)
            }.orEmpty()
            var removed = 0
            for (file in files) {
                if (runCatching { file.delete() }.getOrDefault(false)) removed++
            }
            return removed
        }
    }
}
