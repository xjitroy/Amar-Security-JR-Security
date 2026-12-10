package com.appcontrol.pro.v2.permanentdelete

/**
 * Permanent Delete (v2.1, Jit 7 Dec 2026) — free-space sanitization models.
 *
 * The feature overwrites *unused* storage space with random data so that
 * previously deleted files become much harder to recover. It never modifies
 * or deletes existing files: the engine only writes new temporary files
 * inside a dedicated app directory and removes them again.
 *
 * Honest limits (stated in the UI and in every report):
 * - Modern flash storage uses wear-leveling, so complete physical erasure
 *   of every old block cannot be guaranteed by any app-level overwrite.
 * - Android reserves part of the storage for the system; an app cannot
 *   fill that reserved space.
 *
 * This file is pure Kotlin/JVM (no Android imports) so the engine can be
 * unit-tested on the host with a fake probe/writer harness.
 */

/**
 * Wipe modes. There is deliberately no 1-pass mode (Jit, 7 Dec 2026
 * 21:40 IST): [DEEP] is the default.
 */
enum class WipeMode(
    /** Number of full overwrite passes. */
    val passes: Int,
    /** Maximum dynamic-recheck fill loops per pass. */
    val maxRecheckLoops: Int,
) {
    /** Thorough free-space overwrite. */
    DEEP(passes = 2, maxRecheckLoops = 5),

    /** Extended free-space overwrite with extended recheck loops. */
    ADVANCED(passes = 3, maxRecheckLoops = 10),
}

/**
 * The seven flow steps shown in the progress UI, in order
 * (design ref 08-permanent-delete-flow).
 */
enum class WipePhase {
    /** Measure total/used/free storage and the usable free space. */
    STORAGE_ANALYSIS,

    /** Confirm the dedicated temp directory; existing files stay untouched. */
    FILE_PROTECTION,

    /** Write random-data temp files until only the safety margin is free. */
    OVERWRITING,

    /** Re-measure free space; fill again if new space appeared. */
    RECHECK,

    /** Delete this pass's temp files and start the next pass. */
    MULTIPLE_PASSES,

    /** Remove every temporary file and return the storage. */
    CLEANUP,

    /** Build the sanitization report with coverage proof. */
    REPORT,
}

/** A point-in-time storage measurement. */
data class StorageSnapshot(
    val totalBytes: Long,
    /** Space usable by this app (excludes Android's reserved space). */
    val freeBytes: Long,
) {
    val usedBytes: Long get() = (totalBytes - freeBytes).coerceAtLeast(0L)
}

/**
 * Engine tuning. Defaults follow the spec: safety margin
 * `max(256 MiB, 0.5% of total)`, temp files of 64–256 MB written through
 * 1 MB buffers. Tests inject small values.
 */
data class WipeConfig(
    /** Minimum free space always left untouched (never literal 0 bytes). */
    val minMarginBytes: Long = 256L * 1024 * 1024,
    /** Margin as a fraction of total storage; the larger of the two wins. */
    val marginFraction: Double = 0.005,
    /** Largest single temp file. */
    val maxChunkBytes: Long = 256L * 1024 * 1024,
    /** Smallest temp file, except the final partial file of a fill. */
    val minChunkBytes: Long = 64L * 1024 * 1024,
    /** Write buffer size inside a temp file. */
    val bufferBytes: Int = 1024 * 1024,
    /**
     * A recheck only fills again when free space exceeds
     * `margin + recheckThresholdBytes`, so tiny fluctuations from other
     * apps do not spin the loop.
     */
    val recheckThresholdBytes: Long = 16L * 1024 * 1024,
    /** Wait before each recheck measurement (lets the FS settle). */
    val recheckDelayMs: Long = 1_500L,
) {
    /** Safety margin for a storage of [totalBytes]: max(256 MiB, 0.5%). */
    fun marginFor(totalBytes: Long): Long =
        maxOf(minMarginBytes, (totalBytes * marginFraction).toLong())
}

/** Progress snapshot emitted by the engine while a wipe runs. */
data class WipeProgress(
    val phase: WipePhase,
    val mode: WipeMode,
    /** 1-based current pass. */
    val pass: Int,
    val totalPasses: Int,
    /** Recheck loops completed in the current pass. */
    val recheckLoop: Int,
    /** Random bytes written across all passes so far. */
    val bytesWrittenTotal: Long,
    /** Random bytes written in the current pass so far. */
    val bytesWrittenThisPass: Long,
    /** Usable free space measured at the start of the current pass. */
    val usableAtPassStart: Long,
    /** Latest measured free space (includes the safety margin). */
    val currentFreeBytes: Long,
    /** Safety margin in effect for this run. */
    val marginBytes: Long,
    val startedAtMs: Long,
) {
    /** Current-pass coverage: written / usable-at-pass-start, 0..100. */
    val passCoveragePercent: Double
        get() = coveragePercent(bytesWrittenThisPass, usableAtPassStart)
}

/** Result of one completed (or interrupted) pass. */
data class PassResult(
    /** 1-based pass number. */
    val pass: Int,
    val bytesWritten: Long,
    /** Usable free space at pass start (free − margin). */
    val usableAtStart: Long,
    val recheckLoops: Int,
    /** True when the fill stopped because the storage reported full. */
    val hitStorageFull: Boolean,
) {
    /** Coverage proof for this pass: written / usable-at-start, 0..100. */
    val coveragePercent: Double get() = coveragePercent(bytesWritten, usableAtStart)
}

/**
 * Final sanitization report — the coverage proof shown to the user.
 * [overallCoveragePercent] is total written over the sum of per-pass
 * usable space, capped at 100. It proves how much of the *usable* free
 * space was overwritten; it is never a claim of 100% physical erasure
 * (flash wear-leveling, see file header).
 */
data class SanitizationReport(
    val mode: WipeMode,
    val cancelled: Boolean,
    val totalBytesWritten: Long,
    val passes: List<PassResult>,
    val totalRecheckLoops: Int,
    val durationMs: Long,
    /** Storage measured at run start. */
    val totalStorageBytes: Long,
    val freeAtStartBytes: Long,
    val marginBytes: Long,
    /** Temp files removed by the final cleanup. */
    val tempFilesCleaned: Int,
    /** Non-fatal problems worth surfacing honestly (may be empty). */
    val warnings: List<String> = emptyList(),
) {
    val passesCompleted: Int get() = passes.size

    val overallCoveragePercent: Double
        get() {
            val usableSum = passes.sumOf { it.usableAtStart }
            return coveragePercent(totalBytesWritten, usableSum)
        }
}

/** written / usable × 100, capped to 0..100; 0 usable counts as covered. */
internal fun coveragePercent(written: Long, usable: Long): Double {
    if (usable <= 0L) return 100.0
    return (written.toDouble() / usable.toDouble() * 100.0).coerceIn(0.0, 100.0)
}
