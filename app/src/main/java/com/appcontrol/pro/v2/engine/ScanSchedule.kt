package com.appcontrol.pro.v2.engine

/**
 * Full-scan scheduling (Jit, 8 Dec 2026 00:13): a full scan is
 * expensive, so it runs automatically only every [DEFAULT_INTERVAL_DAYS]
 * days (user-configurable 7/14/30). Opening the app shows the last
 * report — never a surprise rescan. Small events (installs,
 * downloads, permission changes) get targeted single-item scans
 * instead. Manual "Scan now" always runs immediately.
 */
object ScanSchedule {

    val INTERVAL_OPTIONS: List<Int> = listOf(7, 14, 30)
    const val DEFAULT_INTERVAL_DAYS: Int = 14

    /** Automatic scans defer below this battery level (unless charging). */
    const val LOW_BATTERY_PCT: Int = 15

    private const val DAY_MS: Long = 86_400_000L

    fun sanitizeInterval(days: Int): Int =
        if (days in INTERVAL_OPTIONS) days else DEFAULT_INTERVAL_DAYS

    /** True when an automatic full scan is due (never scanned → due). */
    fun isDue(lastFullScanMs: Long?, nowMs: Long, intervalDays: Int): Boolean {
        if (lastFullScanMs == null || lastFullScanMs <= 0L) return true
        return nowMs - lastFullScanMs >= sanitizeInterval(intervalDays) * DAY_MS
    }

    /** Next automatic full-scan instant (null = due now / never scanned). */
    fun nextAutoScanMs(lastFullScanMs: Long?, intervalDays: Int): Long? {
        if (lastFullScanMs == null || lastFullScanMs <= 0L) return null
        return lastFullScanMs + sanitizeInterval(intervalDays) * DAY_MS
    }

    /** Low battery defers automatic scans; manual scans never defer. */
    fun shouldDeferForBattery(batteryPct: Int, charging: Boolean): Boolean =
        !charging && batteryPct in 1 until LOW_BATTERY_PCT

    /**
     * After the user taps Stop, automatic scans stay off for this
     * window (v2.1.7, Jit 9 Dec 2026): stopping must never
     * immediately auto-restart. The next periodic due-check
     * (12 h cadence) is the earliest automatic retry; a manual
     * "Scan now" always runs at once.
     */
    const val STOP_SUPPRESS_MS: Long = 12L * 60 * 60 * 1000

    /**
     * After a failed automatic attempt, the next automatic try
     * waits this long (v2.1.7): a failing scan must not loop
     * through resumes and worker retries eating battery.
     */
    const val FAILED_BACKOFF_MS: Long = 30L * 60 * 1000

    /** True while a manual Stop still suppresses automatic scans. */
    fun isStopSuppressed(lastStoppedMs: Long, nowMs: Long): Boolean =
        lastStoppedMs > 0L && nowMs - lastStoppedMs < STOP_SUPPRESS_MS

    /** True while a recent failed attempt still backs automatic scans off. */
    fun isFailureBackedOff(lastFailedMs: Long, nowMs: Long): Boolean =
        lastFailedMs > 0L && nowMs - lastFailedMs < FAILED_BACKOFF_MS

    /**
     * Gate for automatic triggers: due AND battery OK AND not
     * stop-suppressed AND not failure-backed-off. Manual scans
     * bypass this gate entirely.
     */
    fun automaticScanAllowed(
        lastFullScanMs: Long?,
        nowMs: Long,
        intervalDays: Int,
        batteryPct: Int,
        charging: Boolean,
        lastStoppedMs: Long = 0L,
        lastFailedMs: Long = 0L,
    ): Boolean = isDue(lastFullScanMs, nowMs, intervalDays) &&
        !shouldDeferForBattery(batteryPct, charging) &&
        !isStopSuppressed(lastStoppedMs, nowMs) &&
        !isFailureBackedOff(lastFailedMs, nowMs)

    /**
     * Next automatic full-scan instant including stop/failure
     * suppression (null = due now / never scanned and not
     * suppressed). Shown honestly as "next automatic scan".
     */
    fun nextAutoScanMs(
        lastFullScanMs: Long?,
        intervalDays: Int,
        lastStoppedMs: Long,
        lastFailedMs: Long,
        nowMs: Long,
    ): Long? {
        val due = nextAutoScanMs(lastFullScanMs, intervalDays)
        var next = due ?: nowMs
        if (isStopSuppressed(lastStoppedMs, nowMs)) {
            next = maxOf(next, lastStoppedMs + STOP_SUPPRESS_MS)
        }
        if (isFailureBackedOff(lastFailedMs, nowMs)) {
            next = maxOf(next, lastFailedMs + FAILED_BACKOFF_MS)
        }
        return if (due == null && next == nowMs) null else next
    }

    /**
     * Why an automatic full-scan check did or did not run the scan
     * (v2.1.3 unified scheduling). Workers log the decision so a
     * deferred scan is diagnosable instead of silently absent.
     */
    enum class AutomaticScanDecision {
        RUN, NOT_DUE, DEFER_LOW_BATTERY, DEFER_RECENT_STOP, DEFER_RECENT_FAILURE,
    }

    /** [automaticScanAllowed] with its reason, for worker logging + tests. */
    fun automaticScanDecision(
        lastFullScanMs: Long?,
        nowMs: Long,
        intervalDays: Int,
        batteryPct: Int,
        charging: Boolean,
        lastStoppedMs: Long = 0L,
        lastFailedMs: Long = 0L,
    ): AutomaticScanDecision = when {
        !isDue(lastFullScanMs, nowMs, intervalDays) -> AutomaticScanDecision.NOT_DUE
        isStopSuppressed(lastStoppedMs, nowMs) ->
            AutomaticScanDecision.DEFER_RECENT_STOP
        isFailureBackedOff(lastFailedMs, nowMs) ->
            AutomaticScanDecision.DEFER_RECENT_FAILURE
        shouldDeferForBattery(batteryPct, charging) ->
            AutomaticScanDecision.DEFER_LOW_BATTERY
        else -> AutomaticScanDecision.RUN
    }
}
