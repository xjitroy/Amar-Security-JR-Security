package com.appcontrol.pro.v2.platform

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import com.appcontrol.pro.v2.engine.ScanSchedule

/**
 * Persisted full-scan schedule (v2.1.1): chosen interval + last
 * completed full scan. Seeded from the latest stored report so
 * upgraders keep their real last-scan time.
 */
class ScanScheduleStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var intervalDays: Int
        get() = ScanSchedule.sanitizeInterval(
            prefs.getInt(KEY_INTERVAL, ScanSchedule.DEFAULT_INTERVAL_DAYS),
        )
        set(value) {
            prefs.edit()
                .putInt(KEY_INTERVAL, ScanSchedule.sanitizeInterval(value))
                .apply()
        }

    /** Last completed full scan (0 = never). */
    val lastFullScanMs: Long
        get() = prefs.getLong(KEY_LAST_FULL_SCAN, 0L)

    /**
     * Apps checked by that full scan (Jit, 9 Dec 2026): stored
     * WITH the full-scan time so the "Last full scan" summary
     * always pairs the real time with the real count — a later
     * partial background report can never zero it.
     */
    val lastFullScanAppsChecked: Int
        get() = prefs.getInt(KEY_LAST_FULL_SCAN_APPS, 0)

    fun recordFullScan(nowMs: Long, appsChecked: Int) {
        // A completed scan clears stop/failure suppression: the
        // schedule now runs from this completion (v2.1.7).
        prefs.edit()
            .putLong(KEY_LAST_FULL_SCAN, nowMs)
            .putInt(KEY_LAST_FULL_SCAN_APPS, appsChecked.coerceAtLeast(0))
            .remove(KEY_LAST_STOPPED)
            .remove(KEY_LAST_FAILED)
            .apply()
    }

    /** Last manual Stop of a scan (0 = none). Suppresses automatic scans. */
    val lastStoppedMs: Long
        get() = prefs.getLong(KEY_LAST_STOPPED, 0L)

    /** Last failed scan attempt (0 = none). Backs automatic scans off. */
    val lastFailedMs: Long
        get() = prefs.getLong(KEY_LAST_FAILED, 0L)

    fun recordStopped(nowMs: Long) {
        prefs.edit().putLong(KEY_LAST_STOPPED, nowMs).apply()
    }

    fun recordFailedAttempt(nowMs: Long) {
        prefs.edit().putLong(KEY_LAST_FAILED, nowMs).apply()
    }

    /** Seeds the last-scan time once (upgrade path); never overwrites. */
    fun seedLastFullScanIfAbsent(scannedAtMs: Long, appsChecked: Int = 0) {
        if (lastFullScanMs == 0L && scannedAtMs > 0L) {
            prefs.edit()
                .putLong(KEY_LAST_FULL_SCAN, scannedAtMs)
                .putInt(KEY_LAST_FULL_SCAN_APPS, appsChecked.coerceAtLeast(0))
                .apply()
        }
    }

    companion object {
        private const val PREFS_NAME = "scan_schedule_v211"
        private const val KEY_INTERVAL = "interval_days"
        private const val KEY_LAST_FULL_SCAN = "last_full_scan_ms"
        private const val KEY_LAST_FULL_SCAN_APPS = "last_full_scan_apps_checked"
        private const val KEY_LAST_STOPPED = "last_stopped_ms"
        private const val KEY_LAST_FAILED = "last_failed_ms"

        /** Current battery percent (0–100) + charging state. */
        fun batteryState(context: Context): Pair<Int, Boolean> {
            val intent = context.applicationContext.registerReceiver(
                null, IntentFilter(Intent.ACTION_BATTERY_CHANGED),
            ) ?: return 100 to true
            val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
            val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
            val pct = if (level >= 0 && scale > 0) level * 100 / scale else 100
            val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
            val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
            return pct to charging
        }

        /** True when an automatic full scan may run right now. */
        fun automaticScanAllowedNow(context: Context): Boolean {
            val store = ScanScheduleStore(context)
            val (pct, charging) = batteryState(context)
            return ScanSchedule.automaticScanAllowed(
                lastFullScanMs = store.lastFullScanMs.takeIf { it > 0L },
                nowMs = System.currentTimeMillis(),
                intervalDays = store.intervalDays,
                batteryPct = pct,
                charging = charging,
                lastStoppedMs = store.lastStoppedMs,
                lastFailedMs = store.lastFailedMs,
            )
        }
    }
}
