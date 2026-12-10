package com.appcontrol.pro.v2.offline

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.appcontrol.pro.v2.AppGraph
import java.util.concurrent.TimeUnit

/**
 * Keeps the offline detection database current, fully automatically:
 *
 *  - Periodic: once daily (CONNECTED constraint) — background
 *    updates even when the app is never opened. A DB change
 *    never triggers a scan (Jit, 19:20 IST); the same daily
 *    wakeup runs the automatic full-scan due check.
 *  - On open: [OfflineDbUpdateScheduler.checkOnOpen] enqueues an immediate
 *    one-time run (coalesced; the updater itself throttles repeat checks).
 *
 * Verification + rollback live in [OfflineDbUpdater]/[OfflineDbManager];
 * this worker only schedules and reports retry-worthiness.
 */
class OfflineDbUpdateWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        return try {
            // v2.1.7 (Jit, 19:20 IST): DATABASE != SCAN TRIGGER.
            // A DB change never starts a scan — scans simply use
            // the latest DB when they run. force = false applies
            // the updater's 24 h automatic-check throttle (a
            // manual "Update now" in Settings still forces), and
            // the content-digest gate avoids rebuilding the pack
            // when nothing really changed.
            AppGraph.offlineDbUpdater.checkAndUpdate(force = false)
            // The daily wakeup also carries the automatic
            // full-scan due check (7/14/30-day schedule): one
            // routine background job, not two. The due check
            // itself decides — it scans only when the schedule
            // says due, never because the DB changed.
            runCatching {
                com.appcontrol.pro.v2.engine.FullScanDueCheck.run(applicationContext)
            }
            // No retry chain: the next daily / process-start
            // check retries naturally.
            Result.success()
        } catch (e: Exception) {
            Result.success()
        }
    }
}

/**
 * Pure next-due computation for automatic offline-DB checks
 * (v2.1.3). Anchored at the last completed activity (check or
 * update, whichever is newer); 0 means due now. Shown in the UI
 * as the honest "next automatic update" time — WorkManager may
 * run later under constraints, so past-due renders as "due now"
 * rather than a promised exact moment.
 */
object OfflineDbSchedule {

    /** Daily periodic cadence (matches the worker below). */
    const val PERIOD_MS: Long = 24L * 60 * 60 * 1000

    fun nextDueMs(lastCheckedMs: Long, lastUpdatedMs: Long): Long {
        val base = maxOf(lastCheckedMs, lastUpdatedMs)
        if (base <= 0L) return 0L
        return base + PERIOD_MS
    }

    fun isDue(nextDueMs: Long, nowMs: Long): Boolean =
        nextDueMs <= 0L || nowMs >= nextDueMs
}

/** Arms [OfflineDbUpdateWorker]; called at app start and on boot. */
object OfflineDbUpdateScheduler {

    const val WORK_PERIODIC = "offline_db_update_periodic"
    const val WORK_ON_OPEN = "offline_db_update_on_open"

    private const val PREFS_NAME = "offline_db_update_scheduler"
    private const val KEY_SPEC_VERSION = "spec_version"

    /**
     * Scheduling spec version. Bump when the periodic request's
     * period/constraints change so the next [arm] re-cadences once
     * with UPDATE; steady-state arms use KEEP.
     */
    private const val SPEC_VERSION = 3

    /**
     * Arms the daily (24 h) periodic update.
     *
     * v2.1.3 cadence fix: this previously used
     * [ExistingPeriodicWorkPolicy.UPDATE] on every app start,
     * restarting the clock each time and starving the true
     * background cadence for frequent openers. Now the first arm
     * after an upgrade re-cadences once (spec-version gate) and
     * later arms KEEP the existing schedule across app opens and
     * reboots. Constraints stay CONNECTED-only (any network,
     * including metered; no battery/charging gate that aggressive
     * OEM battery managers could silently block forever).
     */
    fun arm(context: Context) {
        val appContext = context.applicationContext
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val specChanged = prefs.getInt(KEY_SPEC_VERSION, 0) != SPEC_VERSION
        val request = PeriodicWorkRequestBuilder<OfflineDbUpdateWorker>(
            OfflineDbSchedule.PERIOD_MS, TimeUnit.MILLISECONDS,
        )
            .setConstraints(connectedConstraints())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(appContext).enqueueUniquePeriodicWork(
            WORK_PERIODIC,
            if (specChanged) {
                ExistingPeriodicWorkPolicy.UPDATE
            } else {
                ExistingPeriodicWorkPolicy.KEEP
            },
            request,
        )
        if (specChanged) {
            prefs.edit().putInt(KEY_SPEC_VERSION, SPEC_VERSION).apply()
        }
    }

    /**
     * Immediate check on app open. KEEP policy coalesces rapid re-opens;
     * the updater's own interval throttle makes repeat checks cheap (304s).
     */
    fun checkOnOpen(context: Context) {
        val request = OneTimeWorkRequestBuilder<OfflineDbUpdateWorker>()
            .setConstraints(connectedConstraints())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            WORK_ON_OPEN, ExistingWorkPolicy.KEEP, request,
        )
    }

    private fun connectedConstraints(): Constraints =
        Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
}
