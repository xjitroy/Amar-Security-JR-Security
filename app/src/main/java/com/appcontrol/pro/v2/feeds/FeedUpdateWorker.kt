package com.appcontrol.pro.v2.feeds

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
import java.util.concurrent.TimeUnit

/**
 * Keeps the bundled threat feeds current.
 *
 * - Periodic: twice daily (12 h) with a CONNECTED constraint, plus an
 *   on-open check (Jit, 23:37 IST: everything updates automatically).
 *   Spamhaus asks for at most one DROP download per day — its per-feed
 *   24 h gate in the updater keeps that promise inside the 12 h cycle;
 *   conditional GETs make unchanged feeds cost a single 304.
 * - Manual: [FeedUpdateScheduler.refreshNow] enqueues an immediate
 *   one-time run (Settings → Threat feeds → Refresh now).
 *
 * A run succeeds when at least one feed updated or was confirmed current;
 * total transport failure returns retry (exponential backoff) while the
 * last good data stays in place.
 */
class FeedUpdateWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        // Belt and braces: protection off = no feed work,
        // even if a stale request runs.
        if (!com.appcontrol.pro.v2.platform.MonitoringSettings
                .isEnabled(applicationContext)
        ) {
            return Result.success()
        }
        return try {
            val results = FeedUpdater(applicationContext).updateAll()
            val anyUsable = results.any {
                it is FeedUpdater.FeedUpdateResult.Updated ||
                    it is FeedUpdater.FeedUpdateResult.NotModified
            }
            if (anyUsable || runAttemptCount >= 3) Result.success() else Result.retry()
        } catch (e: Exception) {
            if (runAttemptCount < 3) Result.retry() else Result.failure()
        }
    }
}

/** Arms [FeedUpdateWorker]; called by the coordinator at app start / boot. */
object FeedUpdateScheduler {

    const val WORK_PERIODIC = "threat_feed_update_periodic"
    const val WORK_MANUAL = "threat_feed_update_manual"
    const val WORK_OPEN = "threat_feed_update_open"
    private const val PREFS_NAME = "feed_update_scheduler"
    private const val KEY_LAST_OPEN_CHECK_MS = "last_open_check_ms"
    private const val KEY_SPEC_VERSION = "spec_version"
    private const val OPEN_CHECK_MIN_INTERVAL_MS: Long = 60L * 60 * 1000

    /**
     * Scheduling spec version. Bump when the periodic request's
     * period/constraints change so the next [arm] re-cadences once
     * with UPDATE; steady-state arms use KEEP.
     */
    private const val SPEC_VERSION = 3

    /**
     * Arms the twice-daily periodic update.
     *
     * v2.1.3 cadence fix: this previously used
     * [ExistingPeriodicWorkPolicy.UPDATE] on every app start, which
     * replaces the periodic work and restarts its 12 h clock — a
     * user opening the app a few times a day could starve the true
     * background cadence indefinitely. Now the first arm after an
     * upgrade re-cadences once (spec-version gate), and every
     * later arm KEEPs the existing schedule so the twice-daily
     * background rhythm survives app opens and reboots.
     *
     * Constraints stay CONNECTED-only: any network (including
     * metered mobile data) satisfies them, and no battery/charging
     * constraint can silently block updates on aggressive OEM
     * battery managers (e.g. Vivo). Downloads are conditional
     * GETs, so a run on mobile data costs almost nothing when
     * feeds are unchanged.
     */
    fun arm(context: Context) {
        val appContext = context.applicationContext
        // Network Protection OFF = no feed background work
        // (Jit, 19:20 IST).
        if (!com.appcontrol.pro.v2.platform.MonitoringSettings.isEnabled(appContext)) {
            cancel(appContext)
            return
        }
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val specChanged = prefs.getInt(KEY_SPEC_VERSION, 0) != SPEC_VERSION
        val request = PeriodicWorkRequestBuilder<FeedUpdateWorker>(
            FeedSchedule.PERIOD_MS, TimeUnit.MILLISECONDS,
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
     * On-open update check (every app open; ETag-conditional, so an
     * unchanged feed costs one 304). Gated to at most once per hour so
     * rapid reopens don't hammer sources; per-feed gates (Spamhaus
     * 24 h) still apply inside the updater.
     */
    fun checkOnOpen(context: Context) {
        val appContext = context.applicationContext
        if (!com.appcontrol.pro.v2.platform.MonitoringSettings.isEnabled(appContext)) return
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val last = prefs.getLong(KEY_LAST_OPEN_CHECK_MS, 0L)
        if (now - last < OPEN_CHECK_MIN_INTERVAL_MS) return
        prefs.edit().putLong(KEY_LAST_OPEN_CHECK_MS, now).apply()
        val request = OneTimeWorkRequestBuilder<FeedUpdateWorker>()
            .setConstraints(connectedConstraints())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(appContext).enqueueUniqueWork(
            WORK_OPEN, ExistingWorkPolicy.KEEP, request,
        )
    }

    /** Immediate manual refresh (supersedes a queued manual run). */
    fun refreshNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<FeedUpdateWorker>()
            .setConstraints(connectedConstraints())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            WORK_MANUAL, ExistingWorkPolicy.REPLACE, request,
        )
    }

    fun cancel(context: Context) {
        val workManager = WorkManager.getInstance(context.applicationContext)
        workManager.cancelUniqueWork(WORK_PERIODIC)
        workManager.cancelUniqueWork(WORK_MANUAL)
        workManager.cancelUniqueWork(WORK_OPEN)
    }

    private fun connectedConstraints(): Constraints =
        Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
}
