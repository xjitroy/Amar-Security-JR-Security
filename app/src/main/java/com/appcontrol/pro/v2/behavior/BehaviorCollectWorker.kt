package com.appcontrol.pro.v2.behavior

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * Periodic behavior-history collection (every 6 hours).
 *
 * Collection is local-only (NetworkStats/UsageStats/listener buckets), so
 * the work carries no network or charging constraints — history must keep
 * accumulating even offline, or baselines develop holes. Each run upserts
 * today's rows (idempotent) and prunes beyond 30 days.
 */
class BehaviorCollectWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        // Self-throttle (v2.1.7): at most one background
        // collection per 6 h; manual collectNow bypasses via
        // the input flag. Collection also happens inside scans.
        val manual = inputData.getBoolean(BehaviorCollectScheduler.INPUT_MANUAL, false)
        val prefs = applicationContext.getSharedPreferences(
            "behavior_collect", Context.MODE_PRIVATE,
        )
        val nowMs = System.currentTimeMillis()
        if (!manual && nowMs - prefs.getLong("last_collect_ms", 0L) < BehaviorCollectScheduler.MIN_INTERVAL_MS) {
            return Result.success()
        }
        prefs.edit().putLong("last_collect_ms", nowMs).apply()
        return try {
            BehaviorCollector.collect(applicationContext)
            // Analyze right after collecting so behavior anomalies and
            // threat-feed matches alert in the background (Jit 22:13),
            // not only when the user next opens the app. Dedupe inside
            // DangerNotifier prevents repeats across runs.
            runCatching {
                com.appcontrol.pro.v2.AppGraph.init(applicationContext)
                val engine = BehaviorEngine.create(applicationContext)
                val (report, networkDangers) = engine.collectAnalyzeAll()
                // Merge only policy-visible dangers: non-threat-marked
                // detections never re-enter the report/score through
                // the behavior worker (Jit, 8 Dec 2026 01:31), and
                // verified trusted apps never re-enter as permission
                // threats — their behavior findings merge as info
                // notes instead (trusted-apps rule, 8 Dec 2026 01:25).
                val rawDangers = report.dangers + networkDangers
                val dangers = com.appcontrol.pro.v2.platform.DangerNotifier
                    .visibleDangers(applicationContext, rawDangers)
                val infoNotes = com.appcontrol.pro.v2.platform.DangerNotifier
                    .trustedInfoNotes(applicationContext, rawDangers)
                com.appcontrol.pro.v2.engine.ScanGate.withLock {
                    com.appcontrol.pro.v2.engine.DangerReportMerger.replaceInfoNotes(
                        com.appcontrol.pro.v2.AppGraph.db,
                        com.appcontrol.pro.v2.engine.TrustedPolicy.BEHAVIOR_INFO_KINDS,
                        infoNotes,
                    )
                    val safeListed = runCatching {
                        com.appcontrol.pro.v2.platform.SafeListStore(applicationContext)
                            .packages()
                    }.getOrDefault(emptySet())
                    com.appcontrol.pro.v2.engine.DangerReportMerger.replaceKinds(
                        com.appcontrol.pro.v2.AppGraph.db,
                        setOf(
                            com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY,
                            com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED,
                        ),
                        dangers.filter {
                            it.kind == com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY ||
                                it.kind == com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED
                        },
                        safeListed = safeListed,
                        appsChecked = report.coverage.appsAnalyzed,
                    )
                    com.appcontrol.pro.v2.engine.DangerReportMerger.upsert(
                        com.appcontrol.pro.v2.AppGraph.db,
                        dangers.filter {
                            it.kind != com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY &&
                                it.kind != com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED
                        },
                        safeListed = safeListed,
                    )
                }
                com.appcontrol.pro.v2.platform.DangerNotifier.onDangers(
                    applicationContext, dangers,
                    com.appcontrol.pro.v2.engine.DangerSource.BEHAVIOR_WORKER,
                    com.appcontrol.pro.v2.engine.ResolveScope.Kinds(
                        setOf(
                            com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY,
                            com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED,
                        ),
                    ),
                )
            }
            Result.success()
        } catch (e: Exception) {
            if (runAttemptCount < 3) Result.retry() else Result.failure()
        }
    }
}

/** Arms [BehaviorCollectWorker]; called by the coordinator at app start / boot. */
object BehaviorCollectScheduler {

    const val WORK_PERIODIC = "behavior_collect_periodic"
    const val WORK_MANUAL = "behavior_collect_manual"
    const val WORK_ON_OPEN = "behavior_collect_on_open"
    const val INPUT_MANUAL = "manual"
    const val MIN_INTERVAL_MS = 6L * 60 * 60 * 1000

    /**
     * v2.1.7 (Jit, 19:20 IST): no periodic collection. Cancels
     * the legacy 6 h periodic work and runs one collection now;
     * the worker self-throttles to at most one run per 6 h, and
     * scans collect behavior data as part of their own work.
     */
    fun arm(context: Context) {
        val workManager = WorkManager.getInstance(context.applicationContext)
        workManager.cancelUniqueWork(WORK_PERIODIC)
        val request = OneTimeWorkRequestBuilder<BehaviorCollectWorker>()
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
            .build()
        workManager.enqueueUniqueWork(
            WORK_ON_OPEN, ExistingWorkPolicy.KEEP, request,
        )
    }

    /** Immediate one-time collection (e.g. right before a manual scan). */
    fun collectNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<BehaviorCollectWorker>()
            .setInputData(androidx.work.workDataOf(INPUT_MANUAL to true))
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
    }
}
