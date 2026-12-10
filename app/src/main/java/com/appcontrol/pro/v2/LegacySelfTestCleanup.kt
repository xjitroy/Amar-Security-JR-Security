package com.appcontrol.pro.v2

import android.content.Context
import androidx.work.WorkManager
import com.appcontrol.pro.v2.engine.DangerReportMerger
import com.appcontrol.pro.v2.engine.DangerSource
import com.appcontrol.pro.v2.engine.ResolveScope
import com.appcontrol.pro.v2.engine.ScanGate
import com.appcontrol.pro.v2.platform.DangerHistoryStore
import com.appcontrol.pro.v2.platform.DangerNotifier
import java.io.File

/**
 * One-time upgrade cleanup for the removed Self-Test feature
 * (v2.1.2, Jit 8 Dec 2026): cancels its WorkManager jobs, removes
 * any persisted "posture-selftest" danger + notification, marks its
 * history entry solved, and deletes its stored runs and sample
 * files — so the self-check danger can never appear again after
 * upgrading. Every step is best-effort and idempotent; safe to run
 * on every process start.
 */
object LegacySelfTestCleanup {

    private const val LEGACY_DANGER_ID = "posture-selftest"
    private const val LEGACY_NOTIFICATION_ID = 6300
    private const val LEGACY_PREFS = "selftest_state"
    private val LEGACY_WORK = listOf("selftest_weekly", "selftest_auto", "selftest_pipeline")

    suspend fun run(context: Context) {
        val appContext = context.applicationContext
        runCatching {
            val workManager = WorkManager.getInstance(appContext)
            LEGACY_WORK.forEach { workManager.cancelUniqueWork(it) }
        }
        runCatching {
            val present = AppGraph.db.latestScanReport()?.dangers
                ?.any { it.id == LEGACY_DANGER_ID } == true
            if (present) {
                ScanGate.withLock {
                    DangerReportMerger.removeIds(AppGraph.db, setOf(LEGACY_DANGER_ID))
                }
            }
            DangerNotifier.cancelDanger(appContext, LEGACY_DANGER_ID)
            DangerNotifier.onDangers(
                appContext, emptyList(), DangerSource.SCAN_STREAM,
                ResolveScope.DangerIds(setOf(LEGACY_DANGER_ID)),
            )
            DangerHistoryStore(appContext)
                .markSolved(listOf(LEGACY_DANGER_ID), System.currentTimeMillis())
        }
        runCatching {
            androidx.core.app.NotificationManagerCompat.from(appContext)
                .cancel(LEGACY_NOTIFICATION_ID)
        }
        runCatching { appContext.deleteSharedPreferences(LEGACY_PREFS) }
        runCatching { File(appContext.filesDir, "selftest").deleteRecursively() }
    }
}
