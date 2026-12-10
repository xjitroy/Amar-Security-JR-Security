package com.appcontrol.pro.v2.behavior

import android.content.Context
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Short-lived shared cache for [BehaviorEngine.analyze]
 * (v2.1.4). The three control-list ViewModels each ran a full
 * behavior analysis to build their top-offender rows — three
 * identical analyses per app open. Offender rows only need a
 * recent report, so one analysis is shared for [TTL_MS]; the
 * scan pipeline keeps calling the engine directly (fresh data,
 * no cache). The cache key includes the sensitivity + ignore
 * list the analysis depends on, so a settings change is never
 * served stale results.
 */
object BehaviorReportCache {

    const val TTL_MS: Long = 60_000L

    private val mutex = Mutex()
    private var cachedReport: BehaviorEngine.BehaviorReport? = null
    private var cachedKey: String = ""
    private var cachedAtMs: Long = 0L

    /** Recent behavior report for offender rows (shared, TTL-cached). */
    suspend fun report(context: Context): BehaviorEngine.BehaviorReport {
        val settings = BehaviorSettings(context)
        val sensitivity = runCatching { settings.sensitivity() }
            .getOrDefault(Sensitivity.NORMAL)
        val ignored = runCatching { settings.ignoredApps() }.getOrDefault(emptySet())
        val key = sensitivity.name + "|" + ignored.sorted().joinToString(",")
        mutex.withLock {
            val cached = cachedReport
            if (cached != null && key == cachedKey &&
                System.currentTimeMillis() - cachedAtMs < TTL_MS
            ) {
                return cached
            }
        }
        val fresh = BehaviorEngine.create(context).analyze(sensitivity, ignored)
        mutex.withLock {
            cachedReport = fresh
            cachedKey = key
            cachedAtMs = System.currentTimeMillis()
        }
        return fresh
    }
}
