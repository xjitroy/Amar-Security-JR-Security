package com.appcontrol.pro.v2.behavior

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.util.Log
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.BackgroundEstimateLogic
import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Collects one day of behavior history per app into [BehaviorDb].
 *
 * Sources (Tier 0 only — no Shizuku requirement anywhere):
 * - NetworkStatsManager per-UID foreground/background rx/tx for today
 *   (STATE_FOREGROUND vs STATE_DEFAULT, Wi-Fi + mobile). Bucket
 *   granularity is coarse (system buckets span hours), so "today" totals
 *   include whole buckets intersecting today — the same approximation the
 *   existing scan uses, documented in the handoff.
 * - UsageStatsManager: last-used timestamps (8-day window) and today's
 *   launch counts (ACTIVITY_RESUMED events).
 * - V2Db notification day buckets (listener-written).
 * - Alarm wakeups / wakelock minutes from [AndroidExtendedUsageSignals]
 *   when available (dumpsys via Shizuku). These are rolling
 *   24 h-normalized rates, stored as daily-rate projections so rule
 *   thresholds compare like-for-like at any collect time. Without
 *   Shizuku they stay unknown (`wakeups_known = 0`) — never fabricated.
 * - Granted dangerous permissions via PackageManager, diffed against the
 *   stored snapshot for grant-change detection.
 *
 * Everything degrades gracefully: without Usage Access the network/usage
 * columns are stored as unknown (coverage flags 0) and rules skip them.
 * Called by the coordinator from scans and by [BehaviorCollectWorker]
 * every 6 hours. All work runs on Dispatchers.IO.
 */
class BehaviorCollector(
    private val context: Context,
    private val behaviorDb: BehaviorDb = BehaviorDb.get(context),
    private val v2Db: V2Db,
    private val inventory: AppInventory,
    private val extendedSignals: AndroidExtendedUsageSignals? = null,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {

    /** Summary of one collection pass (coverage honesty for the UI). */
    data class CollectResult(
        val appsProcessed: Int,
        val netKnownApps: Int,
        val usageKnownApps: Int,
        val notifKnown: Boolean,
        val wakeupsKnownApps: Int,
        val newGrantsDetected: Int,
        val collectedAtMs: Long,
        val notes: List<String>,
    )

    suspend fun collect(): CollectResult = withContext(io) {
        val nowMs = clock()
        val zone = ZoneId.systemDefault()
        val today = LocalDate.now(zone)
        val todayKey = today.format(DAY_FORMAT)
        val startOfDayMs = today.atStartOfDay(zone).toInstant().toEpochMilli()
        val notes = mutableListOf<String>()

        val apps = runCatching { inventory.listApps() }.getOrElse { err ->
            notes += "App inventory unavailable (${err.message ?: "unknown error"}); collection skipped."
            emptyList()
        }
        if (apps.isEmpty()) {
            return@withContext CollectResult(0, 0, 0, false, 0, 0, nowMs, notes)
        }

        val usageAccess = hasUsageAccess()
        if (!usageAccess) {
            notes += "Usage Access is off — network/usage history is marked unknown until it is granted."
        }

        // -- Bulk sources (fetched once per pass) ----------------------------
        val netByUid: Map<Int, NetTotals> = if (usageAccess) {
            runCatching { collectNetworkByUid(apps, startOfDayMs, nowMs) }
                .getOrElse { err ->
                    notes += "NetworkStats unavailable (${err.message ?: "unknown error"})."
                    emptyMap()
                }
        } else {
            emptyMap()
        }
        val lastUsedByPkg: Map<String, Long> = if (usageAccess) {
            runCatching { collectLastUsed(nowMs) }.getOrDefault(emptyMap())
        } else {
            emptyMap()
        }
        val launchesByPkg: Map<String, Int> = if (usageAccess) {
            runCatching { collectLaunches(startOfDayMs, nowMs) }.getOrDefault(emptyMap())
        } else {
            emptyMap()
        }
        val notifKnown = runCatching { v2Db.notifCountStore.earliestDay() != null }
            .getOrDefault(false)
        if (!notifKnown) {
            notes += "Notification listener has not counted yet — notification history starts when it is enabled."
        }
        val elapsedMinutesToday = ((nowMs - startOfDayMs) / 60_000.0).coerceAtLeast(0.0)

        // -- Per-app rows ------------------------------------------------------
        val rows = mutableListOf<BehaviorDayRow>()
        var netKnownApps = 0
        var wakeupsKnownApps = 0
        var newGrants = 0
        for (app in apps) {
            val net = netByUid[app.uid]
            val netKnown = usageAccess && net != null
            if (netKnown) netKnownApps++

            val (notifNew, notifEvents) = if (notifKnown) {
                runCatching {
                    v2Db.notifCountStore.countsSince(app.packageName, todayKey)
                        .firstOrNull { it.day == todayKey }
                        ?.let { it.newCount to it.eventCount } ?: (0 to 0)
                }.getOrDefault(0 to 0)
            } else {
                0 to 0
            }

            val wakeupsRate = runCatching {
                extendedSignals?.alarmWakeupsPerDay(app.packageName)
            }.getOrNull()
            val wakelockRate = runCatching {
                extendedSignals?.wakelockMinutesPer24h(app.uid)
            }.getOrNull()
            val wakeupsKnown = wakeupsRate != null || wakelockRate != null
            if (wakeupsKnown) wakeupsKnownApps++

            val bgActiveEst = if (net != null) {
                min(net.bgActiveMinutes, elapsedMinutesToday)
            } else {
                0.0
            }

            rows += BehaviorDayRow(
                packageName = app.packageName,
                day = todayKey,
                bgRxBytes = net?.bgRx ?: 0,
                bgTxBytes = net?.bgTx ?: 0,
                fgRxBytes = net?.fgRx ?: 0,
                fgTxBytes = net?.fgTx ?: 0,
                notifNew = notifNew,
                notifEvents = notifEvents,
                wakeups = wakeupsRate?.roundToInt() ?: 0,
                wakelockMinutes = wakelockRate ?: 0.0,
                bgActiveMinutesEst = bgActiveEst,
                lastUsedMs = lastUsedByPkg[app.packageName] ?: 0L,
                launches = launchesByPkg[app.packageName] ?: 0,
                netKnown = netKnown,
                usageKnown = usageAccess,
                notifKnown = notifKnown,
                wakeupsKnown = wakeupsKnown,
            )

            // Permission grant-change detection (dangerous permissions only).
            runCatching {
                val granted = grantedDangerousPermissions(app.packageName)
                val newly = behaviorDb.permissionStore.captureAndDiff(
                    app.packageName, granted, nowMs,
                )
                newGrants += newly.size
            }.onFailure { Log.w(TAG, "Permission capture failed for ${app.packageName}: ${it.message}") }
        }

        runCatching { behaviorDb.dailyStore.upsertAll(rows) }
            .onFailure { notes += "Could not store behavior history (${it.message ?: "storage error"})." }

        // -- Retention ---------------------------------------------------------
        runCatching {
            val cutoffDay = today.minusDays(BehaviorDb.RETENTION_DAYS.toLong()).format(DAY_FORMAT)
            behaviorDb.dailyStore.pruneBefore(cutoffDay)
            behaviorDb.permissionStore.pruneChangesBefore(
                nowMs - BehaviorDb.RETENTION_DAYS * DAY_MS,
            )
        }

        CollectResult(
            appsProcessed = rows.size,
            netKnownApps = netKnownApps,
            usageKnownApps = if (usageAccess) rows.size else 0,
            notifKnown = notifKnown,
            wakeupsKnownApps = wakeupsKnownApps,
            newGrantsDetected = newGrants,
            collectedAtMs = nowMs,
            notes = notes,
        )
    }

    // -----------------------------------------------------------------------
    // NetworkStats (per UID, today)
    // -----------------------------------------------------------------------

    private data class NetTotals(
        val bgRx: Long,
        val bgTx: Long,
        val fgRx: Long,
        val fgTx: Long,
        /** Sum of background-bucket spans with traffic (activity estimate input). */
        val bgActiveMinutes: Double,
    )

    /**
     * Per-UID today totals. Packages sharing a UID (rare outside system
     * apps) each receive the UID totals — NetworkStats cannot split them;
     * documented limitation, consistent with the existing scan.
     */
    private fun collectNetworkByUid(
        apps: List<AppRef>,
        startMs: Long,
        endMs: Long,
    ): Map<Int, NetTotals> {
        val manager = context.getSystemService(NetworkStatsManager::class.java)
            ?: return emptyMap()
        val out = mutableMapOf<Int, NetTotals>()
        for (uid in apps.map { it.uid }.distinct()) {
            var bgRx = 0L
            var bgTx = 0L
            var fgRx = 0L
            var fgTx = 0L
            var bgActiveMinutes = 0.0
            var sawAny = false
            for (networkType in intArrayOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
                for (state in intArrayOf(NetworkStats.Bucket.STATE_DEFAULT, NetworkStats.Bucket.STATE_FOREGROUND)) {
                    val sums = queryUidState(manager, networkType, startMs, endMs, uid, state)
                        ?: continue
                    sawAny = true
                    if (state == NetworkStats.Bucket.STATE_DEFAULT) {
                        bgRx += sums.rx
                        bgTx += sums.tx
                        bgActiveMinutes += sums.activeMinutes
                    } else {
                        fgRx += sums.rx
                        fgTx += sums.tx
                    }
                }
            }
            if (sawAny) {
                out[uid] = NetTotals(bgRx, bgTx, fgRx, fgTx, bgActiveMinutes)
            }
        }
        return out
    }

    private data class StateSums(val rx: Long, val tx: Long, val activeMinutes: Double)

    private fun queryUidState(
        manager: NetworkStatsManager,
        networkType: Int,
        startMs: Long,
        endMs: Long,
        uid: Int,
        state: Int,
    ): StateSums? {
        var stats: NetworkStats? = null
        return try {
            stats = manager.queryDetailsForUidTagState(
                networkType, null, startMs, endMs, uid,
                NetworkStats.Bucket.TAG_NONE, state,
            )
            val bucket = NetworkStats.Bucket()
            var rx = 0L
            var tx = 0L
            var activeMinutes = 0.0
            while (stats.hasNextBucket()) {
                stats.getNextBucket(bucket)
                rx += bucket.rxBytes
                tx += bucket.txBytes
                // Traffic-weighted estimate (v2.1.3, Worker D audit):
                // a coarse multi-hour bucket holding a few KB must not
                // count as hours of activity — that produced identical
                // "~2 h 0 m" placeholder values in scan danger text and
                // offender labels. Same weighting as the UI estimate
                // (BackgroundEstimateLogic), so every surface agrees.
                val spanMinutes = (bucket.endTimeStamp - bucket.startTimeStamp) / 60_000.0
                activeMinutes += BackgroundEstimateLogic.trafficActiveMinutes(
                    bucket.rxBytes + bucket.txBytes, spanMinutes,
                )
            }
            StateSums(rx, tx, activeMinutes)
        } catch (t: Throwable) {
            Log.w(TAG, "NetworkStats query failed (type=$networkType uid=$uid): ${t.message}")
            null
        } finally {
            runCatching { stats?.close() }
        }
    }

    // -----------------------------------------------------------------------
    // UsageStats (last used + launches)
    // -----------------------------------------------------------------------

    private fun collectLastUsed(nowMs: Long): Map<String, Long> {
        val manager = context.getSystemService(UsageStatsManager::class.java)
            ?: return emptyMap()
        val stats = manager.queryUsageStats(
            UsageStatsManager.INTERVAL_DAILY, nowMs - EIGHT_DAYS_MS, nowMs,
        ) ?: return emptyMap()
        val out = mutableMapOf<String, Long>()
        for (stat in stats) {
            val pkg = stat.packageName ?: continue
            if (stat.lastTimeUsed > (out[pkg] ?: 0L)) out[pkg] = stat.lastTimeUsed
        }
        return out
    }

    private fun collectLaunches(startMs: Long, endMs: Long): Map<String, Int> {
        val manager = context.getSystemService(UsageStatsManager::class.java)
            ?: return emptyMap()
        val events = manager.queryEvents(startMs, endMs) ?: return emptyMap()
        val out = mutableMapOf<String, Int>()
        val event = UsageEvents.Event()
        var scanned = 0
        while (events.hasNextEvent() && scanned < MAX_EVENTS_SCANNED) {
            events.getNextEvent(event)
            scanned++
            if (event.eventType == UsageEvents.Event.ACTIVITY_RESUMED) {
                val pkg = event.packageName ?: continue
                out[pkg] = (out[pkg] ?: 0) + 1
            }
        }
        return out
    }

    // -----------------------------------------------------------------------
    // Permissions
    // -----------------------------------------------------------------------

    private fun grantedDangerousPermissions(packageName: String): Set<String> {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS
        val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, flags)
        }
        val requested = pi.requestedPermissions ?: return emptySet()
        val reqFlags = pi.requestedPermissionsFlags
        val granted = mutableSetOf<String>()
        requested.forEachIndexed { idx, perm ->
            if (perm in BehaviorThresholds.DANGEROUS_PERMISSIONS &&
                reqFlags != null && idx < reqFlags.size &&
                (reqFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            ) {
                granted += perm
            }
        }
        return granted
    }

    private fun hasUsageAccess(): Boolean = runCatching {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return false
        @Suppress("DEPRECATION")
        appOps.checkOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,
            Process.myUid(),
            context.packageName,
        ) == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    companion object {
        private const val TAG = "BehaviorCollector"
        private const val EIGHT_DAYS_MS: Long = 8L * 24 * 60 * 60 * 1000
        private const val MAX_EVENTS_SCANNED = 300_000
        private val DAY_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd")

        /**
         * AppGraph-wired convenience entry point (scan hook + worker).
         * Extended signals are optional: wakeup/wakelock columns stay
         * unknown when Shizuku dumpsys is unavailable.
         */
        suspend fun collect(context: Context): CollectResult {
            AppGraph.init(context)
            val extended = runCatching {
                AndroidExtendedUsageSignals(
                    context,
                    AppGraph.db,
                    shizukuProvider = { runCatching { AppGraph.shizukuManager }.getOrNull() },
                )
            }.getOrNull()
            return BehaviorCollector(
                context = context.applicationContext,
                behaviorDb = BehaviorDb.get(context),
                v2Db = AppGraph.db,
                inventory = AppGraph.inventory,
                extendedSignals = extended,
            ).collect()
        }
    }
}
