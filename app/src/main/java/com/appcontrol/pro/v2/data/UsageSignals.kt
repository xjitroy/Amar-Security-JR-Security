package com.appcontrol.pro.v2.data

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.os.Process
import android.util.Log
import android.app.usage.UsageEvents
import com.appcontrol.pro.platform.NotificationCountService
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.OpResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.ZoneId
import kotlin.math.min

/**
 * Usage signals for Smart Scan (contracts.md §3). Every read is nullable-safe:
 * missing usage access or an unbound notification listener yields null
 * ("unknown"), never a fabricated zero presented as measurement.
 */
interface UsageSignals {
    suspend fun bgDataBytes7d(uid: Int): Long?
    suspend fun lastUsedMs(pkg: String): Long?
    suspend fun notificationsPerDay(pkg: String): Double?
    suspend fun standbyBucket(pkg: String): Int?

    // Extended getters for the feasibility §7 thresholds (null = unknown).
    // Defaults keep simple implementations compiling; the scan engine
    // prefers its extended-usage provider and falls back to these.

    /** Total (foreground + background) bytes over the last 7 days. */
    suspend fun totalDataBytes7d(uid: Int): Long? = null

    /** All notification post events per day (new + re-posts/updates). */
    suspend fun notificationEventsPerDay(pkg: String): Double? = null

    /** Partial-wakelock minutes normalized to 24 h (batterystats). */
    suspend fun wakelockMinutesPer24h(pkg: String): Double? = null

    /** Alarm wakeups per day (dumpsys alarm). */
    suspend fun alarmWakeupsPerDay(pkg: String): Double? = null

    /** True when the user exempted the app from battery optimizations. */
    suspend fun isBatteryWhitelisted(pkg: String): Boolean = false

    /**
     * Real per-app signals for today (start of day → now), keyed by
     * package name. An empty map means "cannot measure" (no Usage
     * Access) — callers must show "No data yet", never a fabricated
     * number. When measurement works, every requested package gets an
     * entry; zeros then mean "measured: no activity today".
     */
    suspend fun todaySignalsFor(apps: List<AppRef>): Map<String, TodayUsageSignals> = emptyMap()

    /**
     * Per-day average usage over the last [days] days for the
     * battery-% estimator (v2.1.4): foreground minutes/day from
     * UsageStats daily buckets, background minutes/day from
     * foreground-service events + traffic-active time. Empty
     * map = cannot measure (no Usage Access).
     */
    suspend fun windowUsageFor(
        apps: List<AppRef>,
        days: Int,
    ): WindowUsageResult = WindowUsageResult(emptyMap(), 0)
}

/** Window usage averages plus how many days carried data. */
data class WindowUsageResult(
    val perPackage: Map<String, WindowUsage>,
    /** Days in the window with any usage data (window honesty). */
    val daysAvailable: Int,
)

/**
 * Measured signals for one app today. Every field is a real Android
 * measurement (UsageStats events / NetworkStats buckets), not a
 * placeholder: foreground and foreground-service durations come from
 * event pairs, [bgBytesToday] from per-UID background buckets, and
 * [bgTrafficActiveMinutes] weights each bucket's span by the traffic
 * actually moved in it (see [BackgroundEstimateLogic]).
 */
data class TodayUsageSignals(
    /** Foreground (on-screen) minutes today, from RESUMED→PAUSED pairs. */
    val foregroundMinutes: Double,
    /** Foreground-service minutes today (real background work signal). */
    val foregroundServiceMinutes: Double,
    /** Background bytes today (STATE_DEFAULT, Wi-Fi + mobile). */
    val bgBytesToday: Long,
    /** Traffic-weighted background-active minutes today (rough). */
    val bgTrafficActiveMinutes: Double,
    /** Last foreground use (epoch ms); 0 = never / unknown. */
    val lastUsedMs: Long,
    /** False when NetworkStats could not be read (bytes unknown). */
    val netKnown: Boolean,
)

/**
 * Honest background-activity estimate for one app. Android does not
 * expose exact per-app background time, so the estimate always names
 * its basis; [NoData] (cannot measure) and [MeasuredNone] (measured
 * zero) are distinct and neither invents a duration.
 */
sealed interface BackgroundEstimate {
    val minutes: Double

    /** Partial-wakelock awake time (measured via batterystats). */
    data class AwakeTime(override val minutes: Double) : BackgroundEstimate

    /** Foreground-service running time (measured via UsageStats). */
    data class ForegroundService(override val minutes: Double) : BackgroundEstimate

    /** Rough estimate derived from background traffic volume. */
    data class TrafficRough(
        override val minutes: Double,
        val bgBytesToday: Long,
    ) : BackgroundEstimate

    /** Measurement worked and found no background activity today. */
    data object MeasuredNone : BackgroundEstimate {
        override val minutes: Double = 0.0
    }

    /** No usable signal (e.g. Usage Access off) — show "No data yet". */
    data object NoData : BackgroundEstimate {
        override val minutes: Double = 0.0
    }
}

/**
 * Pure estimate derivation (v2.1.3). Replaces the old bucket-span sum,
 * which credited every app with the full span of any coarse
 * NetworkStats bucket it touched — structurally producing identical
 * "≈ 2 h 0 m" values across unrelated apps. Here each app's value is
 * derived from its own measured signals, so distinct activity yields
 * distinct estimates, and no signal yields [BackgroundEstimate.NoData]
 * instead of a fabricated duration.
 */
object BackgroundEstimateLogic {

    /**
     * Reference background-transfer rate for the traffic-weighted
     * estimate (~1 KB/s sustained sync). A bucket's active minutes are
     * `min(span, bytes / rate)`: a 2-hour bucket holding 630 KB counts
     * as ~10 active minutes, not 120.
     */
    const val TRAFFIC_BYTES_PER_MINUTE: Double = 60_000.0

    /** Traffic-weighted active minutes for one NetworkStats bucket. */
    fun trafficActiveMinutes(bucketBytes: Long, bucketSpanMinutes: Double): Double {
        if (bucketBytes <= 0L || bucketSpanMinutes <= 0.0) return 0.0
        return min(bucketSpanMinutes, bucketBytes / TRAFFIC_BYTES_PER_MINUTE)
            .coerceAtLeast(0.0)
    }

    /**
     * Derives the estimate from the strongest available real signal:
     * wakelock awake time → foreground-service time → traffic-weighted
     * minutes → measured-none → no-data. [wakelockMinutes] is null when
     * batterystats detail is unavailable (never guessed).
     */
    fun derive(
        signals: TodayUsageSignals?,
        wakelockMinutes: Double?,
        elapsedMinutesToday: Double,
    ): BackgroundEstimate {
        val cap = elapsedMinutesToday.coerceAtLeast(0.0)
        if (wakelockMinutes != null && wakelockMinutes > 0.0) {
            // Wakelock detail is a rolling 24 h window, not calendar
            // today: cap at 24 h, and labels say "last 24 hours".
            return BackgroundEstimate.AwakeTime(min(wakelockMinutes, 1_440.0))
        }
        if (signals != null && signals.foregroundServiceMinutes > 0.0) {
            return BackgroundEstimate.ForegroundService(
                min(signals.foregroundServiceMinutes, cap),
            )
        }
        if (signals != null && signals.netKnown && signals.bgBytesToday > 0L) {
            return BackgroundEstimate.TrafficRough(
                minutes = min(signals.bgTrafficActiveMinutes, cap),
                bgBytesToday = signals.bgBytesToday,
            )
        }
        val measured = wakelockMinutes != null ||
            (signals != null && signals.netKnown)
        return if (measured) BackgroundEstimate.MeasuredNone else BackgroundEstimate.NoData
    }

    /**
     * Ranking score for top-offender ordering: measured awake time
     * weighs most, then foreground-service time, then the rough
     * traffic estimate (with a small bytes term so equal-minute rows
     * still order by real traffic).
     */
    fun rankScore(estimate: BackgroundEstimate): Double = when (estimate) {
        is BackgroundEstimate.AwakeTime -> estimate.minutes * 1.5
        is BackgroundEstimate.ForegroundService -> estimate.minutes * 1.2
        is BackgroundEstimate.TrafficRough ->
            estimate.minutes + estimate.bgBytesToday / (1024.0 * 1024.0) * 0.5
        BackgroundEstimate.MeasuredNone, BackgroundEstimate.NoData -> 0.0
    }
}

/**
 * Android-backed [UsageSignals]:
 * - background data from [NetworkStatsManager] details queries
 *   (STATE_DEFAULT ≈ background vs STATE_FOREGROUND; feasibility §7),
 * - last-used from [UsageStatsManager],
 * - notification rates from [NotificationCountService] daily buckets,
 * - standby bucket through the privileged gateway (`am get-standby-bucket`).
 *
 * [ensureUsageAccess] first tries the Shizuku GET_USAGE_STATS appop grant,
 * then verifies with both the AppOps check and a real probe query; the
 * caller falls back to the Settings usage-access screen when it returns false.
 */
class AndroidUsageSignals(
    private val context: Context,
    private val gateway: ExtendedPrivilegedGateway,
) : UsageSignals {

    /**
     * Short-TTL cache for [todaySignalsFor] (v2.1.4): the
     * full-day UsageStats event walk is the expensive part of
     * battery ranking; list reloads/resumes within the TTL
     * reuse it instead of re-walking the day's events. Keyed
     * by the requested package set.
     */
    @Volatile
    private var todaySignalsCache: TodaySignalsCache? = null

    private data class TodaySignalsCache(
        val fetchedAtMs: Long,
        val packageSetHash: Int,
        val signals: Map<String, TodayUsageSignals>,
    )

    /** True when Amar currently holds usage access. */
    fun hasUsageAccess(): Boolean {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return false
        val mode = runCatching {
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        }.getOrDefault(AppOpsManager.MODE_ERRORED)
        return mode == AppOpsManager.MODE_ALLOWED
    }

    /**
     * Tries to obtain usage access without a Settings trip: Shizuku appop
     * grant → AppOps re-check → probe query. Returns true only when queries
     * demonstrably work.
     */
    suspend fun ensureUsageAccess(): Boolean = withContext(Dispatchers.IO) {
        if (hasUsageAccess() && probeUsageQuery()) return@withContext true
        val grant = gateway.grantUsageStatsOp()
        if (grant !is OpResult.Success) {
            Log.w(TAG, "GET_USAGE_STATS grant via Shizuku failed: $grant")
            return@withContext false
        }
        hasUsageAccess() && probeUsageQuery()
    }

    override suspend fun bgDataBytes7d(uid: Int): Long? = withContext(Dispatchers.IO) {
        val statsManager = context.getSystemService(NetworkStatsManager::class.java)
            ?: return@withContext null
        val end = System.currentTimeMillis()
        val start = end - SEVEN_DAYS_MS
        var total = 0L
        var anyQueryWorked = false
        for (networkType in intArrayOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            val bytes = queryBackgroundBytes(statsManager, networkType, start, end, uid)
            if (bytes != null) {
                anyQueryWorked = true
                total += bytes
            }
        }
        // Both transports failing (typically SecurityException without usage
        // access) means "unknown", not zero.
        if (anyQueryWorked) total else null
    }

    override suspend fun lastUsedMs(pkg: String): Long? = withContext(Dispatchers.IO) {
        val usageStats = context.getSystemService(UsageStatsManager::class.java)
            ?: return@withContext null
        val end = System.currentTimeMillis()
        val start = end - SEVEN_DAYS_MS
        runCatching {
            val stats = usageStats.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, start, end)
            stats
                ?.filter { it.packageName == pkg }
                ?.maxOfOrNull { it.lastTimeUsed }
                ?.takeIf { it > 0L }
        }.getOrNull()
    }

    override suspend fun notificationsPerDay(pkg: String): Double? =
        withContext(Dispatchers.IO) {
            NotificationCountService.notificationsPerDay(context, pkg, days = 7)
        }

    /** Total posted events/day (new + updates); Smart Scan flags either rate (feasibility §7). */
    override suspend fun notificationEventsPerDay(pkg: String): Double? =
        withContext(Dispatchers.IO) {
            NotificationCountService.notificationEventsPerDay(context, pkg, days = 7)
        }

    /** When notification counting started; findings label counts "since" this time. */
    fun notificationsCountedSinceMs(): Long? =
        NotificationCountService.countedSinceMs(context)

    override suspend fun standbyBucket(pkg: String): Int? = gateway.readStandbyBucket(pkg)

    override suspend fun isBatteryWhitelisted(pkg: String): Boolean =
        runCatching {
            context.getSystemService(android.os.PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(pkg) == true
        }.getOrDefault(false)

    /**
     * Batch today-signals (v2.1.3): one UsageStats events pass for
     * foreground / foreground-service durations plus one NetworkStats
     * details pass per transport for background bytes. Returns an
     * empty map when Usage Access is missing so callers show
     * "No data yet" instead of invented values.
     */
    override suspend fun todaySignalsFor(
        apps: List<AppRef>,
    ): Map<String, TodayUsageSignals> = withContext(Dispatchers.IO) {
        if (apps.isEmpty() || !hasUsageAccess()) return@withContext emptyMap()
        val nowMs = System.currentTimeMillis()
        val setHash = apps.fold(0) { acc, app -> acc * 31 + app.packageName.hashCode() }
        todaySignalsCache?.let { cached ->
            if (cached.packageSetHash == setHash &&
                nowMs - cached.fetchedAtMs < TODAY_SIGNALS_TTL_MS
            ) {
                return@withContext cached.signals
            }
        }
        val zone = ZoneId.systemDefault()
        val startOfDayMs = LocalDate.now(zone).atStartOfDay(zone).toInstant().toEpochMilli()
        val elapsedMinutes = ((nowMs - startOfDayMs) / 60_000.0).coerceAtLeast(0.0)

        val durations = runCatching { collectEventDurations(startOfDayMs, nowMs) }
            .getOrDefault(emptyMap())
        val lastUsed = runCatching { collectLastUsedMs(startOfDayMs, nowMs) }
            .getOrDefault(emptyMap())
        val netByUid = runCatching { collectBgNetworkByUid(startOfDayMs, nowMs) }
            .getOrNull()
        val netKnown = netByUid != null

        apps.associate { app ->
            val duration = durations[app.packageName]
            val net = netByUid?.get(app.uid)
            app.packageName to TodayUsageSignals(
                foregroundMinutes = min(duration?.foregroundMinutes ?: 0.0, elapsedMinutes),
                foregroundServiceMinutes = min(
                    duration?.foregroundServiceMinutes ?: 0.0, elapsedMinutes,
                ),
                bgBytesToday = net?.bgBytes ?: 0L,
                bgTrafficActiveMinutes = min(net?.trafficActiveMinutes ?: 0.0, elapsedMinutes),
                lastUsedMs = lastUsed[app.packageName] ?: 0L,
                netKnown = netKnown,
            )
        }.also { result ->
            todaySignalsCache = TodaySignalsCache(nowMs, setHash, result)
        }
    }

    override suspend fun windowUsageFor(
        apps: List<AppRef>,
        days: Int,
    ): WindowUsageResult = withContext(Dispatchers.IO) {
        if (apps.isEmpty() || days <= 0 || !hasUsageAccess()) {
            return@withContext WindowUsageResult(emptyMap(), 0)
        }
        val nowMs = System.currentTimeMillis()
        val zone = ZoneId.systemDefault()
        val startMs = LocalDate.now(zone).minusDays((days - 1).toLong())
            .atStartOfDay(zone).toInstant().toEpochMilli()
        val manager = context.getSystemService(UsageStatsManager::class.java)
            ?: return@withContext WindowUsageResult(emptyMap(), 0)

        // Foreground totals + days-with-data from daily buckets.
        val daily = runCatching {
            manager.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, startMs, nowMs)
        }.getOrDefault(emptyList())
        val fgMsByPkg = mutableMapOf<String, Long>()
        val daysWithData = mutableSetOf<Long>()
        for (stat in daily) {
            if (stat.totalTimeInForeground > 0) {
                fgMsByPkg[stat.packageName] =
                    (fgMsByPkg[stat.packageName] ?: 0L) + stat.totalTimeInForeground
                daysWithData += LocalDate.ofInstant(
                    java.time.Instant.ofEpochMilli(stat.firstTimeStamp), zone,
                ).toEpochDay()
            }
        }
        val daysAvailable = daysWithData.size
        if (daysAvailable == 0) return@withContext WindowUsageResult(emptyMap(), 0)

        // Background minutes: foreground-service event spans +
        // traffic-active time over the same window.
        val durations = runCatching { collectEventDurations(startMs, nowMs) }
            .getOrDefault(emptyMap())
        val netByUid = runCatching { collectBgNetworkByUid(startMs, nowMs) }
            .getOrNull()

        val perPackage = apps.mapNotNull { app ->
            val fgPerDay = (fgMsByPkg[app.packageName] ?: 0L) / 60_000.0 / daysAvailable
            val bgPerDay = (
                (durations[app.packageName]?.foregroundServiceMinutes ?: 0.0) +
                    (netByUid?.get(app.uid)?.trafficActiveMinutes ?: 0.0)
                ) / daysAvailable
            if (fgPerDay <= 0.0 && bgPerDay <= 0.0) {
                null
            } else {
                app.packageName to WindowUsage(
                    fgMinutes = fgPerDay,
                    bgMinutes = bgPerDay,
                )
            }
        }.toMap()
        WindowUsageResult(perPackage, daysAvailable)
    }

    private data class EventDurations(
        val foregroundMinutes: Double,
        val foregroundServiceMinutes: Double,
    )

    /**
     * Foreground and foreground-service durations per package from
     * UsageStats events: RESUMED→PAUSED/STOPPED pairs for foreground,
     * FOREGROUND_SERVICE_START→STOP pairs for services. Intervals
     * still open at [endMs] close there. Per-package approximation
     * (multi-activity apps share one open interval) — durations are
     * real event spans, never bucket spans.
     */
    private fun collectEventDurations(startMs: Long, endMs: Long): Map<String, EventDurations> {
        val manager = context.getSystemService(UsageStatsManager::class.java)
            ?: return emptyMap()
        // Look back two days so intervals opened before midnight
        // (e.g. a foreground service running since yesterday) count
        // from startMs instead of vanishing.
        val events = manager.queryEvents(startMs - LOOKBACK_MS, endMs) ?: return emptyMap()
        fun overlapMs(since: Long, until: Long): Long =
            (minOf(until, endMs) - maxOf(since, startMs)).coerceAtLeast(0L)
        val fgOpenSince = mutableMapOf<String, Long>()
        val fgServiceOpenSince = mutableMapOf<String, Long>()
        val fgMs = mutableMapOf<String, Long>()
        val fgServiceMs = mutableMapOf<String, Long>()
        val event = UsageEvents.Event()
        var scanned = 0
        while (events.hasNextEvent() && scanned < MAX_EVENTS_SCANNED) {
            events.getNextEvent(event)
            scanned++
            val pkg = event.packageName ?: continue
            when (event.eventType) {
                UsageEvents.Event.ACTIVITY_RESUMED ->
                    fgOpenSince.putIfAbsent(pkg, event.timeStamp)
                UsageEvents.Event.ACTIVITY_PAUSED,
                UsageEvents.Event.ACTIVITY_STOPPED -> {
                    fgOpenSince.remove(pkg)?.let { since ->
                        fgMs[pkg] = (fgMs[pkg] ?: 0L) + overlapMs(since, event.timeStamp)
                    }
                }
                UsageEvents.Event.FOREGROUND_SERVICE_START ->
                    fgServiceOpenSince.putIfAbsent(pkg, event.timeStamp)
                UsageEvents.Event.FOREGROUND_SERVICE_STOP -> {
                    fgServiceOpenSince.remove(pkg)?.let { since ->
                        fgServiceMs[pkg] = (fgServiceMs[pkg] ?: 0L) +
                            overlapMs(since, event.timeStamp)
                    }
                }
            }
        }
        fgOpenSince.forEach { (pkg, since) ->
            fgMs[pkg] = (fgMs[pkg] ?: 0L) + overlapMs(since, endMs)
        }
        fgServiceOpenSince.forEach { (pkg, since) ->
            fgServiceMs[pkg] = (fgServiceMs[pkg] ?: 0L) + overlapMs(since, endMs)
        }
        val packages = fgMs.keys + fgServiceMs.keys
        return packages.associateWith { pkg ->
            EventDurations(
                foregroundMinutes = (fgMs[pkg] ?: 0L) / 60_000.0,
                foregroundServiceMinutes = (fgServiceMs[pkg] ?: 0L) / 60_000.0,
            )
        }
    }

    private fun collectLastUsedMs(startMs: Long, endMs: Long): Map<String, Long> {
        val manager = context.getSystemService(UsageStatsManager::class.java)
            ?: return emptyMap()
        val stats = manager.queryUsageStats(
            UsageStatsManager.INTERVAL_BEST, startMs, endMs,
        ) ?: return emptyMap()
        val out = mutableMapOf<String, Long>()
        for (stat in stats) {
            val pkg = stat.packageName ?: continue
            if (stat.lastTimeUsed > (out[pkg] ?: 0L)) out[pkg] = stat.lastTimeUsed
        }
        return out
    }

    private data class BgNetTotals(val bgBytes: Long, val trafficActiveMinutes: Double)

    /**
     * Background (STATE_DEFAULT) bytes per UID today via one details
     * query per transport (all UIDs at once). Returns null when every
     * query fails so callers can mark bytes unknown. Packages sharing
     * a UID share its totals (NetworkStats cannot split them).
     */
    private fun collectBgNetworkByUid(startMs: Long, endMs: Long): Map<Int, BgNetTotals>? {
        val manager = context.getSystemService(NetworkStatsManager::class.java)
            ?: return null
        val bytesByUid = mutableMapOf<Int, Long>()
        val activeByUid = mutableMapOf<Int, Double>()
        var anyQueryWorked = false
        for (networkType in intArrayOf(
            ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE,
        )) {
            var stats: NetworkStats? = null
            try {
                stats = manager.queryDetails(networkType, null, startMs, endMs)
                val bucket = NetworkStats.Bucket()
                while (stats.hasNextBucket()) {
                    stats.getNextBucket(bucket)
                    if (bucket.state != NetworkStats.Bucket.STATE_DEFAULT) continue
                    val bucketBytes = bucket.rxBytes + bucket.txBytes
                    if (bucketBytes <= 0L) continue
                    val spanMinutes = (bucket.endTimeStamp - bucket.startTimeStamp) / 60_000.0
                    bytesByUid[bucket.uid] = (bytesByUid[bucket.uid] ?: 0L) + bucketBytes
                    activeByUid[bucket.uid] = (activeByUid[bucket.uid] ?: 0.0) +
                        BackgroundEstimateLogic.trafficActiveMinutes(bucketBytes, spanMinutes)
                }
                anyQueryWorked = true
            } catch (t: Throwable) {
                Log.w(TAG, "NetworkStats details failed (type=$networkType): ${t.message}")
            } finally {
                runCatching { stats?.close() }
            }
        }
        if (!anyQueryWorked) return null
        return bytesByUid.mapValues { (uid, bytes) ->
            BgNetTotals(bytes, activeByUid[uid] ?: 0.0)
        }
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    private fun probeUsageQuery(): Boolean {
        val usageStats = context.getSystemService(UsageStatsManager::class.java) ?: return false
        val end = System.currentTimeMillis()
        return runCatching {
            usageStats.queryUsageStats(
                UsageStatsManager.INTERVAL_DAILY,
                end - SEVEN_DAYS_MS,
                end,
            ) != null
        }.getOrDefault(false)
    }

    /**
     * Sums STATE_DEFAULT (background) rx+tx for [uid] on one transport.
     * Returns null when the query throws (no usage access) so callers can
     * distinguish "no background data" from "cannot measure".
     */
    private fun queryBackgroundBytes(
        statsManager: NetworkStatsManager,
        networkType: Int,
        startMs: Long,
        endMs: Long,
        uid: Int,
    ): Long? {
        var stats: NetworkStats? = null
        return try {
            stats = statsManager.queryDetailsForUidTagState(
                networkType,
                null, // subscriberId: null is accepted for Wi-Fi and most mobile builds
                startMs,
                endMs,
                uid,
                NetworkStats.Bucket.TAG_NONE,
                NetworkStats.Bucket.STATE_DEFAULT,
            )
            val bucket = NetworkStats.Bucket()
            var sum = 0L
            while (stats.hasNextBucket()) {
                stats.getNextBucket(bucket)
                sum += bucket.rxBytes + bucket.txBytes
            }
            sum
        } catch (t: Throwable) {
            Log.w(TAG, "NetworkStats query failed (type=$networkType uid=$uid): ${t.message}")
            null
        } finally {
            runCatching { stats?.close() }
        }
    }

    companion object {
        private const val TODAY_SIGNALS_TTL_MS: Long = 60_000L
        private const val TAG = "UsageSignals"
        private const val SEVEN_DAYS_MS = 7L * 24 * 60 * 60 * 1000
        private const val MAX_EVENTS_SCANNED = 300_000
        private const val LOOKBACK_MS = 2L * 24 * 60 * 60 * 1000
    }
}
