package com.appcontrol.pro.platform

import android.content.Context
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.platform.PackageChangeRegistration
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File
import java.lang.ref.WeakReference
import java.time.LocalDate
import java.time.ZoneId
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

data class NotificationFrequencyStat(
    val packageName: String,
    val count: Int,
    val lastChannelId: String?,
    val spamWarning: Boolean,
)

/**
 * NotificationListenerService that records per-package frequency & channel ID metadata ONLY.
 * NEVER reads, logs, or stores notification titles, message bodies, or private content (F148-F155).
 *
 * v2 extension (v1 audit B18): counts are persisted as per-package daily
 * buckets in app-private storage so Smart Scan's ">100/day" heuristic works
 * across process death. Two counters are kept per day (feasibility §7):
 * distinct notification keys (new notifications) and total posted events
 * (progress-bar apps re-post the same key constantly). The first
 * listener-connected timestamp is persisted too, so findings can honestly
 * say "counted since <date>".
 */
class NotificationCountService : NotificationListenerService() {

    override fun onCreate() {
        super.onCreate()
        ensureLoaded(this)
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        instanceRef = WeakReference(this)
        ensureLoaded(this)
        markListenerConnected()
        // Smart Run: the listener keeps Amar's process alive, so it is the
        // natural home for the runtime PACKAGE_ADDED receiver (feasibility
        // §9). AppGraph init also arms the WorkManager diff-poll fallback.
        runCatching { AppGraph.init(applicationContext) }
        PackageChangeRegistration.register(this)
    }

    override fun onListenerDisconnected() {
        flushToDisk(this)
        instanceRef = null
        super.onListenerDisconnected()
    }

    override fun onDestroy() {
        flushToDisk(this)
        if (instanceRef?.get() === this) instanceRef = null
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val pkg = sbn?.packageName ?: return
        val channelId = sbn.notification?.channelId
        val key = sbn.key

        // Session counters (v1 behavior, kept for existing UI).
        counts.computeIfAbsent(pkg) { AtomicInteger(0) }.incrementAndGet()
        if (channelId != null) {
            lastChannels[pkg] = channelId
        }

        // Daily buckets: a key already active is an update, not a new notification.
        val activeKeys = activeKeysByPkg.computeIfAbsent(pkg) { ConcurrentHashMap.newKeySet() }
        val isNew = key == null || activeKeys.add(key)
        val today = todayKey()
        dailyEvents.computeIfAbsent(pkg) { ConcurrentHashMap() }
            .computeIfAbsent(today) { AtomicInteger(0) }.incrementAndGet()
        if (isNew) {
            dailyNew.computeIfAbsent(pkg) { ConcurrentHashMap() }
                .computeIfAbsent(today) { AtomicInteger(0) }.incrementAndGet()
        }
        maybeFlush()
        // V2Db daily buckets (coordinator schema): distinct keys per day =
        // new, every post = event. Written on IO; the callback stays O(1).
        // Behavior engine (additive): the same write also records the hour
        // bucket for night-burst detection.
        persistToDb(this, pkg, today, key, java.time.LocalTime.now().hour)
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        val pkg = sbn?.packageName ?: return
        val key = sbn.key ?: return
        activeKeysByPkg[pkg]?.remove(key)
    }

    companion object {
        private const val TAG = "NotificationCount"
        private const val STORE_FILE = "notification_daily_counts.json"
        private const val RETENTION_DAYS = 14
        private const val FLUSH_INTERVAL_MS = 5_000L

        // --- v1 session state (kept compatible) ---
        private val counts = ConcurrentHashMap<String, AtomicInteger>()
        private val lastChannels = ConcurrentHashMap<String, String>()

        // --- v2 persisted daily buckets ---
        private val dailyNew = ConcurrentHashMap<String, ConcurrentHashMap<String, AtomicInteger>>()
        private val dailyEvents = ConcurrentHashMap<String, ConcurrentHashMap<String, AtomicInteger>>()
        private val activeKeysByPkg = ConcurrentHashMap<String, MutableSet<String>>()

        @Volatile private var loaded = false
        @Volatile private var listenerConnectedSinceMs: Long? = null
        @Volatile private var lastFlushMs: Long = 0L
        @Volatile private var instanceRef: WeakReference<NotificationCountService>? = null
        private val loadLock = Any()

        fun snapshotStats(): List<NotificationFrequencyStat> {
            return counts.entries.map { (pkg, atomic) ->
                val cnt = atomic.get()
                NotificationFrequencyStat(
                    packageName = pkg,
                    count = cnt,
                    lastChannelId = lastChannels[pkg],
                    spamWarning = cnt >= 25,
                )
            }.sortedByDescending { it.count }
        }

        fun clearStats() {
            counts.clear()
            lastChannels.clear()
        }

        /** First time the listener connected (persisted); null when it never has. */
        fun countedSinceMs(context: Context): Long? {
            ensureLoaded(context)
            return listenerConnectedSinceMs
        }

        /** New-notification counts per day (ISO date → count) for [pkg], newest last. */
        fun dailyNewCounts(context: Context, pkg: String): Map<String, Int> {
            ensureLoaded(context)
            val byDay = dailyNew[pkg] ?: return emptyMap()
            return byDay.entries.sortedBy { it.key }.associate { it.key to it.value.get() }
        }

        /** Total posted events (new + updates) per day for [pkg], newest last. */
        fun dailyEventCounts(context: Context, pkg: String): Map<String, Int> {
            ensureLoaded(context)
            val byDay = dailyEvents[pkg] ?: return emptyMap()
            return byDay.entries.sortedBy { it.key }.associate { it.key to it.value.get() }
        }

        /**
         * Average new notifications per day over the last [days] days.
         * Null when the listener has never connected (no honest basis);
         * 0.0 when it has run and saw nothing from [pkg]. The denominator is
         * the covered span (days since first connect, capped at [days], at
         * least 1) so a freshly-granted listener does not inflate rates.
         */
        fun notificationsPerDay(context: Context, pkg: String, days: Int = 7): Double? {
            ensureLoaded(context)
            val since = listenerConnectedSinceMs ?: return null
            val now = System.currentTimeMillis()
            val coveredDays = ((now - since).toDouble() / 86_400_000.0)
                .coerceIn(1.0, days.toDouble())
            val windowStart = LocalDate.now(ZoneId.systemDefault()).minusDays((days - 1).toLong())
            val total = dailyNew[pkg]?.entries
                ?.filter { (day, _) ->
                    runCatching { !LocalDate.parse(day).isBefore(windowStart) }.getOrDefault(false)
                }
                ?.sumOf { it.value.get() } ?: 0
            return total / coveredDays
        }

        /** Average total posted events per day (new + updates); same honesty rules as [notificationsPerDay]. */
        fun notificationEventsPerDay(context: Context, pkg: String, days: Int = 7): Double? {
            ensureLoaded(context)
            val since = listenerConnectedSinceMs ?: return null
            val now = System.currentTimeMillis()
            val coveredDays = ((now - since).toDouble() / 86_400_000.0)
                .coerceIn(1.0, days.toDouble())
            val windowStart = LocalDate.now(ZoneId.systemDefault()).minusDays((days - 1).toLong())
            val total = dailyEvents[pkg]?.entries
                ?.filter { (day, _) ->
                    runCatching { !LocalDate.parse(day).isBefore(windowStart) }.getOrDefault(false)
                }
                ?.sumOf { it.value.get() } ?: 0
            return total / coveredDays
        }

        /**
         * Cancels currently-active notifications from [pkgs] (used after a
         * bulk notifications-OFF so already-posted items disappear too).
         * Returns how many were cancelled; 0 when the listener is not bound.
         */
        fun cancelActiveForPackages(pkgs: Set<String>): Int {
            val service = instanceRef?.get() ?: return 0
            var cancelled = 0
            runCatching {
                service.activeNotifications
                    ?.filter { it.packageName in pkgs }
                    ?.forEach { sbn ->
                        service.cancelNotification(sbn.key)
                        cancelled++
                    }
            }.onFailure { Log.w(TAG, "cancelActiveForPackages failed: ${it.message}") }
            return cancelled
        }

        /**
         * Tier-0 "clear now": dismisses [packageName]'s active notifications.
         * True when the listener is bound (even if nothing was posted).
         */
        fun dismissForPackage(packageName: String): Boolean {
            val service = instanceRef?.get() ?: return false
            runCatching {
                service.activeNotifications
                    ?.filter { it.packageName == packageName }
                    ?.forEach { service.cancelNotification(it.key) }
            }.onFailure { Log.w(TAG, "dismissForPackage failed: ${it.message}") }
            return true
        }

        /** Clears persisted daily buckets (session counters untouched). */
        fun clearDailyCounts(context: Context) {
            synchronized(loadLock) {
                dailyNew.clear()
                dailyEvents.clear()
                flushToDiskLocked(context)
            }
        }

        // ---------------------------------------------------------------
        // Persistence
        // ---------------------------------------------------------------

        private fun todayKey(): String = LocalDate.now(ZoneId.systemDefault()).toString()

        // --- V2Db notif_counts bridge ---
        private val dbScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        /** "day|pkg" → notification keys already counted as new that day. */
        private val dbSeenKeys = ConcurrentHashMap<String, MutableSet<String>>()

        private fun persistToDb(context: Context, pkg: String, day: String, key: String?, hour: Int) {
            val bucketKey = "$day|$pkg"
            val seen = dbSeenKeys.computeIfAbsent(bucketKey) { ConcurrentHashMap.newKeySet() }
            val isNewForDb = key == null || seen.add(key)
            // Bound memory: drop buckets older than yesterday.
            if (dbSeenKeys.size > 512) {
                val today = todayKey()
                dbSeenKeys.keys.removeIf { !it.startsWith(today) }
            }
            val appContext = context.applicationContext
            dbScope.launch {
                runCatching {
                    AppGraph.init(appContext)
                    AppGraph.db.notifCountStore.record(pkg, day, isNewForDb)
                }.onFailure { Log.w(TAG, "V2Db notif record failed: ${it.message}") }
                // Behavior engine bridge (additive): hourly new-notification
                // buckets for night-burst detection. Failure here never
                // affects the daily counts above.
                if (isNewForDb) {
                    runCatching {
                        com.appcontrol.pro.v2.behavior.BehaviorDb.get(appContext)
                            .notifHourlyStore.record(pkg, day, hour)
                    }.onFailure { Log.w(TAG, "Behavior hourly record failed: ${it.message}") }
                }
            }
        }

        private fun markListenerConnected() {
            if (listenerConnectedSinceMs == null) {
                listenerConnectedSinceMs = System.currentTimeMillis()
                lastFlushMs = 0L // force a flush on the next event
            }
        }

        private fun maybeFlush() {
            val now = System.currentTimeMillis()
            if (now - lastFlushMs < FLUSH_INTERVAL_MS) return
            val service = instanceRef?.get() ?: return
            flushToDisk(service)
        }

        private fun ensureLoaded(context: Context) {
            if (loaded) return
            synchronized(loadLock) {
                if (loaded) return
                loaded = true
                val file = File(context.filesDir, STORE_FILE)
                if (!file.exists()) return
                runCatching {
                    val root = JSONObject(file.readText())
                    if (root.has("since")) {
                        listenerConnectedSinceMs = root.optLong("since").takeIf { it > 0L }
                    }
                    loadBuckets(root.optJSONObject("new"), dailyNew)
                    loadBuckets(root.optJSONObject("events"), dailyEvents)
                    pruneOldDays()
                }.onFailure { Log.w(TAG, "Failed to load notification counts: ${it.message}") }
            }
        }

        private fun loadBuckets(
            source: JSONObject?,
            target: ConcurrentHashMap<String, ConcurrentHashMap<String, AtomicInteger>>,
        ) {
            if (source == null) return
            val pkgKeys = source.keys()
            while (pkgKeys.hasNext()) {
                val pkg = pkgKeys.next()
                val byDay = source.optJSONObject(pkg) ?: continue
                val dayMap = target.computeIfAbsent(pkg) { ConcurrentHashMap() }
                val dayKeys = byDay.keys()
                while (dayKeys.hasNext()) {
                    val day = dayKeys.next()
                    dayMap[day] = AtomicInteger(byDay.optInt(day, 0))
                }
            }
        }

        private fun pruneOldDays() {
            val cutoff = LocalDate.now(ZoneId.systemDefault()).minusDays(RETENTION_DAYS.toLong())
            for (map in listOf(dailyNew, dailyEvents)) {
                for ((_, byDay) in map) {
                    byDay.keys.removeIf { day ->
                        runCatching { LocalDate.parse(day).isBefore(cutoff) }.getOrDefault(true)
                    }
                }
            }
        }

        private fun flushToDisk(context: Context) {
            synchronized(loadLock) { flushToDiskLocked(context) }
        }

        private fun flushToDiskLocked(context: Context) {
            runCatching {
                pruneOldDays()
                val root = JSONObject().apply {
                    listenerConnectedSinceMs?.let { put("since", it) }
                    put("new", bucketsToJson(dailyNew))
                    put("events", bucketsToJson(dailyEvents))
                }
                val file = File(context.filesDir, STORE_FILE)
                val tmp = File(context.filesDir, "$STORE_FILE.tmp")
                tmp.writeText(root.toString())
                if (!tmp.renameTo(file)) {
                    file.writeText(root.toString())
                    tmp.delete()
                }
                lastFlushMs = System.currentTimeMillis()
            }.onFailure { Log.w(TAG, "Failed to persist notification counts: ${it.message}") }
        }

        private fun bucketsToJson(
            source: ConcurrentHashMap<String, ConcurrentHashMap<String, AtomicInteger>>,
        ): JSONObject {
            val out = JSONObject()
            for ((pkg, byDay) in source) {
                val dayObj = JSONObject()
                for ((day, count) in byDay) dayObj.put(day, count.get())
                out.put(pkg, dayObj)
            }
            return out
        }
    }
}
