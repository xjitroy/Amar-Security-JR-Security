package com.appcontrol.pro.v2.behavior

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * Behavior-history persistence — hand-rolled SQLite in its own database
 * (`amar_behavior.db`), separate from `amar_v2.db` so history collection
 * never contends with scan writes.
 *
 * Tables:
 * - `behavior_daily` — one row per app per local day (yyyy-MM-dd), pruned
 *   to 30 days. Coverage flags (`net_known`, `usage_known`, `notif_known`,
 *   `wakeups_known`) distinguish "measured zero" from "could not measure"
 *   (missing Usage Access / listener never bound) — rules must never treat
 *   unknown as zero. `wakelock_minutes` is the rolling 24 h-normalized
 *   wakelock estimate when available (dumpsys via Shizuku; absent → 0 with
 *   `wakeups_known = 0`).
 * - `notif_hourly` — new-notification counts per app/day/hour, written by
 *   the notification listener bridge; powers night-burst detection.
 * - `permission_snapshot` — last captured granted-dangerous-permission set
 *   per app (CSV). `permission_changes` records newly detected grants
 *   (detection time = collect time; the true grant happened between the
 *   previous collect and detection).
 * - `ignored_apps` — per-app ignore list for behavior findings only
 *   (offline-engine / flagged-country / feed findings are never suppressed by
 *   this list; the coordinator enforces that boundary).
 */
class BehaviorDb private constructor(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION) {

    val dailyStore: BehaviorDailyStore by lazy { BehaviorDailyStore(this) }
    val notifHourlyStore: NotifHourlyStore by lazy { NotifHourlyStore(this) }
    val permissionStore: PermissionSnapshotStore by lazy { PermissionSnapshotStore(this) }
    val ignoredAppsStore: IgnoredAppsStore by lazy { IgnoredAppsStore(this) }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE behavior_daily (
                package_name TEXT NOT NULL,
                day TEXT NOT NULL,
                bg_rx_bytes INTEGER NOT NULL DEFAULT 0,
                bg_tx_bytes INTEGER NOT NULL DEFAULT 0,
                fg_rx_bytes INTEGER NOT NULL DEFAULT 0,
                fg_tx_bytes INTEGER NOT NULL DEFAULT 0,
                notif_new INTEGER NOT NULL DEFAULT 0,
                notif_events INTEGER NOT NULL DEFAULT 0,
                wakeups INTEGER NOT NULL DEFAULT 0,
                wakelock_minutes REAL NOT NULL DEFAULT 0,
                bg_active_minutes_est REAL NOT NULL DEFAULT 0,
                last_used_ms INTEGER NOT NULL DEFAULT 0,
                launches INTEGER NOT NULL DEFAULT 0,
                net_known INTEGER NOT NULL DEFAULT 0,
                usage_known INTEGER NOT NULL DEFAULT 0,
                notif_known INTEGER NOT NULL DEFAULT 0,
                wakeups_known INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (package_name, day)
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE notif_hourly (
                package_name TEXT NOT NULL,
                day TEXT NOT NULL,
                hour INTEGER NOT NULL,
                new_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (package_name, day, hour)
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE permission_snapshot (
                package_name TEXT PRIMARY KEY,
                permissions_csv TEXT NOT NULL DEFAULT '',
                captured_at INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE permission_changes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                permission TEXT NOT NULL,
                detected_at_ms INTEGER NOT NULL
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE ignored_apps (
                package_name TEXT PRIMARY KEY,
                ignored_at INTEGER NOT NULL,
                note TEXT
            )
            """.trimIndent(),
        )
        db.execSQL("CREATE INDEX idx_behavior_day ON behavior_daily(day)")
        db.execSQL("CREATE INDEX idx_notif_hourly_day ON notif_hourly(day)")
        db.execSQL(
            "CREATE INDEX idx_perm_changes_pkg ON permission_changes(package_name, detected_at_ms)",
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // v1 is the first behavior schema; future versions add migrations.
        // Never drop behavior history in an upgrade.
    }

    companion object {
        const val DB_NAME = "amar_behavior.db"
        const val DB_VERSION = 1

        /** History retention: daily/hourly/change rows older than this are pruned. */
        const val RETENTION_DAYS = 30

        @Volatile
        private var instance: BehaviorDb? = null

        /** Process-wide singleton (one helper per database file). */
        fun get(context: Context): BehaviorDb =
            instance ?: synchronized(this) {
                instance ?: BehaviorDb(context.applicationContext).also { instance = it }
            }
    }
}

// ---------------------------------------------------------------------------
// Daily behavior rows
// ---------------------------------------------------------------------------

/** One `behavior_daily` row: everything the rules need for one app-day. */
data class BehaviorDayRow(
    val packageName: String,
    val day: String,
    val bgRxBytes: Long,
    val bgTxBytes: Long,
    val fgRxBytes: Long,
    val fgTxBytes: Long,
    val notifNew: Int,
    val notifEvents: Int,
    val wakeups: Int,
    val wakelockMinutes: Double,
    val bgActiveMinutesEst: Double,
    val lastUsedMs: Long,
    val launches: Int,
    val netKnown: Boolean,
    val usageKnown: Boolean,
    val notifKnown: Boolean,
    val wakeupsKnown: Boolean,
) {
    val bgBytes: Long get() = bgRxBytes + bgTxBytes
    val fgBytes: Long get() = fgRxBytes + fgTxBytes
}

class BehaviorDailyStore(
    private val db: BehaviorDb,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /** Inserts or replaces one app-day row (collection runs several times a day). */
    suspend fun upsert(row: BehaviorDayRow) = withContext(io) {
        val values = ContentValues().apply {
            put("package_name", row.packageName)
            put("day", row.day)
            put("bg_rx_bytes", row.bgRxBytes)
            put("bg_tx_bytes", row.bgTxBytes)
            put("fg_rx_bytes", row.fgRxBytes)
            put("fg_tx_bytes", row.fgTxBytes)
            put("notif_new", row.notifNew)
            put("notif_events", row.notifEvents)
            put("wakeups", row.wakeups)
            put("wakelock_minutes", row.wakelockMinutes)
            put("bg_active_minutes_est", row.bgActiveMinutesEst)
            put("last_used_ms", row.lastUsedMs)
            put("launches", row.launches)
            put("net_known", if (row.netKnown) 1 else 0)
            put("usage_known", if (row.usageKnown) 1 else 0)
            put("notif_known", if (row.notifKnown) 1 else 0)
            put("wakeups_known", if (row.wakeupsKnown) 1 else 0)
        }
        db.writableDatabase.insertWithOnConflict(
            "behavior_daily", null, values, SQLiteDatabase.CONFLICT_REPLACE,
        )
        Unit
    }

    suspend fun upsertAll(rows: List<BehaviorDayRow>) = withContext(io) {
        if (rows.isEmpty()) return@withContext
        val sq = db.writableDatabase
        sq.beginTransaction()
        try {
            for (row in rows) {
                val values = ContentValues().apply {
                    put("package_name", row.packageName)
                    put("day", row.day)
                    put("bg_rx_bytes", row.bgRxBytes)
                    put("bg_tx_bytes", row.bgTxBytes)
                    put("fg_rx_bytes", row.fgRxBytes)
                    put("fg_tx_bytes", row.fgTxBytes)
                    put("notif_new", row.notifNew)
                    put("notif_events", row.notifEvents)
                    put("wakeups", row.wakeups)
                    put("wakelock_minutes", row.wakelockMinutes)
                    put("bg_active_minutes_est", row.bgActiveMinutesEst)
                    put("last_used_ms", row.lastUsedMs)
                    put("launches", row.launches)
                    put("net_known", if (row.netKnown) 1 else 0)
                    put("usage_known", if (row.usageKnown) 1 else 0)
                    put("notif_known", if (row.notifKnown) 1 else 0)
                    put("wakeups_known", if (row.wakeupsKnown) 1 else 0)
                }
                sq.insertWithOnConflict(
                    "behavior_daily", null, values, SQLiteDatabase.CONFLICT_REPLACE,
                )
            }
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        Unit
    }

    /** Rows for [packageName] on/after [sinceDay], oldest first. */
    suspend fun rowsSince(packageName: String, sinceDay: String): List<BehaviorDayRow> =
        withContext(io) {
            val out = mutableListOf<BehaviorDayRow>()
            db.readableDatabase.query(
                "behavior_daily", COLUMNS,
                "package_name = ? AND day >= ?", arrayOf(packageName, sinceDay),
                null, null, "day ASC",
            ).use { cursor -> while (cursor.moveToNext()) out += cursor.toRow() }
            out
        }

    /** Every app's rows on/after [sinceDay], grouped by package (engine input). */
    suspend fun allRowsSince(sinceDay: String): Map<String, List<BehaviorDayRow>> =
        withContext(io) {
            val out = mutableMapOf<String, MutableList<BehaviorDayRow>>()
            db.readableDatabase.query(
                "behavior_daily", COLUMNS,
                "day >= ?", arrayOf(sinceDay), null, null, "package_name ASC, day ASC",
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    val row = cursor.toRow()
                    out.getOrPut(row.packageName) { mutableListOf() } += row
                }
            }
            out
        }

    /** Newest day with any collected row (coverage honesty), or null. */
    suspend fun latestDay(): String? = withContext(io) {
        db.readableDatabase.query(
            "behavior_daily", arrayOf("MAX(day)"), null, null, null, null, null,
        ).use { cursor ->
            if (cursor.moveToFirst() && !cursor.isNull(0)) cursor.getString(0) else null
        }
    }

    /** Distinct days with collected data on/after [sinceDay]. */
    suspend fun coveredDaysSince(sinceDay: String): Int = withContext(io) {
        db.readableDatabase.query(
            "behavior_daily", arrayOf("COUNT(DISTINCT day)"),
            "day >= ?", arrayOf(sinceDay), null, null, null,
        ).use { cursor -> if (cursor.moveToFirst()) cursor.getInt(0) else 0 }
    }

    /** Deletes rows older than [beforeDay] across history tables. */
    suspend fun pruneBefore(beforeDay: String) = withContext(io) {
        val sq = db.writableDatabase
        sq.beginTransaction()
        try {
            sq.delete("behavior_daily", "day < ?", arrayOf(beforeDay))
            sq.delete("notif_hourly", "day < ?", arrayOf(beforeDay))
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        Unit
    }

    private fun android.database.Cursor.toRow(): BehaviorDayRow = BehaviorDayRow(
        packageName = getString(0),
        day = getString(1),
        bgRxBytes = getLong(2),
        bgTxBytes = getLong(3),
        fgRxBytes = getLong(4),
        fgTxBytes = getLong(5),
        notifNew = getInt(6),
        notifEvents = getInt(7),
        wakeups = getInt(8),
        wakelockMinutes = getDouble(9),
        bgActiveMinutesEst = getDouble(10),
        lastUsedMs = getLong(11),
        launches = getInt(12),
        netKnown = getInt(13) != 0,
        usageKnown = getInt(14) != 0,
        notifKnown = getInt(15) != 0,
        wakeupsKnown = getInt(16) != 0,
    )

    companion object {
        private val COLUMNS = arrayOf(
            "package_name", "day", "bg_rx_bytes", "bg_tx_bytes", "fg_rx_bytes",
            "fg_tx_bytes", "notif_new", "notif_events", "wakeups",
            "wakelock_minutes", "bg_active_minutes_est", "last_used_ms",
            "launches", "net_known", "usage_known", "notif_known", "wakeups_known",
        )
    }
}

// ---------------------------------------------------------------------------
// Hourly notification buckets (night-burst detection)
// ---------------------------------------------------------------------------

class NotifHourlyStore(
    private val db: BehaviorDb,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /** Records one NEW notification in its hour bucket (listener bridge). */
    suspend fun record(packageName: String, day: String, hour: Int) = withContext(io) {
        val sq = db.writableDatabase
        sq.beginTransaction()
        try {
            val existing = sq.query(
                "notif_hourly", arrayOf("new_count"),
                "package_name = ? AND day = ? AND hour = ?",
                arrayOf(packageName, day, hour.coerceIn(0, 23).toString()),
                null, null, null,
            ).use { cursor -> if (cursor.moveToFirst()) cursor.getInt(0) else 0 }
            val values = ContentValues().apply {
                put("package_name", packageName)
                put("day", day)
                put("hour", hour.coerceIn(0, 23))
                put("new_count", existing + 1)
            }
            sq.insertWithOnConflict(
                "notif_hourly", null, values, SQLiteDatabase.CONFLICT_REPLACE,
            )
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        Unit
    }

    /** Hour → new count for one app-day (only hours with activity). */
    suspend fun hourlyFor(packageName: String, day: String): Map<Int, Int> = withContext(io) {
        val out = mutableMapOf<Int, Int>()
        db.readableDatabase.query(
            "notif_hourly", arrayOf("hour", "new_count"),
            "package_name = ? AND day = ?", arrayOf(packageName, day), null, null, "hour ASC",
        ).use { cursor -> while (cursor.moveToNext()) out[cursor.getInt(0)] = cursor.getInt(1) }
        out
    }

    /** Night (00–05 local) new-notification total for one app-day. */
    suspend fun nightCount(packageName: String, day: String): Int =
        hourlyFor(packageName, day).entries
            .filter { (hour, _) -> hour in 0..5 }
            .sumOf { it.value }

    /** Night totals for every app on [day] (engine input, one query). */
    suspend fun nightCountsForDay(day: String): Map<String, Int> = withContext(io) {
        val out = mutableMapOf<String, Int>()
        db.readableDatabase.query(
            "notif_hourly", arrayOf("package_name", "SUM(new_count)"),
            "day = ? AND hour BETWEEN 0 AND 5", arrayOf(day),
            "package_name", null, null,
        ).use { cursor -> while (cursor.moveToNext()) out[cursor.getString(0)] = cursor.getInt(1) }
        out
    }
}

// ---------------------------------------------------------------------------
// Permission snapshots + grant changes
// ---------------------------------------------------------------------------

/** One detected dangerous-permission grant (detection time ≈ grant window end). */
data class PermissionGrant(
    val packageName: String,
    val permission: String,
    val detectedAtMs: Long,
)

class PermissionSnapshotStore(
    private val db: BehaviorDb,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /** Last captured granted-permission set for [packageName], or null when never captured. */
    suspend fun snapshot(packageName: String): Set<String>? = withContext(io) {
        db.readableDatabase.query(
            "permission_snapshot", arrayOf("permissions_csv"),
            "package_name = ?", arrayOf(packageName), null, null, null,
        ).use { cursor ->
            if (!cursor.moveToFirst()) return@withContext null
            val csv = cursor.getString(0).orEmpty()
            if (csv.isEmpty()) emptySet() else csv.split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        }
    }

    /**
     * Compares [granted] against the stored snapshot, records newly granted
     * permissions in `permission_changes`, and stores the new snapshot.
     * Returns the newly granted set. The FIRST capture only establishes the
     * baseline (grant times are unknowable) and returns empty.
     */
    suspend fun captureAndDiff(
        packageName: String,
        granted: Set<String>,
        nowMs: Long,
    ): Set<String> = withContext(io) {
        val previous = snapshot(packageName)
        val newlyGranted = if (previous == null) emptySet() else granted - previous
        val sq = db.writableDatabase
        sq.beginTransaction()
        try {
            for (permission in newlyGranted) {
                val values = ContentValues().apply {
                    put("package_name", packageName)
                    put("permission", permission)
                    put("detected_at_ms", nowMs)
                }
                sq.insertOrThrow("permission_changes", null, values)
            }
            val snapshotValues = ContentValues().apply {
                put("package_name", packageName)
                put("permissions_csv", granted.sorted().joinToString(","))
                put("captured_at", nowMs)
            }
            sq.insertWithOnConflict(
                "permission_snapshot", null, snapshotValues, SQLiteDatabase.CONFLICT_REPLACE,
            )
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        newlyGranted
    }

    /** Grants detected on/after [sinceMs] for one app, newest first. */
    suspend fun grantsSince(packageName: String, sinceMs: Long): List<PermissionGrant> =
        withContext(io) {
            val out = mutableListOf<PermissionGrant>()
            db.readableDatabase.query(
                "permission_changes", arrayOf("permission", "detected_at_ms"),
                "package_name = ? AND detected_at_ms >= ?",
                arrayOf(packageName, sinceMs.toString()),
                null, null, "detected_at_ms DESC",
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    out += PermissionGrant(packageName, cursor.getString(0), cursor.getLong(1))
                }
            }
            out
        }

    /** Grants detected on/after [sinceMs] for every app (engine input). */
    suspend fun allGrantsSince(sinceMs: Long): Map<String, List<PermissionGrant>> =
        withContext(io) {
            val out = mutableMapOf<String, MutableList<PermissionGrant>>()
            db.readableDatabase.query(
                "permission_changes", arrayOf("package_name", "permission", "detected_at_ms"),
                "detected_at_ms >= ?", arrayOf(sinceMs.toString()),
                null, null, "detected_at_ms DESC",
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    val grant = PermissionGrant(cursor.getString(0), cursor.getString(1), cursor.getLong(2))
                    out.getOrPut(grant.packageName) { mutableListOf() } += grant
                }
            }
            out
        }

    /** Deletes change records older than [beforeMs] (retention). */
    suspend fun pruneChangesBefore(beforeMs: Long) = withContext(io) {
        db.writableDatabase.delete(
            "permission_changes", "detected_at_ms < ?", arrayOf(beforeMs.toString()),
        )
        Unit
    }
}

// ---------------------------------------------------------------------------
// Ignored apps (behavior findings only)
// ---------------------------------------------------------------------------

class IgnoredAppsStore(
    private val db: BehaviorDb,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val _ignoredFlow = MutableStateFlow<Set<String>>(emptySet())

    /** Live ignored-package set; call [refresh] once before first use. */
    val ignoredFlow: StateFlow<Set<String>> = _ignoredFlow.asStateFlow()

    suspend fun refresh(): Set<String> = withContext(io) {
        val current = readAll()
        _ignoredFlow.value = current
        current
    }

    suspend fun ignored(): Set<String> = refresh()

    suspend fun isIgnored(packageName: String): Boolean = packageName in ignored()

    suspend fun ignore(packageName: String, note: String? = null, nowMs: Long = System.currentTimeMillis()) =
        withContext(io) {
            val values = ContentValues().apply {
                put("package_name", packageName)
                put("ignored_at", nowMs)
                if (note != null) put("note", note) else putNull("note")
            }
            db.writableDatabase.insertWithOnConflict(
                "ignored_apps", null, values, SQLiteDatabase.CONFLICT_REPLACE,
            )
            _ignoredFlow.value = readAll()
            Unit
        }

    suspend fun unignore(packageName: String) = withContext(io) {
        db.writableDatabase.delete(
            "ignored_apps", "package_name = ?", arrayOf(packageName),
        )
        _ignoredFlow.value = readAll()
        Unit
    }

    /** Ignored rows with metadata for the settings UI (newest first). */
    suspend fun entries(): List<IgnoredEntry> = withContext(io) {
        val out = mutableListOf<IgnoredEntry>()
        db.readableDatabase.query(
            "ignored_apps", arrayOf("package_name", "ignored_at", "note"),
            null, null, null, null, "ignored_at DESC",
        ).use { cursor ->
            while (cursor.moveToNext()) {
                out += IgnoredEntry(
                    packageName = cursor.getString(0),
                    ignoredAtMs = cursor.getLong(1),
                    note = if (cursor.isNull(2)) null else cursor.getString(2),
                )
            }
        }
        out
    }

    private fun readAll(): Set<String> {
        val out = mutableSetOf<String>()
        db.readableDatabase.query(
            "ignored_apps", arrayOf("package_name"), null, null, null, null, null,
        ).use { cursor -> while (cursor.moveToNext()) out += cursor.getString(0) }
        return out
    }

    data class IgnoredEntry(val packageName: String, val ignoredAtMs: Long, val note: String?)
}
