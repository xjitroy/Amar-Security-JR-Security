package com.appcontrol.pro.v2.feeds

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Threat-feed persistence — hand-rolled SQLite in its own database
 * (`amar_feeds.db`) so feed replacement transactions never contend with
 * behavior-history writes.
 *
 * Tables:
 * - `feed_meta` — one row per feed: fetch/check times, entry count,
 *   conditional-GET validators (ETag/Last-Modified), body SHA-256 (skip
 *   re-indexing identical content), Spamhaus list date + © text (retained
 *   with the data per its terms), last error, status.
 * - `feed_ip_ranges` / `feed_ip6_ranges` — CIDR feeds (DROP/DROPv6) as
 *   integer intervals with optional SBL references.
 * - `feed_hosts` / `feed_ips` — domain/IP indicators with per-indicator
 *   metadata (confidence + compromised flag + status,
 *   detail text) for severity and display.
 *
 * [replaceFeed] swaps a feed's rows and meta in one transaction: a failed
 * download/parse/sanity check can never leave a half-written feed behind —
 * the last good data stays until a complete replacement commits.
 */
class FeedDb private constructor(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION) {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE feed_meta (
                feed_id TEXT PRIMARY KEY,
                updated_at_ms INTEGER NOT NULL DEFAULT 0,
                entry_count INTEGER NOT NULL DEFAULT 0,
                etag TEXT,
                last_modified TEXT,
                body_sha256 TEXT,
                list_date TEXT,
                copyright_text TEXT,
                last_checked_ms INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                status TEXT NOT NULL DEFAULT 'NEVER_UPDATED',
                attempt_started_ms INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE feed_ip_ranges (
                feed_id TEXT NOT NULL,
                start_ip INTEGER NOT NULL,
                end_ip INTEGER NOT NULL,
                sbl_id TEXT
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE feed_ip6_ranges (
                feed_id TEXT NOT NULL,
                start_hi INTEGER NOT NULL,
                start_lo INTEGER NOT NULL,
                end_hi INTEGER NOT NULL,
                end_lo INTEGER NOT NULL,
                sbl_id TEXT
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE feed_hosts (
                feed_id TEXT NOT NULL,
                host TEXT NOT NULL,
                confidence INTEGER,
                compromised INTEGER NOT NULL DEFAULT 0,
                status TEXT,
                detail TEXT,
                PRIMARY KEY (feed_id, host)
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE feed_ips (
                feed_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                confidence INTEGER,
                compromised INTEGER NOT NULL DEFAULT 0,
                status TEXT,
                detail TEXT,
                PRIMARY KEY (feed_id, ip)
            )
            """.trimIndent(),
        )
        db.execSQL("CREATE INDEX idx_feed_ranges ON feed_ip_ranges(feed_id, start_ip)")
        db.execSQL("CREATE INDEX idx_feed_ranges6 ON feed_ip6_ranges(feed_id, start_hi, start_lo)")
        db.execSQL("CREATE INDEX idx_feed_hosts_host ON feed_hosts(host)")
        db.execSQL("CREATE INDEX idx_feed_ips_ip ON feed_ips(ip)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Feed data is re-downloadable, but never drop meta silently:
        // migrations only add columns, existing rows keep their state.
        if (oldVersion < 2) {
            // v2.1.3: persist in-progress attempts so a download
            // interrupted by process death resolves honestly instead
            // of sitting on "Downloading…" forever.
            db.execSQL(
                "ALTER TABLE feed_meta ADD COLUMN " +
                    "attempt_started_ms INTEGER NOT NULL DEFAULT 0",
            )
        }
    }

    /** Feed status values persisted in `feed_meta.status`. */
    object Status {
        const val NEVER_UPDATED = "NEVER_UPDATED"
        const val OK = "OK"
        const val OK_EMPTY = "OK_EMPTY"
        const val ERROR = "ERROR"

        /**
         * An update attempt is in flight (v2.1.3). Always paired with
         * `attempt_started_ms`; every attempt ends by overwriting
         * this with OK (replaceFeed/markChecked) or ERROR
         * (markError / stale-download resolution).
         */
        const val DOWNLOADING = "DOWNLOADING"
    }

    /** One `feed_meta` row; staleness helpers drive the Sources-screen UI. */
    data class FeedMeta(
        val feedId: String,
        val updatedAtMs: Long,
        val entryCount: Int,
        val etag: String?,
        val lastModified: String?,
        val bodySha256: String?,
        val listDate: String?,
        val copyrightText: String?,
        val lastCheckedMs: Long,
        val lastError: String?,
        val status: String,
        /** Start of the in-flight attempt; 0 unless status is DOWNLOADING. */
        val attemptStartedMs: Long = 0L,
    ) {
        val hasData: Boolean get() = updatedAtMs > 0L

        /** True when stored data is older than [maxAgeMs] (default 7 days, per feed research). */
        fun isStale(nowMs: Long, maxAgeMs: Long = DEFAULT_STALE_MS): Boolean =
            !hasData || nowMs - updatedAtMs > maxAgeMs

        companion object {
            const val DEFAULT_STALE_MS: Long = 7L * 24 * 60 * 60 * 1000
        }
    }

    private val io: CoroutineDispatcher = Dispatchers.IO

    suspend fun meta(feedId: String): FeedMeta? = withContext(io) {
        readableDatabase.query(
            "feed_meta", META_COLUMNS,
            "feed_id = ?", arrayOf(feedId), null, null, null,
        ).use { cursor -> if (cursor.moveToFirst()) cursor.toMeta() else null }
    }

    suspend fun allMeta(): List<FeedMeta> = withContext(io) {
        val out = mutableListOf<FeedMeta>()
        readableDatabase.query(
            "feed_meta", META_COLUMNS, null, null, null, null, "feed_id ASC",
        ).use { cursor -> while (cursor.moveToNext()) out += cursor.toMeta() }
        out
    }

    /**
     * Atomically replaces [feedId]'s indicators with [parsed] and records
     * meta (including Spamhaus list date/© text carried in [parsed]).
     */
    suspend fun replaceFeed(
        feedId: String,
        parsed: FeedParsers.ParsedFeed,
        etag: String?,
        lastModified: String?,
        bodySha256: String?,
        nowMs: Long,
        status: String = Status.OK,
    ) = withContext(io) {
        val sq = writableDatabase
        sq.beginTransaction()
        try {
            sq.delete("feed_ip_ranges", "feed_id = ?", arrayOf(feedId))
            sq.delete("feed_ip6_ranges", "feed_id = ?", arrayOf(feedId))
            sq.delete("feed_hosts", "feed_id = ?", arrayOf(feedId))
            sq.delete("feed_ips", "feed_id = ?", arrayOf(feedId))

            val rangeStmt = sq.compileStatement(
                "INSERT INTO feed_ip_ranges(feed_id, start_ip, end_ip, sbl_id) VALUES (?, ?, ?, ?)",
            )
            for (entry in parsed.ipRanges) {
                rangeStmt.bindString(1, feedId)
                rangeStmt.bindLong(2, entry.range.start)
                rangeStmt.bindLong(3, entry.range.end)
                if (entry.reference != null) rangeStmt.bindString(4, entry.reference) else rangeStmt.bindNull(4)
                rangeStmt.executeInsert()
                rangeStmt.clearBindings()
            }
            rangeStmt.close()

            val range6Stmt = sq.compileStatement(
                "INSERT INTO feed_ip6_ranges(feed_id, start_hi, start_lo, end_hi, end_lo, sbl_id) " +
                    "VALUES (?, ?, ?, ?, ?, ?)",
            )
            for (entry in parsed.ip6Ranges) {
                range6Stmt.bindString(1, feedId)
                range6Stmt.bindLong(2, entry.range.startHi)
                range6Stmt.bindLong(3, entry.range.startLo)
                range6Stmt.bindLong(4, entry.range.endHi)
                range6Stmt.bindLong(5, entry.range.endLo)
                if (entry.reference != null) range6Stmt.bindString(6, entry.reference) else range6Stmt.bindNull(6)
                range6Stmt.executeInsert()
                range6Stmt.clearBindings()
            }
            range6Stmt.close()

            val hostStmt = sq.compileStatement(
                "INSERT OR REPLACE INTO feed_hosts(feed_id, host, confidence, compromised, status, detail) " +
                    "VALUES (?, ?, ?, ?, ?, ?)",
            )
            for ((host, meta) in parsed.hosts) {
                hostStmt.bindString(1, feedId)
                hostStmt.bindString(2, host)
                bindMeta(hostStmt, meta)
                hostStmt.executeInsert()
                hostStmt.clearBindings()
            }
            hostStmt.close()

            val ipStmt = sq.compileStatement(
                "INSERT OR REPLACE INTO feed_ips(feed_id, ip, confidence, compromised, status, detail) " +
                    "VALUES (?, ?, ?, ?, ?, ?)",
            )
            for ((ip, meta) in parsed.ips) {
                ipStmt.bindString(1, feedId)
                ipStmt.bindString(2, ip)
                bindMeta(ipStmt, meta)
                ipStmt.executeInsert()
                ipStmt.clearBindings()
            }
            ipStmt.close()

            upsertMeta(
                sq,
                FeedMeta(
                    feedId = feedId,
                    updatedAtMs = nowMs,
                    entryCount = parsed.entryCount,
                    etag = etag,
                    lastModified = lastModified,
                    bodySha256 = bodySha256,
                    listDate = parsed.listDate,
                    copyrightText = parsed.copyrightText,
                    lastCheckedMs = nowMs,
                    lastError = null,
                    status = status,
                ),
            )
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        Unit
    }

    private fun bindMeta(stmt: android.database.sqlite.SQLiteStatement, meta: FeedParsers.FeedIocMeta) {
        if (meta.confidence != null) stmt.bindLong(3, meta.confidence.toLong()) else stmt.bindNull(3)
        stmt.bindLong(4, if (meta.isCompromised) 1L else 0L)
        if (meta.status != null) stmt.bindString(5, meta.status) else stmt.bindNull(5)
        if (meta.detail != null) stmt.bindString(6, meta.detail) else stmt.bindNull(6)
    }

    /**
     * Records that an update attempt started (v2.1.3). The attempt
     * must later end via [replaceFeed], [markChecked] or [markError];
     * if the process dies first, [resolveStaleDownloading] converts
     * the row to an honest interrupted failure on next open.
     */
    suspend fun markDownloading(feedId: String, nowMs: Long) = withContext(io) {
        val existing = meta(feedId)
        val values = ContentValues().apply {
            put("feed_id", feedId)
            put("updated_at_ms", existing?.updatedAtMs ?: 0L)
            put("entry_count", existing?.entryCount ?: 0)
            existing?.etag?.let { put("etag", it) }
            existing?.lastModified?.let { put("last_modified", it) }
            existing?.bodySha256?.let { put("body_sha256", it) }
            existing?.listDate?.let { put("list_date", it) }
            existing?.copyrightText?.let { put("copyright_text", it) }
            put("last_checked_ms", existing?.lastCheckedMs ?: 0L)
            putNull("last_error")
            put("status", Status.DOWNLOADING)
            put("attempt_started_ms", nowMs)
        }
        writableDatabase.insertWithOnConflict(
            "feed_meta", null, values, SQLiteDatabase.CONFLICT_REPLACE,
        )
        Unit
    }

    /**
     * Resolves DOWNLOADING rows older than [STALE_DOWNLOADING_MS]
     * (process death, killed worker, hung socket) into ERROR rows
     * with an interrupted-download reason. Called on app open
     * (Settings load) and at the start of every update run, so no
     * feed can sit on "Downloading…" indefinitely. Returns how
     * many rows were resolved. Stored indicators are untouched.
     */
    suspend fun resolveStaleDownloading(nowMs: Long): Int = withContext(io) {
        val stale = allMeta().filter { isStaleDownloading(it.toSnapshot(), nowMs) }
        for (meta in stale) {
            val values = ContentValues().apply {
                put("status", Status.ERROR)
                put("last_error", INTERRUPTED_ERROR)
                // The attempt time is the honest "last tried" time.
                put(
                    "last_checked_ms",
                    if (meta.attemptStartedMs > 0) meta.attemptStartedMs else nowMs,
                )
                put("attempt_started_ms", 0L)
            }
            writableDatabase.update(
                "feed_meta", values, "feed_id = ?", arrayOf(meta.feedId),
            )
        }
        stale.size
    }

    /** Records a check that found data unchanged (HTTP 304 / identical hash). */
    suspend fun markChecked(feedId: String, nowMs: Long) = withContext(io) {
        val existing = meta(feedId)
        val values = ContentValues().apply {
            put("feed_id", feedId)
            put("updated_at_ms", existing?.updatedAtMs ?: 0L)
            put("entry_count", existing?.entryCount ?: 0)
            existing?.etag?.let { put("etag", it) }
            existing?.lastModified?.let { put("last_modified", it) }
            existing?.bodySha256?.let { put("body_sha256", it) }
            existing?.listDate?.let { put("list_date", it) }
            existing?.copyrightText?.let { put("copyright_text", it) }
            put("last_checked_ms", nowMs)
            // A completed check ends any in-flight attempt. With no
            // stored data a 304 cannot confirm anything, so keep
            // NEVER_UPDATED (the resolver shows it as a failed
            // first download, never as endless downloading).
            put(
                "status",
                when {
                    existing == null -> Status.NEVER_UPDATED
                    existing.status == Status.DOWNLOADING && existing.hasData -> Status.OK
                    existing.status == Status.DOWNLOADING -> Status.NEVER_UPDATED
                    else -> existing.status
                },
            )
            put("attempt_started_ms", 0L)
        }
        writableDatabase.insertWithOnConflict(
            "feed_meta", null, values, SQLiteDatabase.CONFLICT_REPLACE,
        )
        Unit
    }

    /** Records a failed/auth-blocked update; stored indicators stay untouched. */
    suspend fun markError(feedId: String, nowMs: Long, status: String, error: String?) =
        withContext(io) {
            val existing = meta(feedId)
            val values = ContentValues().apply {
                put("feed_id", feedId)
                put("updated_at_ms", existing?.updatedAtMs ?: 0L)
                put("entry_count", existing?.entryCount ?: 0)
                existing?.etag?.let { put("etag", it) }
                existing?.lastModified?.let { put("last_modified", it) }
                existing?.bodySha256?.let { put("body_sha256", it) }
                existing?.listDate?.let { put("list_date", it) }
                existing?.copyrightText?.let { put("copyright_text", it) }
                put("last_checked_ms", nowMs)
                if (error != null) put("last_error", error) else putNull("last_error")
                put("status", status)
                put("attempt_started_ms", 0L)
            }
            writableDatabase.insertWithOnConflict(
                "feed_meta", null, values, SQLiteDatabase.CONFLICT_REPLACE,
            )
            Unit
        }

    suspend fun loadRanges(feedId: String): List<FeedParsers.RangedIoc> = withContext(io) {
        val out = mutableListOf<FeedParsers.RangedIoc>()
        readableDatabase.query(
            "feed_ip_ranges", arrayOf("start_ip", "end_ip", "sbl_id"),
            "feed_id = ?", arrayOf(feedId), null, null, "start_ip ASC, end_ip ASC",
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val start = cursor.getLong(0)
                val end = cursor.getLong(1)
                if (start in 0..IpMath.IPV4_MAX && end in start..IpMath.IPV4_MAX) {
                    out += FeedParsers.RangedIoc(
                        IpMath.IpRange(start, end),
                        if (cursor.isNull(2)) null else cursor.getString(2),
                    )
                }
            }
        }
        out
    }

    suspend fun loadRanges6(feedId: String): List<FeedParsers.Ranged6Ioc> = withContext(io) {
        val out = mutableListOf<FeedParsers.Ranged6Ioc>()
        readableDatabase.query(
            "feed_ip6_ranges", arrayOf("start_hi", "start_lo", "end_hi", "end_lo", "sbl_id"),
            "feed_id = ?", arrayOf(feedId), null, null, null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                runCatching {
                    out += FeedParsers.Ranged6Ioc(
                        IpMath.Ip6Range(
                            cursor.getLong(0), cursor.getLong(1),
                            cursor.getLong(2), cursor.getLong(3),
                        ),
                        if (cursor.isNull(4)) null else cursor.getString(4),
                    )
                }
            }
        }
        out
    }

    suspend fun loadHosts(feedId: String): Map<String, FeedParsers.FeedIocMeta> = withContext(io) {
        val out = mutableMapOf<String, FeedParsers.FeedIocMeta>()
        readableDatabase.query(
            "feed_hosts", arrayOf("host", "confidence", "compromised", "status", "detail"),
            "feed_id = ?", arrayOf(feedId), null, null, null,
        ).use { cursor ->
            while (cursor.moveToNext()) out[cursor.getString(0)] = cursor.toIocMeta(1)
        }
        out
    }

    suspend fun loadIps(feedId: String): Map<String, FeedParsers.FeedIocMeta> = withContext(io) {
        val out = mutableMapOf<String, FeedParsers.FeedIocMeta>()
        readableDatabase.query(
            "feed_ips", arrayOf("ip", "confidence", "compromised", "status", "detail"),
            "feed_id = ?", arrayOf(feedId), null, null, null,
        ).use { cursor ->
            while (cursor.moveToNext()) out[cursor.getString(0)] = cursor.toIocMeta(1)
        }
        out
    }

    private fun android.database.Cursor.toIocMeta(offset: Int): FeedParsers.FeedIocMeta =
        FeedParsers.FeedIocMeta(
            confidence = if (isNull(offset)) null else getInt(offset),
            isCompromised = getInt(offset + 1) != 0,
            status = if (isNull(offset + 2)) null else getString(offset + 2),
            detail = if (isNull(offset + 3)) null else getString(offset + 3),
        )

    private fun upsertMeta(sq: SQLiteDatabase, meta: FeedMeta) {
        val values = ContentValues().apply {
            put("feed_id", meta.feedId)
            put("updated_at_ms", meta.updatedAtMs)
            put("entry_count", meta.entryCount)
            if (meta.etag != null) put("etag", meta.etag) else putNull("etag")
            if (meta.lastModified != null) put("last_modified", meta.lastModified) else putNull("last_modified")
            if (meta.bodySha256 != null) put("body_sha256", meta.bodySha256) else putNull("body_sha256")
            if (meta.listDate != null) put("list_date", meta.listDate) else putNull("list_date")
            if (meta.copyrightText != null) put("copyright_text", meta.copyrightText) else putNull("copyright_text")
            put("last_checked_ms", meta.lastCheckedMs)
            if (meta.lastError != null) put("last_error", meta.lastError) else putNull("last_error")
            put("status", meta.status)
            put("attempt_started_ms", meta.attemptStartedMs)
        }
        sq.insertWithOnConflict("feed_meta", null, values, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun android.database.Cursor.toMeta(): FeedMeta = FeedMeta(
        feedId = getString(0),
        updatedAtMs = getLong(1),
        entryCount = getInt(2),
        etag = if (isNull(3)) null else getString(3),
        lastModified = if (isNull(4)) null else getString(4),
        bodySha256 = if (isNull(5)) null else getString(5),
        listDate = if (isNull(6)) null else getString(6),
        copyrightText = if (isNull(7)) null else getString(7),
        lastCheckedMs = getLong(8),
        lastError = if (isNull(9)) null else getString(9),
        status = getString(10) ?: Status.NEVER_UPDATED,
        attemptStartedMs = if (columnCount > 11) getLong(11) else 0L,
    )

    companion object {
        const val DB_NAME = "amar_feeds.db"
        const val DB_VERSION = 2

        /**
         * A DOWNLOADING attempt older than this is treated as
         * interrupted. Downloads are capped (64 MB) with 15 s/30 s
         * connect/read timeouts, so a healthy attempt finishes in
         * minutes; 30 min is generous headroom for slow networks.
         */
        const val STALE_DOWNLOADING_MS: Long = 30L * 60 * 1000

        /** Persisted reason for a stale-download resolution. */
        const val INTERRUPTED_ERROR = "Download was interrupted"

        /**
         * True when [snapshot] is a DOWNLOADING attempt that can no
         * longer be running: started longer than
         * [STALE_DOWNLOADING_MS] ago, or with no recorded start
         * (defensive — markDownloading always records one). Pure.
         */
        fun isStaleDownloading(snapshot: FeedMetaSnapshot, nowMs: Long): Boolean =
            snapshot.status == Status.DOWNLOADING &&
                (snapshot.attemptStartedMs <= 0L ||
                    nowMs - snapshot.attemptStartedMs > STALE_DOWNLOADING_MS)

        private val META_COLUMNS = arrayOf(
            "feed_id", "updated_at_ms", "entry_count", "etag", "last_modified",
            "body_sha256", "list_date", "copyright_text", "last_checked_ms",
            "last_error", "status", "attempt_started_ms",
        )

        @Volatile
        private var instance: FeedDb? = null

        /** Process-wide singleton (one helper per database file). */
        fun get(context: Context): FeedDb =
            instance ?: synchronized(this) {
                instance ?: FeedDb(context.applicationContext).also { instance = it }
            }
    }
}

/**
 * Pure, Android-free view of one `feed_meta` row for display-state
 * resolution (v2.1.3). Kept separate from [FeedDb.FeedMeta] so the
 * resolver and its unit tests never touch SQLite/Android types.
 */
data class FeedMetaSnapshot(
    val status: String,
    val updatedAtMs: Long,
    val entryCount: Int,
    val lastCheckedMs: Long,
    val lastError: String?,
    val attemptStartedMs: Long,
) {
    val hasData: Boolean get() = updatedAtMs > 0L && entryCount > 0
}

/** Maps a stored row to its pure snapshot. */
fun FeedDb.FeedMeta.toSnapshot(): FeedMetaSnapshot = FeedMetaSnapshot(
    status = status,
    updatedAtMs = updatedAtMs,
    entryCount = entryCount,
    lastCheckedMs = lastCheckedMs,
    lastError = lastError,
    attemptStartedMs = attemptStartedMs,
)

/**
 * What one feed row must show (v2.1.3). Every feed always resolves
 * to exactly one of these — there is no indefinite "downloading"
 * state: a live attempt shows [Downloading] with its start time, a
 * dead attempt shows [Failed] with a retry affordance, and a feed
 * that was never attempted shows [Never].
 */
sealed interface FeedDisplayState {
    /** Data present and last attempt succeeded/confirmed current. */
    data class Updated(
        val updatedAtMs: Long,
        val entryCount: Int,
        val lastCheckedMs: Long,
        /** Next automatic check due time; 0 means due now. */
        val nextDueMs: Long,
    ) : FeedDisplayState

    /** An attempt started recently and may still be running. */
    data class Downloading(val startedMs: Long) : FeedDisplayState

    /**
     * The last attempt failed (or was interrupted). [staleUpdatedAtMs]
     * / [staleEntryCount] describe the last good data still in use,
     * or 0/0 when the feed has never downloaded successfully.
     */
    data class Failed(
        val reason: String?,
        val lastCheckedMs: Long,
        val staleUpdatedAtMs: Long,
        val staleEntryCount: Int,
        /** Next automatic check due time; 0 means due now. */
        val nextDueMs: Long,
    ) : FeedDisplayState

    /** Never attempted yet; the next automatic run downloads it. */
    data object Never : FeedDisplayState
}

/**
 * Pure mapping from stored feed meta to [FeedDisplayState]
 * (v2.1.3 stuck-"Downloading automatically…" fix).
 *
 * Root causes this replaces: the old UI showed "Downloading
 * automatically…" for every zero-entry feed — including feeds whose
 * download had already failed — because it never read `status`,
 * `last_error` or `last_checked_ms`, and no in-progress state was
 * persisted. Legacy rows written by that code resolve here too:
 * an attempted-but-dataless row is [FeedDisplayState.Failed],
 * never endless downloading.
 */
object FeedStateResolver {

    fun resolve(
        snapshot: FeedMetaSnapshot?,
        minFetchIntervalMs: Long,
        nowMs: Long,
    ): FeedDisplayState {
        if (snapshot == null) return FeedDisplayState.Never
        val nextDueMs = FeedSchedule.nextDueMs(
            lastCheckedMs = snapshot.lastCheckedMs,
            updatedAtMs = snapshot.updatedAtMs,
            minFetchIntervalMs = minFetchIntervalMs,
        )
        if (snapshot.status == FeedDb.Status.DOWNLOADING) {
            return if (FeedDb.isStaleDownloading(snapshot, nowMs)) {
                FeedDisplayState.Failed(
                    reason = FeedDb.INTERRUPTED_ERROR,
                    lastCheckedMs = if (snapshot.attemptStartedMs > 0) {
                        snapshot.attemptStartedMs
                    } else {
                        snapshot.lastCheckedMs
                    },
                    staleUpdatedAtMs = if (snapshot.hasData) snapshot.updatedAtMs else 0L,
                    staleEntryCount = if (snapshot.hasData) snapshot.entryCount else 0,
                    nextDueMs = nextDueMs,
                )
            } else {
                FeedDisplayState.Downloading(startedMs = snapshot.attemptStartedMs)
            }
        }
        if (snapshot.hasData) {
            return if (snapshot.status == FeedDb.Status.ERROR) {
                FeedDisplayState.Failed(
                    reason = snapshot.lastError,
                    lastCheckedMs = snapshot.lastCheckedMs,
                    staleUpdatedAtMs = snapshot.updatedAtMs,
                    staleEntryCount = snapshot.entryCount,
                    nextDueMs = nextDueMs,
                )
            } else {
                FeedDisplayState.Updated(
                    updatedAtMs = snapshot.updatedAtMs,
                    entryCount = snapshot.entryCount,
                    lastCheckedMs = snapshot.lastCheckedMs,
                    nextDueMs = nextDueMs,
                )
            }
        }
        // No stored data: distinguish "never tried" from "tried and
        // failed". Any recorded attempt (check time or error) with
        // no data is a failure the user can retry — including
        // legacy NEVER_UPDATED rows the old code left behind.
        val attempted = snapshot.lastCheckedMs > 0L ||
            !snapshot.lastError.isNullOrBlank() ||
            snapshot.status == FeedDb.Status.ERROR
        return if (attempted) {
            FeedDisplayState.Failed(
                reason = snapshot.lastError,
                lastCheckedMs = snapshot.lastCheckedMs,
                staleUpdatedAtMs = 0L,
                staleEntryCount = 0,
                nextDueMs = nextDueMs,
            )
        } else {
            FeedDisplayState.Never
        }
    }
}

/**
 * Pure next-due computation for automatic feed checks (v2.1.3).
 * The periodic worker runs every [PERIOD_MS]; a feed with a longer
 * per-feed gate (Spamhaus: 24 h) is due on its own cadence. The
 * due time is anchored at the last completed activity (check or
 * update, whichever is newer). 0 means due now (never checked).
 * This is the honest "due by" time shown in the UI — WorkManager
 * may run the check later under battery/network constraints, so
 * the UI says "due now" once this time passes instead of
 * promising an exact run moment.
 */
object FeedSchedule {

    /** Twice-daily periodic cadence (matches FeedUpdateWorker). */
    const val PERIOD_MS: Long = 24L * 60 * 60 * 1000

    fun nextDueMs(lastCheckedMs: Long, updatedAtMs: Long, minFetchIntervalMs: Long): Long {
        val base = maxOf(lastCheckedMs, updatedAtMs)
        if (base <= 0L) return 0L
        return base + maxOf(PERIOD_MS, minFetchIntervalMs)
    }

    fun isDue(nextDueMs: Long, nowMs: Long): Boolean =
        nextDueMs <= 0L || nowMs >= nextDueMs
}
