package com.appcontrol.pro.v2.data

import android.database.Cursor
import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.domain.FlowRecord
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicLong

/**
 * [FlowStore] over the V2Db `flows` table (hand-rolled SQLite; Room/KSP
 * unavailable offline — coordinator decision 7 Dec 2026).
 *
 * Rows are aggregated by (uid, ip, host, protocol): repeated drains of the
 * same destination merge byte counters and widen the first/last window
 * instead of appending duplicate rows. Retention: rows whose last_seen is
 * older than 30 days are purged (opportunistically inside [record],
 * throttled to once an hour, and via [purgeOlderThan]).
 *
 * Metadata only — no payloads ever reach this store.
 */
class FlowStoreImpl(
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = { System.currentTimeMillis() },
) : FlowStore {

    private val lastPurgeMs = AtomicLong(0L)

    override suspend fun record(flows: List<FlowRecord>) {
        if (flows.isEmpty()) return
        // Collapse same-destination rows in memory first, then write
        // with statements compiled once for the whole batch
        // (v2.1.3 Worker F: no per-row SQL parsing).
        val batch = com.appcontrol.pro.v2.network.preAggregateFlows(flows)
        withContext(io) {
            val sq = db.writableDatabase
            val insertStmt = sq.compileStatement(
                "INSERT INTO $TABLE (uid, package_name, host, ip, country, protocol," +
                    " tx_bytes, rx_bytes, first_seen_ms, last_seen_ms, blocked, threat_match," +
                    " via_tunnel) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            val updateStmt = sq.compileStatement(
                """
                UPDATE $TABLE SET
                    tx_bytes = tx_bytes + ?,
                    rx_bytes = rx_bytes + ?,
                    first_seen_ms = MIN(first_seen_ms, ?),
                    last_seen_ms = MAX(last_seen_ms, ?),
                    package_name = COALESCE(?, package_name),
                    country = COALESCE(?, country),
                    blocked = MAX(blocked, ?),
                    threat_match = MAX(threat_match, ?),
                    via_tunnel = MAX(via_tunnel, ?)
                WHERE id = ?
                """.trimIndent(),
            )
            try {
                sq.beginTransaction()
                try {
                    for (flow in batch) mergeOne(sq, flow, insertStmt, updateStmt)
                    sq.setTransactionSuccessful()
                } finally {
                    sq.endTransaction()
                }
            } finally {
                insertStmt.close()
                updateStmt.close()
            }
            maybePurge(sq)
        }
    }

    private fun mergeOne(
        sq: android.database.sqlite.SQLiteDatabase,
        flow: FlowRecord,
        insertStmt: android.database.sqlite.SQLiteStatement,
        updateStmt: android.database.sqlite.SQLiteStatement,
    ) {
        val existingId = findRowId(sq, flow)
        if (existingId == null) {
            insertStmt.clearBindings()
            insertStmt.bindLong(1, flow.uid.toLong())
            insertStmt.bindStringOrNull(2, flow.packageName)
            insertStmt.bindStringOrNull(3, flow.host)
            insertStmt.bindString(4, flow.ip)
            insertStmt.bindStringOrNull(5, flow.country)
            insertStmt.bindString(6, flow.protocol)
            insertStmt.bindLong(7, flow.txBytes)
            insertStmt.bindLong(8, flow.rxBytes)
            insertStmt.bindLong(9, flow.firstSeenMs)
            insertStmt.bindLong(10, flow.lastSeenMs)
            insertStmt.bindLong(11, if (flow.blocked) 1 else 0)
            insertStmt.bindLong(12, if (flow.threatMatch) 1 else 0)
            insertStmt.bindLong(13, if (flow.viaTunnel) 1 else 0)
            insertStmt.executeInsert()
            return
        }
        // Merge: accumulate bytes, widen the seen window, refresh the
        // package/country when the new observation knows them.
        updateStmt.clearBindings()
        updateStmt.bindLong(1, flow.txBytes)
        updateStmt.bindLong(2, flow.rxBytes)
        updateStmt.bindLong(3, flow.firstSeenMs)
        updateStmt.bindLong(4, flow.lastSeenMs)
        updateStmt.bindStringOrNull(5, flow.packageName)
        updateStmt.bindStringOrNull(6, flow.country)
        updateStmt.bindLong(7, if (flow.blocked) 1 else 0)
        updateStmt.bindLong(8, if (flow.threatMatch) 1 else 0)
        updateStmt.bindLong(9, if (flow.viaTunnel) 1 else 0)
        updateStmt.bindLong(10, existingId)
        updateStmt.executeUpdateDelete()
    }

    private fun android.database.sqlite.SQLiteStatement.bindStringOrNull(index: Int, value: String?) {
        if (value == null) bindNull(index) else bindString(index, value)
    }

    private fun findRowId(sq: android.database.sqlite.SQLiteDatabase, flow: FlowRecord): Long? {
        val (selection, args) = if (flow.host == null) {
            "uid = ? AND ip = ? AND protocol = ? AND host IS NULL" to
                arrayOf(flow.uid.toString(), flow.ip, flow.protocol)
        } else {
            "uid = ? AND ip = ? AND protocol = ? AND host = ?" to
                arrayOf(flow.uid.toString(), flow.ip, flow.protocol, flow.host)
        }
        sq.query(TABLE, arrayOf("id"), selection, args, null, null, null, "1").use { cursor ->
            return if (cursor.moveToFirst()) cursor.getLong(0) else null
        }
    }

    override suspend fun destinationsByApp(sinceMs: Long): Map<String, List<FlowRecord>> =
        withContext(io) {
            val rows = queryFlows("last_seen_ms >= ?", arrayOf(sinceMs.toString()))
            // Unknown-owner flows group under "uid:<uid>" so the UI can
            // label them honestly instead of dropping them.
            rows.groupBy { it.packageName ?: "uid:${it.uid}" }
        }

    override suspend fun flaggedDestinations(
        countries: Set<String>,
        sinceMs: Long,
    ): List<FlowRecord> {
        if (countries.isEmpty()) return emptyList()
        return withContext(io) {
            val placeholders = countries.joinToString(",") { "?" }
            val args = (countries.map { it.uppercase() } + sinceMs.toString()).toTypedArray()
            queryFlows("country IN ($placeholders) AND last_seen_ms >= ?", args)
        }
    }

    override suspend fun blockedCountsByCountry(sinceMs: Long): Map<String, Int> =
        withContext(io) {
            val rows = queryFlows(
                "blocked = 1 AND last_seen_ms >= ? AND country IS NOT NULL",
                arrayOf(sinceMs.toString()),
            )
            rows.groupBy { it.country!!.uppercase() }
                .mapValues { (_, flows) ->
                    flows.map { "${it.host ?: ""}|${it.ip}" }.distinct().size
                }
        }

    override suspend fun clearAll() {
        withContext(io) { db.writableDatabase.delete(TABLE, null, null) }
    }

    /** Delete flows last seen before [cutoffMs]. Returns rows deleted. */
    suspend fun purgeOlderThan(cutoffMs: Long): Int = withContext(io) {
        db.writableDatabase.delete(TABLE, "last_seen_ms < ?", arrayOf(cutoffMs.toString()))
    }

    private fun maybePurge(sq: android.database.sqlite.SQLiteDatabase) {
        val now = clock()
        val last = lastPurgeMs.get()
        if (now - last < PURGE_THROTTLE_MS) return
        if (!lastPurgeMs.compareAndSet(last, now)) return
        sq.delete(TABLE, "last_seen_ms < ?", arrayOf((now - RETENTION_MS).toString()))
    }

    private fun queryFlows(selection: String, args: Array<String>): List<FlowRecord> {
        val out = ArrayList<FlowRecord>()
        db.readableDatabase.query(
            TABLE, COLUMNS, selection, args, null, null, "last_seen_ms DESC",
        ).use { cursor ->
            while (cursor.moveToNext()) out += cursor.toFlowRecord()
        }
        return out
    }

    private fun Cursor.toFlowRecord(): FlowRecord = FlowRecord(
        uid = getInt(getColumnIndexOrThrow("uid")),
        packageName = getString(getColumnIndexOrThrow("package_name")),
        host = getString(getColumnIndexOrThrow("host")),
        ip = getString(getColumnIndexOrThrow("ip")),
        country = getString(getColumnIndexOrThrow("country")),
        protocol = getString(getColumnIndexOrThrow("protocol")),
        txBytes = getLong(getColumnIndexOrThrow("tx_bytes")),
        rxBytes = getLong(getColumnIndexOrThrow("rx_bytes")),
        firstSeenMs = getLong(getColumnIndexOrThrow("first_seen_ms")),
        lastSeenMs = getLong(getColumnIndexOrThrow("last_seen_ms")),
        blocked = getInt(getColumnIndexOrThrow("blocked")) != 0,
        threatMatch = getInt(getColumnIndexOrThrow("threat_match")) != 0,
        viaTunnel = getInt(getColumnIndexOrThrow("via_tunnel")) != 0,
    )

    companion object {
        const val TABLE = "flows"
        const val RETENTION_MS: Long = 30L * 24 * 60 * 60 * 1000
        const val PURGE_THROTTLE_MS: Long = 60L * 60 * 1000
        private val COLUMNS = arrayOf(
            "uid", "package_name", "host", "ip", "country", "protocol",
            "tx_bytes", "rx_bytes", "first_seen_ms", "last_seen_ms",
            "blocked", "threat_match", "via_tunnel",
        )
    }
}
