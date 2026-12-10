package com.appcontrol.pro.v2.data.db

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.PackageSnapshotEntry
import com.appcontrol.pro.v2.domain.RemovalRecord
import com.appcontrol.pro.v2.domain.ScanReport
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray

/**
 * Amar Security v2 persistence — hand-rolled SQLite (Room's KSP compiler is
 * not in the offline cache; coordinator decision 7 Dec 2026).
 *
 * Database `amar_v2.db`. Tables: scan_reports, dangers, flows, removals,
 * capabilities, package_snapshot, notif_counts, offline_verdicts.
 * One addition:
 * `package_snapshot.signing_digest` — required by v1 audit B18 so the
 * signature-drift check can compare against the previous snapshot.
 *
 * The `flows` table is defined here; its DAO (FlowStore) is owned by the
 * network-tracking layer. All store functions are suspend on Dispatchers.IO.
 */
class V2Db(context: Context) : SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION) {

    val scanStore: ScanStore by lazy { ScanStore(this) }
    val removalStore: RemovalStore by lazy { RemovalStore(this) }
    val snapshotStore: SnapshotStore by lazy { SnapshotStore(this) }
    val capabilityStore: CapabilityStore by lazy { CapabilityStore(this) }
    val notifCountStore: NotifCountStore by lazy { NotifCountStore(this) }
    val offlineVerdictStore: OfflineVerdictStore by lazy { OfflineVerdictStore(this) }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE scan_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at_ms INTEGER NOT NULL,
                score INTEGER NOT NULL,
                apps_scanned INTEGER NOT NULL,
                tracking_used INTEGER NOT NULL,
                notes_json TEXT NOT NULL,
                offline_used INTEGER NOT NULL DEFAULT 0,
                offline_db_version TEXT,
                info_notes_json TEXT NOT NULL DEFAULT '[]'
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE dangers (
                id TEXT NOT NULL,
                report_id INTEGER NOT NULL REFERENCES scan_reports(id) ON DELETE CASCADE,
                package_name TEXT,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                reason TEXT NOT NULL,
                evidence TEXT NOT NULL,
                action TEXT,
                label TEXT,
                is_system INTEGER NOT NULL DEFAULT 0,
                system_class TEXT NOT NULL DEFAULT 'USER',
                target_perms TEXT NOT NULL DEFAULT '',
                destination_host TEXT,
                destination_ip TEXT,
                mitigated INTEGER NOT NULL DEFAULT 0,
                evidence_facts TEXT,
                PRIMARY KEY (report_id, id)
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid INTEGER NOT NULL,
                package_name TEXT,
                host TEXT,
                ip TEXT NOT NULL,
                country TEXT,
                protocol TEXT NOT NULL,
                tx_bytes INTEGER NOT NULL,
                rx_bytes INTEGER NOT NULL,
                first_seen_ms INTEGER NOT NULL,
                last_seen_ms INTEGER NOT NULL,
                blocked INTEGER NOT NULL DEFAULT 0,
                threat_match INTEGER NOT NULL DEFAULT 0,
                via_tunnel INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE removals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                label TEXT NOT NULL,
                kind TEXT NOT NULL,
                detail TEXT NOT NULL,
                removed_at_ms INTEGER NOT NULL,
                reversed INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE capabilities (
                package_name TEXT PRIMARY KEY,
                battery_changeable INTEGER NOT NULL,
                checked_at_ms INTEGER NOT NULL
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE package_snapshot (
                package_name TEXT PRIMARY KEY,
                version_code INTEGER NOT NULL,
                first_install_ms INTEGER NOT NULL,
                last_update_ms INTEGER NOT NULL,
                signing_digest TEXT NOT NULL DEFAULT '',
                perm_digest TEXT NOT NULL DEFAULT '',
                flags_digest TEXT NOT NULL DEFAULT ''
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE notif_counts (
                package_name TEXT NOT NULL,
                day TEXT NOT NULL,
                new_count INTEGER NOT NULL DEFAULT 0,
                event_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (package_name, day)
            )
            """.trimIndent(),
        )
        db.execSQL(OFFLINE_VERDICTS_DDL)
        db.execSQL("CREATE INDEX idx_dangers_report ON dangers(report_id)")
        db.execSQL("CREATE INDEX idx_flows_pkg_seen ON flows(package_name, last_seen_ms)")
        db.execSQL("CREATE INDEX idx_flows_country ON flows(country, last_seen_ms)")
        db.execSQL("CREATE INDEX idx_notif_day ON notif_counts(day)")
        db.execSQL("CREATE INDEX idx_removals_pkg ON removals(package_name, removed_at_ms)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Never drop user history (removals, scan reports) in an upgrade.
        if (oldVersion < 2) {
            // v2.1: offline verdict cache + report flags (additive).
            db.execSQL(OFFLINE_VERDICTS_DDL)
            db.execSQL("ALTER TABLE scan_reports ADD COLUMN offline_used INTEGER NOT NULL DEFAULT 0")
            db.execSQL("ALTER TABLE scan_reports ADD COLUMN offline_db_version TEXT")
        }
        if (oldVersion < 3) {
            // Audit G5: persist app label + is_system so rehydrated
            // reports render correct guidance/actions before the rescan.
            db.execSQL("ALTER TABLE dangers ADD COLUMN label TEXT")
            db.execSQL("ALTER TABLE dangers ADD COLUMN is_system INTEGER NOT NULL DEFAULT 0")
        }
        if (oldVersion < 5) {
            // v2.1.1: VirusTotal removed completely (Jit 23:23). Drop its
            // cache/counter tables and rebuild scan_reports without the
            // vt_used column, preserving all report history.
            db.execSQL("DROP TABLE IF EXISTS vt_cache")
            db.execSQL("DROP TABLE IF EXISTS vt_counters")
            db.execSQL(
                """
                CREATE TABLE scan_reports_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scanned_at_ms INTEGER NOT NULL,
                    score INTEGER NOT NULL,
                    apps_scanned INTEGER NOT NULL,
                    tracking_used INTEGER NOT NULL,
                    notes_json TEXT NOT NULL,
                    offline_used INTEGER NOT NULL DEFAULT 0,
                    offline_db_version TEXT
                )
                """.trimIndent(),
            )
            db.execSQL(
                "INSERT INTO scan_reports_new " +
                    "(id, scanned_at_ms, score, apps_scanned, tracking_used, notes_json, offline_used, offline_db_version) " +
                    "SELECT id, scanned_at_ms, score, apps_scanned, tracking_used, notes_json, offline_used, offline_db_version " +
                    "FROM scan_reports",
            )
            db.execSQL("DROP TABLE scan_reports")
            db.execSQL("ALTER TABLE scan_reports_new RENAME TO scan_reports")
            // Legacy VT dangers become offline-malware dangers until the
            // next scan replaces the report (kind no longer exists).
            db.execSQL("UPDATE dangers SET kind = 'OFFLINE_MALWARE' WHERE kind = 'VIRUSTOTAL'")
        }
        if (oldVersion < 6) {
            // v2.1.1 scan scheduling: permission/flag digests for
            // targeted re-checks (small changes never need a full scan).
            db.execSQL(
                "ALTER TABLE package_snapshot ADD COLUMN perm_digest TEXT NOT NULL DEFAULT ''",
            )
            db.execSQL(
                "ALTER TABLE package_snapshot ADD COLUMN flags_digest TEXT NOT NULL DEFAULT ''",
            )
        }
        if (oldVersion < 4) {
            // v2.1 unified engine: persist firewall/tunnel flow flags so
            // the Network Intelligence dashboard history is accurate.
            db.execSQL("ALTER TABLE flows ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0")
            db.execSQL("ALTER TABLE flows ADD COLUMN threat_match INTEGER NOT NULL DEFAULT 0")
            db.execSQL("ALTER TABLE flows ADD COLUMN via_tunnel INTEGER NOT NULL DEFAULT 0")
        }
        if (oldVersion < 7) {
            // v2.1.2 OEM handling: persist origin class + revocable
            // permissions so rehydrated OEM cards keep their action.
            db.execSQL(
                "ALTER TABLE dangers ADD COLUMN system_class TEXT NOT NULL DEFAULT 'USER'",
            )
            db.execSQL(
                "ALTER TABLE dangers ADD COLUMN target_perms TEXT NOT NULL DEFAULT ''",
            )
        }
        if (oldVersion < 8) {
            // v2.1.2 trusted-apps rule: persist info-level notes
            // (trusted-app behavior findings) with the report.
            db.execSQL(
                "ALTER TABLE scan_reports ADD COLUMN info_notes_json TEXT NOT NULL DEFAULT '[]'",
            )
        }
        if (oldVersion < 9) {
            // v2.1.3: persist matched destination so Block/Allow
            // destination actions survive app restart (feed-match
            // dangers previously lost their destination on rehydrate).
            db.execSQL("ALTER TABLE dangers ADD COLUMN destination_host TEXT")
            db.execSQL("ALTER TABLE dangers ADD COLUMN destination_ip TEXT")
        }
        if (oldVersion < 10) {
            // v2.1.4 mitigation honesty: persist the mitigated
            // state so a contained-but-not-resolved finding keeps
            // its honest status (and halved deduction) on rehydrate.
            db.execSQL(
                "ALTER TABLE dangers ADD COLUMN mitigated INTEGER NOT NULL DEFAULT 0",
            )
        }
        if (oldVersion < 11) {
            // Checker D-7: structured evidence facts survive
            // rehydration so Technical details stay localized
            // (BN) after an app restart, not just in the scan
            // that produced them.
            db.execSQL("ALTER TABLE dangers ADD COLUMN evidence_facts TEXT")
        }
    }

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.setForeignKeyConstraintsEnabled(true)
    }

    // -- UI convenience delegates (Dashboard / Smart Run ViewModels) ----------

    suspend fun latestScanReport(): ScanReport? = scanStore.latestReport()

    suspend fun recentScanReports(limit: Int): List<ScanReport> = scanStore.recentReports(limit)

    suspend fun activeRemovals(): List<RemovalRecord> = removalStore.activeRemovals()

    suspend fun markRemovalReversed(packageName: String) = removalStore.markReversed(packageName)

    companion object {
        const val DB_NAME = "amar_v2.db"
        const val DB_VERSION = 11

        /** v2.1 offline verdict cache (keyed by APK SHA-256 + pack version). */
        const val OFFLINE_VERDICTS_DDL = """
            CREATE TABLE IF NOT EXISTS offline_verdicts (
                sha256 TEXT NOT NULL,
                pack_version TEXT NOT NULL,
                package_name TEXT NOT NULL,
                matches_json TEXT NOT NULL,
                scanned_at_ms INTEGER NOT NULL,
                PRIMARY KEY (sha256, pack_version)
            )
        """
    }
}

// ---------------------------------------------------------------------------
// Scan reports + dangers
// ---------------------------------------------------------------------------

class ScanStore(
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /** Persists [report] with its dangers; returns the new report id. */
    suspend fun saveReport(report: ScanReport): Long = withContext(io) {
        val sq = db.writableDatabase
        var reportId = -1L
        sq.beginTransaction()
        try {
            val values = ContentValues().apply {
                put("scanned_at_ms", report.scannedAtMs)
                put("score", report.score)
                put("apps_scanned", report.appsScanned)
                put("tracking_used", if (report.trackingUsed) 1 else 0)
                put("offline_used", if (report.offlineUsed) 1 else 0)
                if (report.offlineDbVersion != null) {
                    put("offline_db_version", report.offlineDbVersion)
                } else {
                    putNull("offline_db_version")
                }
                put("notes_json", JSONArray(report.notes).toString())
                put(
                    "info_notes_json",
                    com.appcontrol.pro.v2.engine.InfoNoteCodec.encode(report.infoNotes),
                )
            }
            reportId = sq.insertOrThrow("scan_reports", null, values)
            for (danger in report.dangers) {
                val dv = ContentValues().apply {
                    put("id", danger.id)
                    put("report_id", reportId)
                    if (danger.app != null) put("package_name", danger.app.packageName) else putNull("package_name")
                    put("kind", danger.kind.name)
                    put("severity", danger.severity.name)
                    put("title", danger.title)
                    put("reason", danger.reason)
                    put("evidence", danger.evidence)
                    if (danger.action != null) put("action", danger.action.name) else putNull("action")
                    // G5: label + is_system persist so a rehydrated report
                    // shows real app names and never offers UNINSTALL for
                    // system apps before the rescan lands.
                    if (danger.app != null) {
                        put("label", danger.app.label)
                        put("is_system", if (danger.app.isSystem) 1 else 0)
                    } else {
                        putNull("label")
                        put("is_system", 0)
                    }
                    // v2.1.2 OEM handling: origin class + revocable
                    // permissions survive rehydration.
                    put("system_class", danger.systemClass.name)
                    put("target_perms", danger.targetPermissions.joinToString(","))
                    // v2.1.3: matched destination survives rehydration
                    // so Block/Allow destination actions stay available.
                    if (danger.destinationHost != null) put("destination_host", danger.destinationHost)
                    else putNull("destination_host")
                    if (danger.destinationIp != null) put("destination_ip", danger.destinationIp)
                    else putNull("destination_ip")
                    put("mitigated", if (danger.mitigated) 1 else 0)
                    // Checker D-7: structured evidence facts for
                    // localized Technical details after rehydrate.
                    val factsJson = com.appcontrol.pro.v2.engine
                        .EvidenceFactsCodec.encode(danger.evidenceFacts)
                    if (factsJson != null) put("evidence_facts", factsJson)
                    else putNull("evidence_facts")
                }
                sq.insertWithOnConflict("dangers", null, dv, SQLiteDatabase.CONFLICT_REPLACE)
            }
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        reportId
    }

    suspend fun latestReport(): ScanReport? = recentReports(limit = 1).firstOrNull()

    /** Most recent reports first, each with its dangers re-attached. */
    suspend fun recentReports(limit: Int): List<ScanReport> = withContext(io) {
        val sq = db.readableDatabase
        val reports = mutableListOf<ScanReport>()
        sq.query(
            "scan_reports",
            arrayOf(
                "id", "scanned_at_ms", "score", "apps_scanned",
                "tracking_used", "notes_json", "offline_used", "offline_db_version",
                "info_notes_json",
            ),
            null, null, null, null, "scanned_at_ms DESC, id DESC", limit.coerceAtLeast(1).toString(),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val reportId = cursor.getLong(0)
                val notes = runCatching {
                    val arr = JSONArray(cursor.getString(5) ?: "[]")
                    List(arr.length()) { arr.optString(it) }
                }.getOrDefault(emptyList())
                reports += ScanReport(
                    score = cursor.getInt(2),
                    dangers = readDangers(sq, reportId),
                    appsScanned = cursor.getInt(3),
                    scannedAtMs = cursor.getLong(1),
                    trackingUsed = cursor.getInt(4) != 0,
                    notes = notes,
                    offlineUsed = cursor.getInt(6) != 0,
                    offlineDbVersion = cursor.getString(7),
                    infoNotes = com.appcontrol.pro.v2.engine.InfoNoteCodec
                        .decode(cursor.getString(8)),
                )
            }
        }
        reports
    }

    /** Timestamp of the most recent scan, or null when never scanned. */
    suspend fun lastScanMs(): Long? = withContext(io) {
        db.readableDatabase.query(
            "scan_reports", arrayOf("MAX(scanned_at_ms)"), null, null, null, null, null,
        ).use { cursor ->
            if (cursor.moveToFirst() && !cursor.isNull(0)) cursor.getLong(0) else null
        }
    }

    private fun readDangers(sq: SQLiteDatabase, reportId: Long): List<Danger> {
        val dangers = mutableListOf<Danger>()
        sq.query(
            "dangers",
            arrayOf(
                "id", "package_name", "kind", "severity", "title", "reason",
                "evidence", "action", "label", "is_system",
                "system_class", "target_perms", "destination_host", "destination_ip",
                "mitigated", "evidence_facts",
            ),
            "report_id = ?", arrayOf(reportId.toString()), null, null, null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val pkg = if (cursor.isNull(1)) null else cursor.getString(1)
                dangers += Danger(
                    id = cursor.getString(0),
                    // Label + is_system are persisted (audit G5) so the
                    // rehydrated report renders correct guidance and
                    // actions immediately; uid/version details still
                    // refresh on the next scan. Pre-v3 rows have no label
                    // and fall back to the package name.
                    app = pkg?.let {
                        AppRef(
                            packageName = it,
                            label = if (cursor.isNull(8)) it else cursor.getString(8),
                            uid = -1,
                            isSystem = cursor.getInt(9) == 1,
                            versionCode = 0,
                            installer = null,
                            firstInstallMs = 0,
                            lastUpdateMs = 0,
                            hasLauncher = true,
                        )
                    },
                    kind = runCatching { DangerKind.valueOf(cursor.getString(2)) }
                        .getOrDefault(DangerKind.DEVICE_POSTURE),
                    severity = runCatching { DangerSeverity.valueOf(cursor.getString(3)) }
                        .getOrDefault(DangerSeverity.LOW),
                    title = cursor.getString(4),
                    reason = cursor.getString(5),
                    evidence = cursor.getString(6),
                    action = if (cursor.isNull(7)) null else
                        runCatching { DangerAction.valueOf(cursor.getString(7)) }.getOrNull(),
                    systemClass = runCatching {
                        com.appcontrol.pro.v2.domain.SystemAppClass
                            .valueOf(cursor.getString(10) ?: "USER")
                    }.getOrDefault(com.appcontrol.pro.v2.domain.SystemAppClass.USER),
                    targetPermissions = (cursor.getString(11) ?: "")
                        .split(',').map { it.trim() }.filter { it.isNotEmpty() },
                    destinationHost = if (cursor.isNull(12)) null else cursor.getString(12),
                    destinationIp = if (cursor.isNull(13)) null else cursor.getString(13),
                    mitigated = !cursor.isNull(14) && cursor.getInt(14) == 1,
                    evidenceFacts = if (cursor.isNull(15)) null else
                        com.appcontrol.pro.v2.engine.EvidenceFactsCodec
                            .decode(cursor.getString(15)),
                )
            }
        }
        return dangers.sortedBy { it.severity.ordinal }
    }
}

// ---------------------------------------------------------------------------
// Removals
// ---------------------------------------------------------------------------

class RemovalStore(
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    suspend fun record(
        packageName: String,
        label: String,
        kind: String,
        detail: String,
        removedAtMs: Long,
    ): Long = withContext(io) {
        val values = ContentValues().apply {
            put("package_name", packageName)
            put("label", label)
            put("kind", kind)
            put("detail", detail)
            put("removed_at_ms", removedAtMs)
            put("reversed", 0)
        }
        db.writableDatabase.insertOrThrow("removals", null, values)
    }

    /** Removals not yet undone, newest first. */
    suspend fun activeRemovals(): List<RemovalRecord> = withContext(io) {
        readRemovals("reversed = 0")
    }

    suspend fun recentRemovals(limit: Int): List<RemovalRecord> = withContext(io) {
        readRemovals(null, limit)
    }

    suspend fun markReversed(packageName: String) = withContext(io) {
        val values = ContentValues().apply { put("reversed", 1) }
        db.writableDatabase.update(
            "removals", values, "package_name = ? AND reversed = 0", arrayOf(packageName),
        )
        Unit
    }

    private fun readRemovals(selection: String?, limit: Int = 100): List<RemovalRecord> {
        val out = mutableListOf<RemovalRecord>()
        db.readableDatabase.query(
            "removals",
            arrayOf("id", "package_name", "label", "kind", "detail", "removed_at_ms", "reversed"),
            selection, null, null, null, "removed_at_ms DESC, id DESC", limit.toString(),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                out += RemovalRecord(
                    id = cursor.getLong(0),
                    packageName = cursor.getString(1),
                    label = cursor.getString(2),
                    kind = cursor.getString(3),
                    detail = cursor.getString(4),
                    removedAtMs = cursor.getLong(5),
                    reversed = cursor.getInt(6) != 0,
                )
            }
        }
        return out
    }
}

// ---------------------------------------------------------------------------
// Package snapshot + diff
// ---------------------------------------------------------------------------

/** Result of diffing the persisted snapshot against the live inventory. */
data class PackageDiff(
    val newPackages: List<String>,
    val updatedPackages: List<String>,
    val removedPackages: List<String>,
    /** Permission/flag changes (targeted re-check, v2.1.1). */
    val permissionChangedPackages: List<String> = emptyList(),
) {
    val hasChanges: Boolean
        get() = newPackages.isNotEmpty() || updatedPackages.isNotEmpty() ||
            permissionChangedPackages.isNotEmpty()
    val changedPackages: List<String>
        get() = newPackages + updatedPackages + permissionChangedPackages
}

class SnapshotStore(
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    suspend fun loadAll(): Map<String, PackageSnapshotEntry> = withContext(io) {
        val out = mutableMapOf<String, PackageSnapshotEntry>()
        db.readableDatabase.query(
            "package_snapshot",
            arrayOf(
                "package_name", "version_code", "first_install_ms", "last_update_ms",
                "signing_digest", "perm_digest", "flags_digest",
            ),
            null, null, null, null, null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val entry = PackageSnapshotEntry(
                    packageName = cursor.getString(0),
                    versionCode = cursor.getLong(1),
                    firstInstallMs = cursor.getLong(2),
                    lastUpdateMs = cursor.getLong(3),
                    signingDigest = cursor.getString(4) ?: "",
                    permDigest = cursor.getString(5) ?: "",
                    flagsDigest = cursor.getString(6) ?: "",
                )
                out[entry.packageName] = entry
            }
        }
        out
    }

    /** Replaces the whole snapshot (called after each scan / diff poll). */
    suspend fun replaceAll(entries: List<PackageSnapshotEntry>) = withContext(io) {
        val sq = db.writableDatabase
        sq.beginTransaction()
        try {
            sq.delete("package_snapshot", null, null)
            for (entry in entries) {
                val values = ContentValues().apply {
                    put("package_name", entry.packageName)
                    put("version_code", entry.versionCode)
                    put("first_install_ms", entry.firstInstallMs)
                    put("last_update_ms", entry.lastUpdateMs)
                    put("signing_digest", entry.signingDigest)
                    put("perm_digest", entry.permDigest)
                    put("flags_digest", entry.flagsDigest)
                }
                sq.insertOrThrow("package_snapshot", null, values)
            }
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        Unit
    }

    suspend fun previousDigest(packageName: String): String? = withContext(io) {
        db.readableDatabase.query(
            "package_snapshot", arrayOf("signing_digest"),
            "package_name = ?", arrayOf(packageName), null, null, null,
        ).use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0)?.takeIf { it.isNotEmpty() } else null
        }
    }

    /** Diffs [current] inventory against the persisted snapshot (pure read). */
    suspend fun diff(current: List<AppRef>): PackageDiff {
        val previous = loadAll()
        return diffAgainst(previous, current)
    }

    /**
     * Diff including permission/flag digest changes (v2.1.1 targeted
     * re-checks): [digests] maps package → (permDigest, flagsDigest).
     */
    suspend fun diffWithDigests(
        current: List<AppRef>,
        digests: Map<String, Pair<String, String>>,
    ): PackageDiff {
        val previous = loadAll()
        return diffAgainst(previous, current, digests)
    }

    companion object {
        /** Pure diff: new = unseen, updated = versionCode or lastUpdate changed. */
        fun diffAgainst(
            previous: Map<String, PackageSnapshotEntry>,
            current: List<AppRef>,
            digests: Map<String, Pair<String, String>> = emptyMap(),
        ): PackageDiff {
            val currentByPkg = current.associateBy { it.packageName }
            val newPkgs = mutableListOf<String>()
            val updatedPkgs = mutableListOf<String>()
            val permChangedPkgs = mutableListOf<String>()
            for (app in current) {
                val prev = previous[app.packageName]
                when {
                    prev == null -> newPkgs += app.packageName
                    prev.versionCode != app.versionCode || prev.lastUpdateMs != app.lastUpdateMs ->
                        updatedPkgs += app.packageName
                    else -> {
                        val digest = digests[app.packageName]
                        if (digest != null &&
                            prev.permDigest.isNotEmpty() &&
                            (digest.first != prev.permDigest ||
                                digest.second != prev.flagsDigest)
                        ) {
                            permChangedPkgs += app.packageName
                        }
                    }
                }
            }
            val removed = previous.keys.filter { it !in currentByPkg }
            return PackageDiff(
                newPackages = newPkgs.sorted(),
                updatedPackages = updatedPkgs.sorted(),
                removedPackages = removed.sorted(),
                permissionChangedPackages = permChangedPkgs.sorted(),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Battery capability cache
// ---------------------------------------------------------------------------

class CapabilityStore(
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    suspend fun get(packageName: String): Boolean? = withContext(io) {
        db.readableDatabase.query(
            "capabilities", arrayOf("battery_changeable"),
            "package_name = ?", arrayOf(packageName), null, null, null,
        ).use { cursor -> if (cursor.moveToFirst()) cursor.getInt(0) != 0 else null }
    }

    suspend fun put(packageName: String, batteryChangeable: Boolean, checkedAtMs: Long) = withContext(io) {
        val values = ContentValues().apply {
            put("package_name", packageName)
            put("battery_changeable", if (batteryChangeable) 1 else 0)
            put("checked_at_ms", checkedAtMs)
        }
        db.writableDatabase.insertWithOnConflict("capabilities", null, values, SQLiteDatabase.CONFLICT_REPLACE)
        Unit
    }

    /** Drops entries older than [maxAgeMs] (probe results decay; re-probe lazily). */
    suspend fun invalidateStale(nowMs: Long, maxAgeMs: Long) = withContext(io) {
        db.writableDatabase.delete(
            "capabilities", "checked_at_ms < ?", arrayOf((nowMs - maxAgeMs).toString()),
        )
        Unit
    }
}

// ---------------------------------------------------------------------------
// Notification daily buckets
// ---------------------------------------------------------------------------

/** One day of notification counts for one package. */
data class NotifDayCount(val day: String, val newCount: Int, val eventCount: Int)

class NotifCountStore(
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /**
     * Records one posted notification. [isNew] = first post of a distinct
     * notification key that day; re-posts of the same key count as events
     * only (feasibility §7: progress-bar apps re-post constantly).
     */
    suspend fun record(packageName: String, day: String, isNew: Boolean) = withContext(io) {
        val sq = db.writableDatabase
        sq.beginTransaction()
        try {
            val existing = sq.query(
                "notif_counts", arrayOf("new_count", "event_count"),
                "package_name = ? AND day = ?", arrayOf(packageName, day), null, null, null,
            ).use { cursor ->
                if (cursor.moveToFirst()) cursor.getInt(0) to cursor.getInt(1) else 0 to 0
            }
            val values = ContentValues().apply {
                put("package_name", packageName)
                put("day", day)
                put("new_count", existing.first + if (isNew) 1 else 0)
                put("event_count", existing.second + 1)
            }
            sq.insertWithOnConflict("notif_counts", null, values, SQLiteDatabase.CONFLICT_REPLACE)
            sq.setTransactionSuccessful()
        } finally {
            sq.endTransaction()
        }
        Unit
    }

    /** Daily buckets for [packageName] on/after [sinceDay] (`yyyy-MM-dd`). */
    suspend fun countsSince(packageName: String, sinceDay: String): List<NotifDayCount> = withContext(io) {
        val out = mutableListOf<NotifDayCount>()
        db.readableDatabase.query(
            "notif_counts", arrayOf("day", "new_count", "event_count"),
            "package_name = ? AND day >= ?", arrayOf(packageName, sinceDay), null, null, "day ASC",
        ).use { cursor ->
            while (cursor.moveToNext()) {
                out += NotifDayCount(cursor.getString(0), cursor.getInt(1), cursor.getInt(2))
            }
        }
        out
    }

    /**
     * Daily buckets for ALL packages on/after [sinceDay] in one
     * query (v2.1.4): list screens need counts for every app at
     * once — one indexed scan grouped in memory instead of one
     * query (and dispatcher hop) per package.
     */
    suspend fun countsSinceAll(
        sinceDay: String,
    ): Map<String, List<NotifDayCount>> = withContext(io) {
        val out = mutableMapOf<String, MutableList<NotifDayCount>>()
        db.readableDatabase.query(
            "notif_counts",
            arrayOf("package_name", "day", "new_count", "event_count"),
            "day >= ?", arrayOf(sinceDay), null, null, "package_name ASC, day ASC",
        ).use { cursor ->
            while (cursor.moveToNext()) {
                out.getOrPut(cursor.getString(0)) { mutableListOf() } +=
                    NotifDayCount(cursor.getString(1), cursor.getInt(2), cursor.getInt(3))
            }
        }
        out
    }

    /** Earliest day with any listener data (coverage honesty: "counted since"). */
    suspend fun earliestDay(): String? = withContext(io) {
        db.readableDatabase.query(
            "notif_counts", arrayOf("MIN(day)"), null, null, null, null, null,
        ).use { cursor -> if (cursor.moveToFirst() && !cursor.isNull(0)) cursor.getString(0) else null }
    }

    /** Deletes buckets older than [beforeDay] to bound table growth. */
    suspend fun pruneBefore(beforeDay: String) = withContext(io) {
        db.writableDatabase.delete("notif_counts", "day < ?", arrayOf(beforeDay))
        Unit
    }
}

/**
 * Cached offline verdicts, keyed by APK SHA-256 + DB pack version. A cached
 * verdict is reused only while both the APK bytes and the pack are unchanged,
 * which keeps repeat Smart Scans fast without ever serving a stale verdict
 * after a DB update. Only error-free verdicts are cached.
 */
class OfflineVerdictStore(
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    data class Entry(
        val sha256: String,
        val packVersion: String,
        val packageName: String,
        val matchesJson: String,
        val scannedAtMs: Long,
    )

    suspend fun get(sha256: String, packVersion: String): Entry? = withContext(io) {
        db.readableDatabase.query(
            "offline_verdicts",
            arrayOf("sha256", "pack_version", "package_name", "matches_json", "scanned_at_ms"),
            "sha256 = ? AND pack_version = ?",
            arrayOf(sha256.lowercase(), packVersion),
            null, null, null,
        ).use { cursor ->
            if (!cursor.moveToFirst()) return@withContext null
            Entry(
                sha256 = cursor.getString(0),
                packVersion = cursor.getString(1),
                packageName = cursor.getString(2),
                matchesJson = cursor.getString(3),
                scannedAtMs = cursor.getLong(4),
            )
        }
    }

    suspend fun put(entry: Entry) = withContext(io) {
        val values = ContentValues().apply {
            put("sha256", entry.sha256.lowercase())
            put("pack_version", entry.packVersion)
            put("package_name", entry.packageName)
            put("matches_json", entry.matchesJson)
            put("scanned_at_ms", entry.scannedAtMs)
        }
        db.writableDatabase.insertWithOnConflict(
            "offline_verdicts", null, values, SQLiteDatabase.CONFLICT_REPLACE,
        )
        Unit
    }

    /** Drops verdicts from older packs so the table stays bounded. */
    suspend fun pruneOtherPacks(currentPackVersion: String) = withContext(io) {
        db.writableDatabase.delete(
            "offline_verdicts", "pack_version != ?", arrayOf(currentPackVersion),
        )
        Unit
    }
}
