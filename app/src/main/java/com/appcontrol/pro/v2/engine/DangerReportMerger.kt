package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.ScanReport

/**
 * Merges background-detection dangers into the persisted latest
 * [ScanReport] so the dashboard (and the notification deep link) can
 * resolve them before the next full scan. Background paths that produce
 * dangers outside a full scan — install checks,
 * behavior-worker analysis, live-traffic matches — merge here.
 *
 * Callers must hold [ScanGate] so merges never race a running scan's
 * report save. Merges are read-modify-write on the latest report; score
 * is recomputed with [ScoreEngine]. When no report exists yet, a minimal
 * report is created carrying an honest "partial background check" note.
 */
object DangerReportMerger {

    /** Replaces all dangers of [packageName] with [dangers] (install-check result). */
    suspend fun replacePackage(
        db: V2Db,
        packageName: String,
        dangers: List<Danger>,
        safeListed: Set<String> = emptySet(),
    ) {
        // Install check fully checked this one package.
        merge(db, safeListed, appsChecked = 1) { existing ->
            existing.filterNot { it.app?.packageName == packageName } + dangers
        }
    }

    /** Replaces [kinds] dangers of [packageName] (e.g. live-traffic match). */
    suspend fun mergeKindsForPackage(
        db: V2Db,
        packageName: String,
        kinds: Set<DangerKind>,
        dangers: List<Danger>,
        safeListed: Set<String> = emptySet(),
    ) {
        merge(db, safeListed, appsChecked = 1) { existing ->
            existing.filterNot { it.app?.packageName == packageName && it.kind in kinds } + dangers
        }
    }

    /** Replaces all dangers of [kinds] device-wide (behavior-worker analysis scope). */
    suspend fun replaceKinds(
        db: V2Db,
        kinds: Set<DangerKind>,
        dangers: List<Danger>,
        safeListed: Set<String> = emptySet(),
        appsChecked: Int = 0,
    ) {
        merge(db, safeListed, appsChecked = appsChecked) { existing ->
            existing.filterNot { it.kind in kinds } + dangers
        }
    }

    /** Removes dangers by id (e.g. VPN country corrected). */
    suspend fun removeIds(db: V2Db, ids: Set<String>) {
        if (ids.isEmpty()) return
        merge(db) { existing -> existing.filterNot { it.id in ids } }
    }

    /** Adds/replaces dangers by id without dropping anything else. */
    suspend fun upsert(
        db: V2Db,
        dangers: List<Danger>,
        safeListed: Set<String> = emptySet(),
    ) {
        if (dangers.isEmpty()) return
        merge(
            db, safeListed,
            appsChecked = dangers.mapNotNull { it.app?.packageName }.distinct().size,
        ) { existing ->
            val newIds = dangers.map { it.id }.toSet()
            existing.filterNot { it.id in newIds } + dangers
        }
    }

    /**
     * Replaces info notes of [sourceKinds] (v2.1.2 trusted-apps
     * rule): the behavior worker refreshes trusted-app behavior
     * notes without touching scan-produced ones. Info notes
     * never affect the score, so dangers/score stay untouched.
     */
    suspend fun replaceInfoNotes(
        db: V2Db,
        sourceKinds: Set<DangerKind>,
        notes: List<com.appcontrol.pro.v2.domain.InfoNote>,
    ) {
        runCatching {
            val latest = db.latestScanReport() ?: return
            val merged = latest.infoNotes.filterNot { it.sourceKind in sourceKinds } + notes
            db.scanStore.saveReport(
                latest.copy(
                    infoNotes = merged.sortedWith(
                        compareBy({ it.appLabel }, { it.title }),
                    ),
                    scannedAtMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    private suspend fun merge(
        db: V2Db,
        safeListed: Set<String> = emptySet(),
        appsChecked: Int = 0,
        transform: (List<Danger>) -> List<Danger>,
    ) {
        runCatching {
            val latest = db.latestScanReport()
            val transformed = SmartScanEngine.dedupeDangers(transform(latest?.dangers.orEmpty()))
            // Safe List (v2.1.4, Worker J): permission findings on
            // safe-listed apps become info records here too, so a
            // background merge can never resurrect a deduction the
            // scan policy removed. Malware stays absolute.
            val safeOutcome = if (safeListed.isEmpty()) {
                null
            } else {
                SafeListPolicy.apply(transformed) { it in safeListed }
            }
            val merged = (safeOutcome?.dangers ?: transformed)
                .sortedWith(
                    compareBy<Danger>({ it.severity.ordinal }, { it.app?.label ?: "" }, { it.kind.ordinal }),
                )
            val mergedNotes = if (safeOutcome == null) {
                latest?.infoNotes.orEmpty()
            } else {
                val newIds = safeOutcome.infoNotes.map { it.id }.toSet()
                (latest?.infoNotes.orEmpty().filterNot { it.id in newIds } +
                    safeOutcome.infoNotes)
                    .sortedWith(compareBy({ it.appLabel }, { it.title }))
            }
            val nowMs = System.currentTimeMillis()
            val report = if (latest != null) {
                latest.copy(
                    dangers = merged,
                    score = ScoreEngine.score(merged),
                    infoNotes = mergedNotes,
                    scannedAtMs = nowMs,
                )
            } else {
                ScanReport(
                    score = ScoreEngine.score(merged),
                    dangers = merged,
                    // Honest partial count: apps this background
                    // path actually checked (never the danger
                    // packages alone — Jit, 9 Dec 2026).
                    appsScanned = maxOf(
                        appsChecked,
                        merged.mapNotNull { it.app?.packageName }.distinct().size,
                    ),
                    scannedAtMs = nowMs,
                    trackingUsed = false,
                    notes = listOf(
                        "Partial background check — run a Smart Scan for a full device report.",
                    ),
                    infoNotes = mergedNotes,
                )
            }
            db.scanStore.saveReport(report)
        }
    }
}
