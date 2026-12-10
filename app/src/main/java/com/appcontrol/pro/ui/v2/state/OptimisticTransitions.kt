package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.engine.DangerHistoryLogic
import com.appcontrol.pro.v2.engine.NonThreatLogic
import com.appcontrol.pro.v2.engine.NonThreatMark
import com.appcontrol.pro.v2.engine.ScoreEngine
import com.appcontrol.pro.v2.engine.ScoreFixability

/**
 * Instant-interaction state transitions (v2.1.4, latency fix).
 *
 * Every function here is pure and synchronous: the ViewModel
 * applies one inside the tap handler, so the threat card, the
 * score and the Non-threats list change in the same frame as the
 * tap. Persistence (APK hash, stores, report merger) runs
 * afterwards in the background; if it fails, the ViewModel
 * reconciles with the `…Reconciled` transitions plus a reload
 * from persisted truth — the UI never silently diverges from
 * what is stored.
 *
 * Score points are refreshed from the domain danger sets the
 * caller supplies (remaining report dangers / remaining live
 * dangers), reusing existing [DangerFinding] instances whose
 * points did not change so Compose can skip their rows.
 */

/**
 * Copies [scorePoints]/fixability from [dangers] onto these
 * findings. Findings whose values are unchanged keep their
 * instance; when nothing changed the same list instance is
 * returned. Findings with no matching danger are kept as-is.
 */
fun List<DangerFinding>.withRefreshedScorePoints(
    dangers: List<Danger>,
    shizukuChangeable: Boolean,
): List<DangerFinding> {
    if (isEmpty()) return this
    if (dangers.isEmpty()) {
        // No dangers left: every finding's points are stale, but
        // callers filter resolved findings out before refreshing,
        // so an empty danger set with findings present means the
        // findings belong to a set we cannot rescore — keep them.
        return this
    }
    val snapshot = ScoreEngine.snapshot(dangers, shizukuChangeable)
    val dangersById = dangers.associateBy { it.id }
    var changed = false
    val refreshed = map { finding ->
        val danger = dangersById[finding.id] ?: return@map finding
        val points = snapshot.marginals[finding.id] ?: 0
        val fixability = ScoreFixability.fixabilityOf(danger, shizukuChangeable)
        if (finding.scorePoints == points &&
            finding.fixable == fixability.fixable &&
            finding.unfixableReason == fixability.reason
        ) {
            finding
        } else {
            changed = true
            finding.copy(
                scorePoints = points,
                fixable = fixability.fixable,
                unfixableReason = fixability.reason,
            )
        }
    }
    return if (changed) refreshed else this
}

/**
 * Removes [resolvedIds] from the threats lists and restores
 * their score points immediately (mark-as-non-threat, verified
 * fix). [remainingReportDangers] is the report's danger set
 * after removal (null before the first report — the score is
 * not invented then); [remainingLiveDangers] is the running
 * scan's live set after removal. The detail sheet closes when
 * its finding resolved; the acting spinner clears.
 */
fun DashboardUiState.withThreatsResolved(
    resolvedIds: Set<String>,
    remainingReportDangers: List<Danger>?,
    remainingLiveDangers: List<Danger>,
    shizukuChangeable: Boolean,
): DashboardUiState {
    if (resolvedIds.isEmpty()) return this
    val newDangers = dangers
        .filterNot { it.id in resolvedIds }
        .withRefreshedScorePoints(
            remainingReportDangers ?: emptyList(),
            shizukuChangeable,
        )
    val newLive = liveDangers
        .filterNot { it.id in resolvedIds }
        .withRefreshedScorePoints(remainingLiveDangers, shizukuChangeable)
    val snapshot = remainingReportDangers?.let {
        ScoreEngine.snapshot(it, shizukuChangeable)
    }
    val scanning = scanPhase == ScanPhase.SCANNING || scanPhase == ScanPhase.PARTIAL
    return copy(
        dangers = newDangers,
        liveDangers = newLive,
        scanThreatsFound = if (scanning) newLive.size else scanThreatsFound,
        score = snapshot?.breakdown?.score ?: score,
        scoreBreakdown = snapshot?.breakdown ?: scoreBreakdown,
        scorePath = snapshot?.path ?: scorePath,
        selectedDanger = selectedDanger?.takeIf { it.id !in resolvedIds },
        highlightedDangerId = highlightedDangerId?.takeIf { it !in resolvedIds },
        actingDangerId = actingDangerId?.takeIf { it !in resolvedIds },
    )
}

/**
 * Puts a resolved finding back (background save failed): the
 * card reappears in the displayed list and score points
 * recompute from the supplied domain sets, which the caller
 * re-derives from persisted truth. Display grouping sorts by
 * severity/app, so append order is not user-visible.
 */
fun DashboardUiState.withFindingRestored(
    finding: DangerFinding,
    reportDangers: List<Danger>?,
    liveDangers: List<Danger>,
    shizukuChangeable: Boolean,
): DashboardUiState {
    val scanning = scanPhase == ScanPhase.SCANNING || scanPhase == ScanPhase.PARTIAL
    val newDangers = if (scanning || dangers.any { it.id == finding.id }) {
        dangers
    } else {
        (dangers + finding).withRefreshedScorePoints(
            reportDangers ?: emptyList(),
            shizukuChangeable,
        )
    }
    val newLive = if (!scanning || this.liveDangers.any { it.id == finding.id }) {
        this.liveDangers
    } else {
        (this.liveDangers + finding).withRefreshedScorePoints(
            liveDangers,
            shizukuChangeable,
        )
    }
    val snapshot = reportDangers?.let { ScoreEngine.snapshot(it, shizukuChangeable) }
    return copy(
        dangers = newDangers,
        liveDangers = newLive,
        scanThreatsFound = if (scanning) newLive.size else scanThreatsFound,
        score = snapshot?.breakdown?.score ?: score,
        scoreBreakdown = snapshot?.breakdown ?: scoreBreakdown,
        scorePath = snapshot?.path ?: scorePath,
    )
}

/** Optimistic non-threat mark: list + history outcome, same frame. */
fun DashboardUiState.withOptimisticMark(
    mark: NonThreatMark,
    nowMs: Long,
): DashboardUiState = copy(
    nonThreats = NonThreatLogic.addMark(nonThreats, mark),
    threatHistory = DangerHistoryLogic.nonThreat(
        threatHistory,
        listOf(mark.detectionId),
        nowMs,
    ),
    dashboardActionError = null,
    nonThreatActionError = null,
)

/** Replaces an optimistic mark with its persisted form (hash filled in). */
fun DashboardUiState.withPersistedMark(mark: NonThreatMark): DashboardUiState = copy(
    nonThreats = NonThreatLogic.addMark(nonThreats, mark),
)

/**
 * Mark save failed: the optimistic mark and history outcome are
 * rolled back and [error] explains why. The caller restores the
 * threat card itself via [withFindingRestored] / a store reload.
 */
fun DashboardUiState.withMarkReconciled(
    mark: NonThreatMark,
    nowMs: Long,
    error: String,
): DashboardUiState = copy(
    nonThreats = NonThreatLogic.removeMark(
        nonThreats,
        mark.packageName,
        mark.detectionId,
    ),
    threatHistory = DangerHistoryLogic.reactivate(
        threatHistory,
        listOf(mark.detectionId),
        nowMs,
    ),
    dashboardActionError = error,
)

/** Optimistic unmark: the mark leaves the list in the tap frame. */
fun DashboardUiState.withOptimisticUnmark(
    mark: NonThreatMark,
    nowMs: Long,
): DashboardUiState = copy(
    nonThreats = NonThreatLogic.removeMark(
        nonThreats,
        mark.packageName,
        mark.detectionId,
    ),
    threatHistory = DangerHistoryLogic.reactivate(
        threatHistory,
        listOf(mark.detectionId),
        nowMs,
    ),
    nonThreatActionError = null,
)

/** Unmark save failed: the mark is restored and [error] explains why. */
fun DashboardUiState.withUnmarkReconciled(
    mark: NonThreatMark,
    nowMs: Long,
    error: String,
): DashboardUiState = copy(
    nonThreats = NonThreatLogic.addMark(nonThreats, mark),
    threatHistory = DangerHistoryLogic.nonThreat(
        threatHistory,
        listOf(mark.detectionId),
        nowMs,
    ),
    nonThreatActionError = error,
)

/** In-memory history outcome for a verified fix (store write follows). */
fun DashboardUiState.withHistorySolved(
    dangerIds: Collection<String>,
    nowMs: Long,
): DashboardUiState = copy(
    threatHistory = DangerHistoryLogic.solve(threatHistory, dangerIds, nowMs),
)

/**
 * In-memory history outcome for an allow-decision (store
 * write follows): the record becomes ALLOWED, not SOLVED —
 * History must say the user allowed the risky connection.
 */
fun DashboardUiState.withHistoryAllowed(
    dangerIds: Collection<String>,
    nowMs: Long,
): DashboardUiState = copy(
    threatHistory = DangerHistoryLogic.allow(threatHistory, dangerIds, nowMs),
)

/**
 * In-memory history outcome for revoking an allow-decision
 * (store write follows): ALLOWED returns to ACTIVE.
 */
fun DashboardUiState.withHistoryReactivated(
    dangerIds: Collection<String>,
    nowMs: Long,
): DashboardUiState = copy(
    threatHistory = DangerHistoryLogic.reactivate(threatHistory, dangerIds, nowMs),
)

/** In-memory history outcome for "Ignore this app" (store write follows). */
fun DashboardUiState.withHistoryIgnored(
    packageName: String,
    nowMs: Long,
): DashboardUiState = copy(
    threatHistory = DangerHistoryLogic.ignore(threatHistory, packageName, nowMs),
)
