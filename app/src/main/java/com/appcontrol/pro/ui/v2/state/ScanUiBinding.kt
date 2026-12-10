package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.v2.engine.ScanCoordinator

/**
 * Scan-state binding (v2.1.2): the dashboard renders exactly what
 * [ScanCoordinator] reports — one source of truth shared by the
 * foreground-service notification, the dashboard and the report.
 * These pure functions map a coordinator [ScanCoordinator.RunState]
 * onto [DashboardUiState] scan fields; the ViewModel applies them on
 * every emission and again on resume, so returning to the app
 * mid-scan re-attaches to the live progress instead of showing idle.
 *
 * v2.1.3 (state-contradiction fix): the coordinator's Running state
 * now carries the live danger list itself, and the binding derives
 * [DashboardUiState.scanThreatsFound] from the mapped findings list
 * the threats section displays — ring count, section count and
 * section rows are the same list, so they cannot disagree. A scan
 * that stops mid-run binds to [ScanPhase.PARTIAL] with its partial
 * findings still visible ("results so far") instead of falling
 * back to the previous report's "you are protected".
 */

/**
 * Applies [runState] to the scan fields of this state.
 *
 * [liveFindings] is the ViewModel's mapping of the run state's
 * domain dangers (Running.liveDangers / Failed.partialDangers)
 * into UI findings, or null when the mapping is unchanged since
 * the last emission (progress-only update) — the current
 * [DashboardUiState.liveDangers] are kept then. A Running state
 * for a new run id always starts from an empty live list.
 *
 * - Running → SCANNING with live counts/current app and the live
 *   findings; the previous score stays visible under the progress
 *   ring, but the threats section shows this scan's findings.
 * - Done → DONE with the report score; live findings clear (the
 *   ViewModel additionally maps the report's dangers via
 *   applyReport, which becomes the displayed list).
 * - Failed → PARTIAL when the run stopped with partial results
 *   (cancelled, or findings/apps already checked): partial
 *   findings stay visible with the checked/total counts. A
 *   failure before any checking (start failed) → FAILED and the
 *   last completed report remains the displayed truth. Either
 *   way [failureLabel] carries the localized reason and the
 *   button becomes Retry.
 * - Idle → unchanged (never-scanned shows "—"; a loaded report keeps
 *   its DONE state from applyReport).
 */
fun DashboardUiState.withScanRunState(
    runState: ScanCoordinator.RunState,
    failureLabel: (ScanCoordinator.FailureKind) -> String,
    liveFindings: List<DangerFinding>? = null,
): DashboardUiState = when (runState) {
    is ScanCoordinator.RunState.Running -> {
        val sameRun = scanPhase == ScanPhase.SCANNING && runState.runId == scanRunId
        val live = liveFindings ?: if (sameRun) liveDangers else emptyList()
        copy(
            scanPhase = ScanPhase.SCANNING,
            scanRunId = runState.runId,
            scanProgressLabel = runState.progressLabel,
            scanCheckedCount = runState.checkedCount,
            scanTotalCount = runState.totalCount,
            scanCurrentApp = runState.currentAppLabel,
            liveDangers = live,
            // One source: the count IS the displayed list's size.
            scanThreatsFound = live.size,
            scanUpToDate = false,
            scanResumed = runState.resumed,
        )
    }
    is ScanCoordinator.RunState.Done -> copy(
        score = runState.report.score,
        scanPhase = ScanPhase.DONE,
        scanRunId = runState.runId,
        scanProgressLabel = null,
        scanCheckedCount = runState.report.appsScanned,
        scanTotalCount = 0,
        scanCurrentApp = null,
        liveDangers = emptyList(),
        scanThreatsFound = 0,
        scanUpToDate = runState.upToDate,
        scanResumed = false,
        lastScanAppsChecked = runState.report.appsScanned,
    )
    is ScanCoordinator.RunState.Failed -> {
        val partial = isPartialFailure(runState)
        val live = if (partial) {
            liveFindings ?: if (runState.runId == scanRunId) liveDangers else emptyList()
        } else {
            emptyList()
        }
        copy(
            scanPhase = if (partial) ScanPhase.PARTIAL else ScanPhase.FAILED,
            scanRunId = runState.runId,
            scanProgressLabel = failureLabel(runState.kind),
            scanCheckedCount = runState.partialAppsChecked,
            scanTotalCount = runState.partialTotalApps,
            scanCurrentApp = null,
            liveDangers = live,
            scanThreatsFound = live.size,
        )
    }
    ScanCoordinator.RunState.Idle -> this
}

/**
 * Tap-frame scan start (v2.1.4 seam #2): the accepted run shows
 * SCANNING immediately, before the coordinator collector delivers
 * its first Running emission. Mirrors the Running binding for a
 * fresh run (empty live list, zero counts); the collector binds
 * real progress and findings behind it. Used when the accepted
 * run is queued behind a cancelling scan and has no coordinator
 * state yet — the UI must still answer the tap in the same frame.
 */
fun DashboardUiState.withScanStarted(runId: Long): DashboardUiState = copy(
    scanPhase = ScanPhase.SCANNING,
    scanRunId = runId,
    scanProgressLabel = null,
    scanCheckedCount = 0,
    scanTotalCount = 0,
    scanCurrentApp = null,
    liveDangers = emptyList(),
    scanThreatsFound = 0,
    scanUpToDate = false,
)

/**
 * True when a failed run stopped with results worth showing as
 * partial: it was cancelled, or it had already produced findings
 * or checked apps before failing. A start failure (nothing ran)
 * is not partial — the previous report stays the truth.
 */
fun isPartialFailure(runState: ScanCoordinator.RunState.Failed): Boolean =
    runState.kind == ScanCoordinator.FailureKind.CANCELLED ||
        runState.partialDangers.isNotEmpty() ||
        runState.partialAppsChecked > 0

/** What the threats section renders for a given dashboard state. */
enum class ThreatsSectionMode {
    /** Scanning, findings so far: live list + "found so far" header. */
    SCANNING_FINDINGS,

    /** Scanning, nothing yet: "no threats found yet" — never protected. */
    SCANNING_NONE_YET,

    /** Scan stopped: partial findings listed as "results so far". */
    PARTIAL_FINDINGS,

    /** Scan stopped with no findings in the apps checked so far. */
    PARTIAL_NONE,

    /** A completed report with active threats: the final list. */
    ACTIVE,

    /** A completed scan found nothing: "you are protected" (only here). */
    PROTECTED,

    /** No scan has ever completed: prompt to run one, no protection claim. */
    NEVER_SCANNED,
}

/**
 * Threats-section mode from dashboard state (v2.1.3). The
 * "you are protected" line ([ThreatsSectionMode.PROTECTED]) is
 * reachable ONLY from a completed scan with zero findings — while
 * a scan runs, after it stops with partial results, or before
 * any scan completes, the section states exactly what is known
 * so far instead.
 */
fun threatsSectionMode(state: DashboardUiState): ThreatsSectionMode =
    when (state.scanPhase) {
        ScanPhase.SCANNING ->
            if (state.liveDangers.isEmpty()) {
                ThreatsSectionMode.SCANNING_NONE_YET
            } else {
                ThreatsSectionMode.SCANNING_FINDINGS
            }
        ScanPhase.PARTIAL ->
            if (state.liveDangers.isEmpty()) {
                ThreatsSectionMode.PARTIAL_NONE
            } else {
                ThreatsSectionMode.PARTIAL_FINDINGS
            }
        ScanPhase.DONE, ScanPhase.FAILED -> when {
            state.dangers.isNotEmpty() -> ThreatsSectionMode.ACTIVE
            state.score != null -> ThreatsSectionMode.PROTECTED
            else -> ThreatsSectionMode.NEVER_SCANNED
        }
        ScanPhase.NEVER_SCANNED ->
            if (state.dangers.isNotEmpty()) {
                ThreatsSectionMode.ACTIVE
            } else {
                ThreatsSectionMode.NEVER_SCANNED
            }
    }

/**
 * The threats count every surface shows (ring area, section
 * header, notification): the size of the one displayed list.
 */
fun displayedThreatCount(state: DashboardUiState): Int = state.displayedDangers.size

/** What the score ring renders for a given dashboard state. */
enum class ScoreRingMode {
    /** Never scanned: quiet track + "—" + tap hint. */
    NEVER_SCANNED,

    /** Scanning, totals not known yet: rotating shimmer. */
    SCANNING_INDETERMINATE,

    /** Scanning with per-app counts: determinate progress arc. */
    SCANNING_PROGRESS,

    /** A score exists: score arc + number. */
    SCORE,
}

/**
 * Ring mode from dashboard state: "—" appears ONLY when no scan has
 * ever completed and none is running.
 */
fun scoreRingMode(state: DashboardUiState): ScoreRingMode = when {
    state.scanPhase == ScanPhase.SCANNING ->
        if (state.scanTotalCount > 0) {
            ScoreRingMode.SCANNING_PROGRESS
        } else {
            ScoreRingMode.SCANNING_INDETERMINATE
        }
    state.score != null -> ScoreRingMode.SCORE
    else -> ScoreRingMode.NEVER_SCANNED
}

/** Determinate scan progress 0–1, or null while totals are unknown. */
fun scanProgressFraction(state: DashboardUiState): Float? =
    if (state.scanPhase == ScanPhase.SCANNING && state.scanTotalCount > 0) {
        (state.scanCheckedCount.toFloat() / state.scanTotalCount.toFloat())
            .coerceIn(0f, 1f)
    } else {
        null
    }
