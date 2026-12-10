package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.privileged.ShizukuStatus

/**
 * UI-side Shizuku stability plumbing (v2.1.4 Worker L).
 *
 * Tier stability at the ViewModel edge lives in
 * `stableDirectControl` (BulkViewModel.kt, Worker F): a
 * Connecting episode never flips the control path. This file
 * holds the row-level twin: resolved row states survive
 * transient read failures and reconnects, so Allowed can never
 * flip to Unknown while Shizuku binds.
 */

/**
 * Row-state stability (v2.1.4 Worker L): a fresh UNKNOWN read
 * never overwrites a previously resolved state. A wholesale
 * privileged-read failure during a reload (netpolicy read null,
 * per-app read failed) keeps the last truthful row state
 * instead of flipping the whole list to Unknown; a fresh known
 * state always wins.
 */
fun resolveStableBulkState(fresh: BulkAppState, previous: BulkAppState?): BulkAppState =
    if (fresh == BulkAppState.UNKNOWN &&
        previous != null && previous != BulkAppState.UNKNOWN
    ) {
        previous
    } else {
        fresh
    }

/**
 * Merges a fresh bulk item with its previous incarnation: when
 * the fresh state is UNKNOWN but the previous was resolved, the
 * previous (state, detail, reason) triple is kept whole so the
 * row never shows a resolved chip over an "unknown" caption or
 * vice versa. Selection is the caller's concern and is left
 * untouched here.
 */
fun stableBulkItem(fresh: BulkAppItem, previous: BulkAppItem?): BulkAppItem {
    val resolved = resolveStableBulkState(fresh.state, previous?.state)
    if (resolved == fresh.state || previous == null) return fresh
    return fresh.copy(
        state = resolved,
        detailLabel = previous.detailLabel,
        // Badge + detail are one provenance pair (the detail
        // states the badge's averaging window): keep them
        // together so a merged row never pairs a fresh badge
        // with a stale window label.
        metricBadgeLabel = previous.metricBadgeLabel,
        metricBadgeDesc = previous.metricBadgeDesc,
    )
}

/**
 * Battery twin of [resolveStableBulkState]: a fresh unreadable
 * mode keeps the previously read mode (the circle stays where
 * Android last truthfully reported it) instead of blanking.
 */
fun resolveStableBatteryMode(
    freshMode: BatteryMode,
    freshKnown: Boolean,
    previousMode: BatteryMode?,
    previousKnown: Boolean,
): Pair<BatteryMode, Boolean> =
    if (!freshKnown && previousKnown && previousMode != null) {
        previousMode to true
    } else {
        freshMode to freshKnown
    }

/** Merges a fresh battery item with its previous incarnation. */
fun stableBatteryItem(fresh: BatteryAppItem, previous: BatteryAppItem?): BatteryAppItem {
    if (previous == null) return fresh
    val (mode, known) = resolveStableBatteryMode(
        freshMode = fresh.mode,
        freshKnown = fresh.modeKnown,
        previousMode = previous.mode,
        previousKnown = previous.modeKnown,
    )
    if (known == fresh.modeKnown && mode == fresh.mode) return fresh
    return fresh.copy(
        mode = mode,
        modeKnown = known,
        bucketInfo = previous.bucketInfo,
        stateReasonLabel = previous.stateReasonLabel,
    )
}
