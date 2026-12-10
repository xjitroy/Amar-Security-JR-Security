package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerFinding

/**
 * Threat-card states (v2.1.4, Jit 10:14 quality standard):
 * every card on the dashboard is in exactly one of these
 * states, derived explicitly — never inferred ad hoc in the
 * composable. Renders and transitions are defined per state.
 *
 * States and transitions:
 *
 *  - [LIVE_FOUND]: the finding streamed in during a running
 *    scan (live list). Renders as the compact card with the
 *    entrance animation; actions already work. When the scan
 *    finishes, the final report re-maps the finding and the
 *    card becomes [ACTIVE] (or disappears if the completed
 *    policies suppress it). Resolving a live card (action
 *    success / mark-as-non-threat) dismisses it for the rest
 *    of the run.
 *  - [ACTIVE]: a listed danger from the latest completed
 *    scan. The normal card: plain WHY, short points, suggested
 *    verified action + mark-as-non-threat.
 *  - [MITIGATED]: containment is verified active (background
 *    data / network off, firewall block) but the underlying
 *    access remains (Worker E's mitigated state). The card
 *    stays listed with the mitigated status line and halved
 *    points; it is never presented as resolved. If the access
 *    itself is later removed, the finding resolves; if the
 *    containment is turned back on, the next scan returns it
 *    to [ACTIVE] with full points.
 *  - Resolved (not a rendered state): the access is gone
 *    (permission removed, special access off, app disabled or
 *    uninstalled, destination blocked). The card leaves the
 *    list immediately and its points restore; history records
 *    the outcome. A later scan re-lists it only if the threat
 *    genuinely returns.
 *  - Marked non-threat (not a rendered state): the card
 *    leaves the list for the Non-threats screen, bound to the
 *    app's exact detection hash. An app update or a new threat
 *    on the same app re-flags it as [ACTIVE].
 *  - Safe-listed info (not a card): a permission finding on a
 *    safe-listed app (Worker J) renders only as an info note
 *    with the Safe list badge — no danger card, no deduction,
 *    no action prompt. Malware on a safe-listed app renders
 *    as a normal red [ACTIVE] card. Removing the app from the
 *    safe list returns the finding to [ACTIVE] on the next
 *    scan.
 */
enum class ThreatCardState {
    LIVE_FOUND,
    ACTIVE,
    MITIGATED,
}

/** Derives the card state for [finding] (single source of truth). */
fun threatCardState(finding: DangerFinding): ThreatCardState = when {
    finding.mitigated -> ThreatCardState.MITIGATED
    finding.liveFound -> ThreatCardState.LIVE_FOUND
    else -> ThreatCardState.ACTIVE
}
