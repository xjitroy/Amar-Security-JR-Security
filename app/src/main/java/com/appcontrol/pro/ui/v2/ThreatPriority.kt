package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.Severity
import com.appcontrol.pro.v2.engine.ThreatCategory

/**
 * Dashboard threat priority + cap (v2.1.4, Jit 10:50 IST):
 * the dashboard shows only the top [DASHBOARD_CAP]
 * pending-action threats — malware first, then highest score
 * impact — with a truthful "Showing X of Y" line and a
 * "View all" route to the full list. Nothing is hidden from
 * reach; the full list renders the same compact cards.
 *
 * Order: MALWARE before WARNING; within a category, higher
 * score points first, then higher severity, then app name
 * (stable, deterministic). Live-streamed findings order by
 * the same rule, so the cap never hides a fresh malware box
 * behind older warnings.
 */
object ThreatPriority {

    /** Threats shown on the dashboard before "View all". */
    const val DASHBOARD_CAP = 4

    private fun severityRank(severity: Severity): Int = when (severity) {
        Severity.CRITICAL -> 3
        Severity.HIGH -> 2
        Severity.MEDIUM -> 1
        Severity.LOW -> 0
    }

    /** All findings in dashboard priority order. */
    fun ordered(findings: List<DangerFinding>): List<DangerFinding> =
        findings.sortedWith(
            compareBy<DangerFinding> {
                if (it.category == ThreatCategory.MALWARE) 0 else 1
            }.thenByDescending { it.scorePoints }
                .thenByDescending { severityRank(it.severity) }
                .thenBy { it.appName.lowercase() }
                .thenBy { it.id },
        )

    /** The capped dashboard slice (top [cap] by priority). */
    fun capped(
        findings: List<DangerFinding>,
        cap: Int = DASHBOARD_CAP,
    ): List<DangerFinding> = ordered(findings).take(cap)

    /** True when the full list holds more than the dashboard shows. */
    fun hasMore(findings: List<DangerFinding>, cap: Int = DASHBOARD_CAP): Boolean =
        findings.size > cap

    /**
     * Capped findings grouped for rendering: category order
     * MALWARE then WARNING, each group in priority order.
     * Group counts in headers stay the FULL category counts
     * (truthful); the showing line carries shown/total.
     */
    fun cappedGroups(
        findings: List<DangerFinding>,
        cap: Int = DASHBOARD_CAP,
    ): List<Pair<ThreatCategory, List<DangerFinding>>> =
        capped(findings, cap)
            .groupBy { it.category }
            .entries
            .sortedBy { if (it.key == ThreatCategory.MALWARE) 0 else 1 }
            .map { it.key to it.value }
}
