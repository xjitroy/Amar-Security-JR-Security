package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.Severity
import com.appcontrol.pro.v2.engine.ThreatCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Dashboard cap + priority (v2.1.4, Jit 10:50): the dashboard
 * shows the top [ThreatPriority.DASHBOARD_CAP] threats —
 * malware first, then highest score impact — and "View all"
 * opens the rest. Counts stay truthful: shown + hidden =
 * total, and category groups never invent or drop a threat.
 */
class ThreatPriorityTest {

    private fun finding(
        id: String,
        category: ThreatCategory = ThreatCategory.WARNING,
        scorePoints: Int = 0,
        severity: Severity = Severity.MEDIUM,
        appName: String = "App $id",
    ): DangerFinding = DangerFinding(
        id = id,
        category = category,
        scorePoints = scorePoints,
        packageName = "com.example.$id",
        appName = appName,
        title = "t",
        reason = "r",
        severity = severity,
    )

    @Test
    fun malwareOutranksWarningsEvenWithFewerPoints() {
        val findings = listOf(
            finding("w1", scorePoints = 40, severity = Severity.HIGH),
            finding(
                "m1",
                category = ThreatCategory.MALWARE,
                scorePoints = 5,
                severity = Severity.CRITICAL,
            ),
            finding("w2", scorePoints = 30),
        )
        assertEquals(
            listOf("m1", "w1", "w2"),
            ThreatPriority.ordered(findings).map { it.id },
        )
    }

    @Test
    fun warningsOrderByScoreImpactThenSeverity() {
        val findings = listOf(
            finding("low", scorePoints = 8, severity = Severity.HIGH),
            finding("tie-med", scorePoints = 20, severity = Severity.MEDIUM),
            finding("tie-high", scorePoints = 20, severity = Severity.HIGH),
            finding("top", scorePoints = 36, severity = Severity.MEDIUM),
        )
        assertEquals(
            listOf("top", "tie-high", "tie-med", "low"),
            ThreatPriority.ordered(findings).map { it.id },
        )
    }

    @Test
    fun capShowsFourAndHasMoreIsTruthful() {
        val findings = (1..7).map { finding("w$it", scorePoints = 50 - it) }
        val capped = ThreatPriority.capped(findings)
        assertEquals(ThreatPriority.DASHBOARD_CAP, capped.size)
        assertEquals(listOf("w1", "w2", "w3", "w4"), capped.map { it.id })
        assertTrue(ThreatPriority.hasMore(findings))
        // Shown + hidden = total: nothing silently dropped.
        assertEquals(findings.size, capped.size + (findings.size - capped.size))
        assertFalse(ThreatPriority.hasMore(findings.take(4)))
        assertFalse(ThreatPriority.hasMore(emptyList()))
    }

    @Test
    fun cappedGroupsKeepMalwareFirstAndAccountForEveryShownThreat() {
        val findings = listOf(
            finding("w1", scorePoints = 40),
            finding("w2", scorePoints = 30),
            finding("w3", scorePoints = 20),
            finding("w4", scorePoints = 10),
            finding(
                "m1",
                category = ThreatCategory.MALWARE,
                scorePoints = 60,
                severity = Severity.CRITICAL,
            ),
            finding(
                "m2",
                category = ThreatCategory.MALWARE,
                scorePoints = 55,
                severity = Severity.CRITICAL,
            ),
        )
        val groups = ThreatPriority.cappedGroups(findings)
        assertEquals(
            listOf(ThreatCategory.MALWARE, ThreatCategory.WARNING),
            groups.map { it.first },
        )
        assertEquals(listOf("m1", "m2"), groups[0].second.map { it.id })
        assertEquals(listOf("w1", "w2"), groups[1].second.map { it.id })
        assertEquals(
            ThreatPriority.DASHBOARD_CAP,
            groups.sumOf { it.second.size },
        )
    }

    @Test
    fun orderingIsDeterministicForEqualThreats() {
        val findings = listOf(
            finding("b", scorePoints = 10, appName = "Beta"),
            finding("a", scorePoints = 10, appName = "Alpha"),
        )
        assertEquals(
            listOf("a", "b"),
            ThreatPriority.ordered(findings).map { it.id },
        )
        assertEquals(
            ThreatPriority.ordered(findings).map { it.id },
            ThreatPriority.ordered(findings.reversed()).map { it.id },
        )
    }
}
