package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.ScoreEngine
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * O(n) score computation equivalence (v2.1.4, Worker F).
 *
 * marginalDeductions used to re-score the whole set per danger
 * (O(n²) with a filtered-list allocation each); it now derives
 * each leave-one-out value from (malwareCount, warningRaw)
 * aggregates. These tests pin the new arithmetic to the
 * brute-force definition — deduction(set) − deduction(set
 * without that id) — across caps, duplicate ids and mixed
 * categories, and pin snapshot() to the three separate calls it
 * replaces.
 */
class ScoreEngineSnapshotTest {

    private fun warning(id: String, severity: DangerSeverity): Danger = Danger(
        id = id,
        app = null,
        kind = DangerKind.DEVICE_POSTURE,
        severity = severity,
        title = "t",
        reason = "r",
        evidence = "e",
        action = null,
    )

    private fun malware(id: String): Danger = Danger(
        id = id,
        app = AppRef("com.example.bad", "Bad", 10123, false, 1, null, 0, 0, true),
        kind = DangerKind.OFFLINE_MALWARE,
        severity = DangerSeverity.CRITICAL,
        title = "t",
        reason = "r",
        evidence = "e",
        action = null,
    )

    /** The pre-v2.1.4 definition, kept here as the oracle. */
    private fun bruteForceMarginals(dangers: List<Danger>): Map<String, Int> {
        val total = ScoreEngine.deduction(dangers)
        return dangers.map { it.id }.distinct().associateWith { id ->
            total - ScoreEngine.deduction(dangers.filterNot { it.id == id })
        }
    }

    private fun assertMarginalsMatch(dangers: List<Danger>) {
        assertEquals(bruteForceMarginals(dangers), ScoreEngine.marginalDeductions(dangers))
    }

    @Test
    fun marginalsMatchBruteForceOnMixedSets() {
        assertMarginalsMatch(emptyList())
        assertMarginalsMatch(listOf(warning("a", DangerSeverity.CRITICAL)))
        assertMarginalsMatch(
            listOf(
                warning("a", DangerSeverity.CRITICAL),
                warning("b", DangerSeverity.HIGH),
                warning("c", DangerSeverity.MEDIUM),
                warning("d", DangerSeverity.LOW),
            ),
        )
        assertMarginalsMatch(
            listOf(
                malware("m1"),
                malware("m2"),
                warning("a", DangerSeverity.CRITICAL),
                warning("b", DangerSeverity.LOW),
            ),
        )
    }

    @Test
    fun marginalsMatchBruteForceAtCaps() {
        // Warning cap: raw 12×6=72 caps at 40; removing one
        // CRITICAL still caps → marginal 0 for each.
        val capped = List(6) { warning("c$it", DangerSeverity.CRITICAL) }
        assertMarginalsMatch(capped)
        assertEquals(0, ScoreEngine.marginalDeductions(capped)["c0"])

        // Malware floor: 60+15×3=105 caps at 99.
        val floored = List(4) { malware("m$it") }
        assertMarginalsMatch(floored)

        // Both caps together.
        assertMarginalsMatch(capped + floored)
    }

    @Test
    fun marginalsHandleDuplicateIds() {
        // Two dangers sharing one id leave together (the old
        // filterNot semantics), so the id's marginal is the
        // combined leave-both-out value.
        val dup = listOf(
            warning("dup", DangerSeverity.CRITICAL),
            warning("dup", DangerSeverity.HIGH),
            warning("other", DangerSeverity.MEDIUM),
        )
        assertMarginalsMatch(dup)
        // Total 24; without "dup" → 4; marginal 20.
        assertEquals(20, ScoreEngine.marginalDeductions(dup)["dup"])
    }

    @Test
    fun snapshotEqualsSeparateCalls() {
        val sets = listOf(
            emptyList(),
            listOf(warning("a", DangerSeverity.CRITICAL)),
            listOf(
                malware("m1"),
                warning("a", DangerSeverity.HIGH),
                warning("b", DangerSeverity.LOW),
                warning("posture-patch", DangerSeverity.MEDIUM),
            ),
            List(6) { warning("c$it", DangerSeverity.CRITICAL) } +
                listOf(malware("m1")),
        )
        for (dangers in sets) {
            for (shizuku in listOf(false, true)) {
                val snapshot = ScoreEngine.snapshot(dangers, shizuku)
                assertEquals(ScoreEngine.breakdown(dangers), snapshot.breakdown)
                assertEquals(ScoreEngine.marginalDeductions(dangers), snapshot.marginals)
                assertEquals(ScoreEngine.pathToFull(dangers, shizuku), snapshot.path)
            }
        }
    }
}
