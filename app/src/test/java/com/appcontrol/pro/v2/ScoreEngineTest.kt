package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.ScoreEngine
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Category-weighted scoring (v2.1.2, Jit 8 Dec 2026): DEVICE_POSTURE
 * dangers are WARNING-category (moderate weights 12/8/4/2, subtotal
 * capped at 40); MALWARE deducts 60 + 15 per additional. Category
 * behavior is pinned in detail by ThreatCategoryTest; this suite
 * keeps the arithmetic boundaries.
 */
class ScoreEngineTest {

    private fun danger(severity: DangerSeverity, id: String = "d-${severity.name}"): Danger = Danger(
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

    @Test
    fun noDangersScores100() {
        assertEquals(100, ScoreEngine.score(emptyList()))
        assertEquals(0, ScoreEngine.deduction(emptyList()))
    }

    @Test
    fun warningWeightsMatchSpec() {
        assertEquals(12, ScoreEngine.weightOf(DangerSeverity.CRITICAL))
        assertEquals(8, ScoreEngine.weightOf(DangerSeverity.HIGH))
        assertEquals(4, ScoreEngine.weightOf(DangerSeverity.MEDIUM))
        assertEquals(2, ScoreEngine.weightOf(DangerSeverity.LOW))
    }

    @Test
    fun singleWarningsDeductTheirWeight() {
        assertEquals(88, ScoreEngine.score(listOf(danger(DangerSeverity.CRITICAL))))
        assertEquals(92, ScoreEngine.score(listOf(danger(DangerSeverity.HIGH))))
        assertEquals(96, ScoreEngine.score(listOf(danger(DangerSeverity.MEDIUM))))
        assertEquals(98, ScoreEngine.score(listOf(danger(DangerSeverity.LOW))))
    }

    @Test
    fun warningDeductionsSumAcrossDangers() {
        val dangers = listOf(
            danger(DangerSeverity.CRITICAL, "a"),
            danger(DangerSeverity.HIGH, "b"),
            danger(DangerSeverity.MEDIUM, "c"),
            danger(DangerSeverity.LOW, "d"),
        )
        // 12 + 8 + 4 + 2 = 26 → 74
        assertEquals(26, ScoreEngine.deduction(dangers))
        assertEquals(74, ScoreEngine.score(dangers))
    }

    @Test
    fun warningsAloneFloorAtSixty() {
        // Warning subtotal caps at 40: permission/posture risks alone
        // can never push the score below 60.
        val many = List(10) { danger(DangerSeverity.CRITICAL, "c$it") }
        assertEquals(40, ScoreEngine.deduction(many))
        assertEquals(60, ScoreEngine.score(many))
    }

    @Test
    fun warningCapBoundary() {
        // 3×12 + 1×4 = 40 → score 60; drop the MEDIUM → 36 → 64.
        val atCap = List(3) { danger(DangerSeverity.CRITICAL, "c$it") } +
            listOf(danger(DangerSeverity.MEDIUM, "m0"))
        assertEquals(60, ScoreEngine.score(atCap))
        assertEquals(64, ScoreEngine.score(atCap.dropLast(1)))
        // Raw 42 still caps at 40.
        val overCap = atCap + danger(DangerSeverity.LOW, "l0")
        assertEquals(60, ScoreEngine.score(overCap))
    }

    @Test
    fun malwareFloorsScoreAtOne() {
        // 60 + 15×3 = 105 → capped at 99 → score 1.
        val many = List(4) { malware("offline:OFFLINE_MALWARE:m$it") }
        assertEquals(99, ScoreEngine.deduction(many))
        assertEquals(1, ScoreEngine.score(many))
        // 60 + 15×2 = 90 → 10.
        assertEquals(10, ScoreEngine.score(many.dropLast(1)))
    }
}
