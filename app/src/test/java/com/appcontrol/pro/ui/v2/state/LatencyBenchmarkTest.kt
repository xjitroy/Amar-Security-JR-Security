package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.NonThreatLogic
import com.appcontrol.pro.v2.engine.ScoreEngine
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Before/after latency measurements (v2.1.4, Worker F).
 *
 * Sandbox JVM numbers only: they prove the algorithmic shape
 * of each fix (O(n²)→O(n), per-read filtering→cached,
 * synchronous tap-frame state update) and that the state-layer
 * work fits a 16 ms frame budget with wide margin. They do NOT
 * prove phone feel — Shizuku IPC latency, Compose frame times
 * and the Vivo T4 5G remain Jit's phone test (NOT TESTED here).
 */
class LatencyBenchmarkTest {

    private fun danger(id: String, severity: DangerSeverity): Danger = Danger(
        id = id,
        app = AppRef("com.example.$id", "App $id", 10123, false, 1, null, 0, 0, true),
        kind = DangerKind.DEVICE_POSTURE,
        severity = severity,
        title = "t",
        reason = "r",
        evidence = "e",
        action = null,
    )

    /** Pre-v2.1.4 marginal algorithm: re-score per danger. */
    private fun oldMarginals(dangers: List<Danger>): Map<String, Int> {
        val total = ScoreEngine.deduction(dangers)
        return dangers.map { it.id }.distinct().associateWith { id ->
            total - ScoreEngine.deduction(dangers.filterNot { it.id == id })
        }
    }

    private fun medianMs(repeats: Int, block: () -> Unit): Double {
        val samples = LongArray(repeats)
        repeat(repeats) { i ->
            val start = System.nanoTime()
            block()
            samples[i] = System.nanoTime() - start
        }
        samples.sort()
        return samples[repeats / 2] / 1_000_000.0
    }

    @Test
    fun marginalDeductionsOldVsNew() {
        val severities = DangerSeverity.entries
        val dangers = List(2_000) { i ->
            danger("d$i", severities[i % severities.size])
        }
        // Warm up both paths.
        repeat(3) { oldMarginals(dangers.take(200)); ScoreEngine.marginalDeductions(dangers) }

        val oldMs = medianMs(5) { oldMarginals(dangers) }
        val newMs = medianMs(15) { ScoreEngine.marginalDeductions(dangers) }
        println(
            "BENCH marginals n=2000: old O(n^2)=${"%.2f".format(oldMs)}ms " +
                "new O(n)=${"%.3f".format(newMs)}ms speedup=${"%.1f".format(oldMs / newMs)}x",
        )
        assertTrue("new must beat old", newMs < oldMs)
        assertTrue("new must fit a frame", newMs < 16.0)
    }

    @Test
    fun searchFilterOldVsNew() {
        val apps = List(600) { i ->
            BulkAppItem(
                packageName = "com.example.app$i",
                appName = "Application Number $i",
                state = BulkAppState.ENABLED,
                searchKey = bulkSearchKey("Application Number $i", "com.example.app$i"),
            )
        }
        val query = "number 42"

        // Old getter shape: lowercase every item on every read.
        fun oldFilter(): List<BulkAppItem> {
            val q = query.lowercase()
            return apps.filter {
                it.appName.lowercase().contains(q) ||
                    it.packageName.lowercase().contains(q)
            }
        }
        repeat(5) { oldFilter(); filterBulkApps(apps, query, true) }

        val oldMs = medianMs(25) { oldFilter() }
        val newMs = medianMs(25) { filterBulkApps(apps, query, true) }
        println(
            "BENCH filter n=600: old per-read-lowercase=${"%.3f".format(oldMs)}ms " +
                "new precomputed-key=${"%.3f".format(newMs)}ms speedup=${"%.1f".format(oldMs / newMs)}x",
        )
        assertTrue(newMs < oldMs)
    }

    @Test
    fun optimisticMarkTransitionFitsFrameBudget() {
        val severities = DangerSeverity.entries
        val dangers = List(300) { i ->
            danger("d$i", severities[i % severities.size])
        }
        val findings = dangers.map { d ->
            DangerFinding(
                id = d.id,
                packageName = d.app!!.packageName,
                appName = d.app!!.label,
                title = "t",
                reason = "r",
                severity = Severity.HIGH,
            )
        }
        val state = DashboardUiState(
            score = ScoreEngine.score(dangers),
            scoreBreakdown = ScoreEngine.breakdown(dangers),
            scanPhase = ScanPhase.DONE,
            dangers = findings,
        )
        val mark = NonThreatLogic.markFrom(dangers[0], null, 5_000L)!!
        val remaining = dangers.drop(1)

        fun transition() {
            state
                .withThreatsResolved(setOf("d0"), remaining, emptyList(), false)
                .withOptimisticMark(mark, 5_000L)
        }
        repeat(10) { transition() }
        val ms = medianMs(31) { transition() }
        println(
            "BENCH optimistic mark transition n=300: ${"%.3f".format(ms)}ms " +
                "(tap-frame budget 16ms; old path additionally awaited APK " +
                "SHA-256 + store writes + ScanGate + full remap before moving)",
        )
        assertTrue("transition must fit a frame", ms < 16.0)
    }
}
