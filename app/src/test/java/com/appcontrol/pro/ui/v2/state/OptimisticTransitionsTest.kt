package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerOutcome
import com.appcontrol.pro.v2.engine.NonThreatLogic
import com.appcontrol.pro.v2.engine.ScoreEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Instant-interaction contract (v2.1.4, Worker F; Jit's 8 Dec
 * 2026 09:30 IST finding: "Mark as non-threat" felt slow).
 *
 * The transitions under test are the exact pure functions the
 * ViewModel applies inside the tap handler. They run with no
 * coroutines and no I/O, so asserting the returned state here
 * proves the UI-visible change happens synchronously in the tap
 * frame — before any persistence could possibly complete.
 */
class OptimisticTransitionsTest {

    private fun appRef(pkg: String) =
        AppRef(pkg, "App $pkg", 10123, false, 1, null, 0, 0, true)

    private fun danger(id: String, severity: DangerSeverity): Danger = Danger(
        id = id,
        app = appRef("com.example.$id"),
        kind = DangerKind.DEVICE_POSTURE,
        severity = severity,
        title = "t-$id",
        reason = "r-$id",
        evidence = "e",
        action = null,
    )

    private fun finding(id: String, severity: Severity, points: Int): DangerFinding =
        DangerFinding(
            id = id,
            packageName = "com.example.$id",
            appName = "App $id",
            title = "t-$id",
            reason = "r-$id",
            severity = severity,
            scorePoints = points,
        )

    private fun historyEntry(id: String): DangerHistoryEntry = DangerHistoryEntry(
        id = id,
        kind = DangerKind.DEVICE_POSTURE,
        severity = DangerSeverity.CRITICAL,
        packageName = "com.example.$id",
        appName = "App $id",
        isSystemApp = false,
        title = "t-$id",
        reason = "r-$id",
        evidence = "e",
        destinationHost = null,
        destinationIp = null,
        firstSeenMs = 1_000L,
        lastSeenMs = 2_000L,
        outcome = DangerOutcome.ACTIVE,
    )

    /** Two warnings: CRITICAL (12) + HIGH (8) → score 80. */
    private fun baseState(): Pair<DashboardUiState, List<Danger>> {
        val dangers = listOf(
            danger("a", DangerSeverity.CRITICAL),
            danger("b", DangerSeverity.HIGH),
        )
        val state = DashboardUiState(
            score = ScoreEngine.score(dangers),
            scoreBreakdown = ScoreEngine.breakdown(dangers),
            scanPhase = ScanPhase.DONE,
            dangers = listOf(
                finding("a", Severity.CRITICAL, 12),
                finding("b", Severity.HIGH, 8),
            ),
            selectedDanger = finding("a", Severity.CRITICAL, 12),
            actingDangerId = "a",
            threatHistory = listOf(historyEntry("a"), historyEntry("b")),
        )
        return state to dangers
    }

    @Test
    fun markAppliesSynchronouslyCardScoreListHistory() {
        val (state, dangers) = baseState()
        val nowMs = 5_000L
        val mark = NonThreatLogic.markFrom(dangers[0], null, nowMs)!!

        // Exactly what DashboardViewModel.onMarkNonThreat does in
        // the tap handler, before launching persistence.
        val next = state
            .withThreatsResolved(
                resolvedIds = setOf("a"),
                remainingReportDangers = dangers.filterNot { it.id == "a" },
                remainingLiveDangers = emptyList(),
                shizukuChangeable = false,
            )
            .withOptimisticMark(mark, nowMs)

        // Card gone, detail sheet closed, spinner cleared.
        assertEquals(listOf("b"), next.dangers.map { it.id })
        assertNull(next.selectedDanger)
        assertNull(next.actingDangerId)
        // Score restored immediately: only HIGH (8) remains.
        assertEquals(92, next.score)
        assertEquals(92, next.scoreBreakdown?.score)
        // Non-threats list + history outcome updated same frame.
        assertEquals(listOf("a"), next.nonThreats.map { it.detectionId })
        assertEquals(
            DangerOutcome.NON_THREAT,
            next.threatHistory.first { it.id == "a" }.outcome,
        )
        assertNull(next.dashboardActionError)
    }

    @Test
    fun markFailureReconcilesCardScoreAndExplains() {
        val (state, dangers) = baseState()
        val nowMs = 5_000L
        val mark = NonThreatLogic.markFrom(dangers[0], null, nowMs)!!
        val marked = state
            .withThreatsResolved(
                resolvedIds = setOf("a"),
                remainingReportDangers = dangers.filterNot { it.id == "a" },
                remainingLiveDangers = emptyList(),
                shizukuChangeable = false,
            )
            .withOptimisticMark(mark, nowMs)

        // Background save failed: rollback + card restore, with
        // the report danger set including "a" again (the
        // ViewModel reinserts it before restoring).
        val reconciled = marked
            .withMarkReconciled(mark, nowMs + 10, "save failed")
            .withFindingRestored(
                finding = finding("a", Severity.CRITICAL, 12),
                reportDangers = dangers,
                liveDangers = emptyList(),
                shizukuChangeable = false,
            )

        assertEquals(setOf("a", "b"), reconciled.dangers.map { it.id }.toSet())
        assertEquals(80, reconciled.score)
        assertTrue(reconciled.nonThreats.isEmpty())
        assertEquals(
            DangerOutcome.ACTIVE,
            reconciled.threatHistory.first { it.id == "a" }.outcome,
        )
        assertEquals("save failed", reconciled.dashboardActionError)
        // Restored card carries its real points again.
        assertEquals(
            12,
            reconciled.dangers.first { it.id == "a" }.scorePoints,
        )
    }

    @Test
    fun unmarkAppliesSynchronouslyAndReconcilesOnFailure() {
        val (state, dangers) = baseState()
        val nowMs = 5_000L
        val mark = NonThreatLogic.markFrom(dangers[0], null, nowMs)!!
        val marked = state.withOptimisticMark(mark, nowMs)
        assertEquals(1, marked.nonThreats.size)

        val unmarked = marked.withOptimisticUnmark(mark, nowMs + 1)
        assertTrue(unmarked.nonThreats.isEmpty())
        assertEquals(
            DangerOutcome.ACTIVE,
            unmarked.threatHistory.first { it.id == "a" }.outcome,
        )
        assertNull(unmarked.nonThreatActionError)

        val reconciled = unmarked.withUnmarkReconciled(mark, nowMs + 2, "remove failed")
        assertEquals(listOf("a"), reconciled.nonThreats.map { it.detectionId })
        assertEquals(
            DangerOutcome.NON_THREAT,
            reconciled.threatHistory.first { it.id == "a" }.outcome,
        )
        assertEquals("remove failed", reconciled.nonThreatActionError)
    }

    @Test
    fun resolvedRefreshPreservesUnchangedFindingInstances() {
        val (state, dangers) = baseState()
        val untouched = state.dangers.first { it.id == "b" }

        val next = state.withThreatsResolved(
            resolvedIds = setOf("a"),
            remainingReportDangers = dangers.filterNot { it.id == "a" },
            remainingLiveDangers = emptyList(),
            shizukuChangeable = false,
        )

        // "b" keeps its instance (points unchanged at 8), so its
        // Compose row can skip recomposition entirely.
        assertSame(untouched, next.dangers.first { it.id == "b" })
    }

    @Test
    fun liveResolveDuringScanUpdatesThreatCountImmediately() {
        val liveDanger = danger("a", DangerSeverity.CRITICAL)
        val state = DashboardUiState(
            scanPhase = ScanPhase.SCANNING,
            scanThreatsFound = 1,
            liveDangers = listOf(finding("a", Severity.CRITICAL, 12)),
        )

        val next = state.withThreatsResolved(
            resolvedIds = setOf("a"),
            remainingReportDangers = null,
            remainingLiveDangers = emptyList(),
            shizukuChangeable = false,
        )

        assertTrue(next.liveDangers.isEmpty())
        assertEquals(0, next.scanThreatsFound)
        // No report yet → score is not invented.
        assertNull(next.score)
        assertTrue(liveDanger.id == "a")
    }

    @Test
    fun verifiedFixReflectsSynchronously() {
        // Permission-revoke success path: the gateway verified
        // the fix, so the card clears + score restores + history
        // solves in the same frame; the store write follows.
        val (state, dangers) = baseState()
        val nowMs = 7_000L

        val next = state
            .withThreatsResolved(
                resolvedIds = setOf("a"),
                remainingReportDangers = dangers.filterNot { it.id == "a" },
                remainingLiveDangers = emptyList(),
                shizukuChangeable = true,
            )
            .withHistorySolved(listOf("a"), nowMs)

        assertEquals(listOf("b"), next.dangers.map { it.id })
        assertEquals(92, next.score)
        assertEquals(
            DangerOutcome.SOLVED,
            next.threatHistory.first { it.id == "a" }.outcome,
        )
        assertEquals(
            nowMs,
            next.threatHistory.first { it.id == "a" }.resolvedMs,
        )
        // A fix is not a non-threat mark.
        assertTrue(next.nonThreats.isEmpty())
    }

    @Test
    fun persistedMarkReplacesOptimisticMark() {
        val (state, dangers) = baseState()
        val nowMs = 5_000L
        val optimistic = NonThreatLogic.markFrom(dangers[0], null, nowMs)!!
        val persisted = NonThreatLogic.markFrom(dangers[0], "abc123", nowMs)!!

        val next = state
            .withOptimisticMark(optimistic, nowMs)
            .withPersistedMark(persisted)

        assertEquals(1, next.nonThreats.size)
        assertEquals("abc123", next.nonThreats.single().apkSha256)
    }
}
