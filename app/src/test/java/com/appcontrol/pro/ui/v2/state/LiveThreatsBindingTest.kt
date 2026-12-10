package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.engine.ScanCoordinator
import com.appcontrol.pro.v2.engine.ScoreEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Live threats during scan (v2.1.3, Jit 8 Dec 2026 07:26 phone
 * test): the dashboard showed "5 threats found" above a threats
 * section claiming "No active threats — you are protected", and
 * the found threats were invisible. These tests pin the fix:
 * one displayed list drives ring count, header count and boxes;
 * findings render live mid-scan; a stopped scan keeps partial
 * results; "protected" is unreachable until a scan completes
 * clean.
 */
class LiveThreatsBindingTest {

    private val failureLabel: (ScanCoordinator.FailureKind) -> String =
        { kind -> "label-$kind" }

    private fun danger(id: String, kind: DangerKind = DangerKind.SENSITIVE_COMBO): Danger =
        Danger(
            id = id,
            app = null,
            kind = kind,
            severity = DangerSeverity.HIGH,
            title = "title-$id",
            reason = "reason-$id",
            evidence = "evidence-$id",
            action = null,
        )

    private fun finding(danger: Danger): DangerFinding = DangerFinding(
        id = danger.id,
        kind = danger.kind,
        packageName = "com.example.${danger.id}",
        appName = "App ${danger.id}",
        title = danger.title,
        reason = danger.reason,
        severity = Severity.HIGH,
    )

    private fun findingsOf(dangers: List<Danger>): List<DangerFinding> =
        dangers.map(::finding)

    private fun running(
        runId: Long = 7L,
        checked: Int = 49,
        total: Int = 498,
        live: List<Danger> = emptyList(),
    ): ScanCoordinator.RunState.Running = ScanCoordinator.RunState.Running(
        trigger = ScanCoordinator.Trigger.MANUAL,
        progressLabel = "Checking apps… $checked/$total",
        checkedCount = checked,
        totalCount = total,
        threatsFound = live.size,
        currentAppLabel = "Example",
        runId = runId,
        liveDangers = live,
    )

    private fun report(
        dangers: List<Danger>,
        score: Int = ScoreEngine.score(dangers),
    ): ScanReport = ScanReport(
        score = score,
        dangers = dangers,
        appsScanned = 498,
        scannedAtMs = 1_700_000_000_000L,
        trackingUsed = false,
        notes = emptyList(),
    )

    // -- Live boxes mid-scan ---------------------------------------------

    @Test
    fun midScanFindingsRenderAsLiveBoxes() {
        val live = listOf(danger("d1"), danger("d2"), danger("d3"), danger("d4"), danger("d5"))
        val runState = running(live = live)
        val bound = DashboardUiState()
            .withScanRunState(runState, failureLabel, findingsOf(live))

        assertEquals(ScanPhase.SCANNING, bound.scanPhase)
        assertEquals(ThreatsSectionMode.SCANNING_FINDINGS, threatsSectionMode(bound))
        // Every found threat is a displayed box, tappable by id.
        assertEquals(live.map { it.id }, bound.displayedDangers.map { it.id })
        assertEquals("d3", bound.displayedDangers.first { it.id == "d3" }.id)
        // Ring count == header count == box count == coordinator count.
        assertEquals(5, bound.scanThreatsFound)
        assertEquals(5, displayedThreatCount(bound))
        assertEquals(runState.threatsFound, bound.scanThreatsFound)
    }

    @Test
    fun midScanWithNoFindingsNeverClaimsProtected() {
        val bound = DashboardUiState()
            .withScanRunState(running(live = emptyList()), failureLabel, emptyList())

        assertEquals(ThreatsSectionMode.SCANNING_NONE_YET, threatsSectionMode(bound))
        assertNotEquals(ThreatsSectionMode.PROTECTED, threatsSectionMode(bound))
        assertEquals(0, bound.scanThreatsFound)
    }

    @Test
    fun liveListGrowsAndCountAgreesAtEveryStep() {
        var state = DashboardUiState()
        val all = (1..5).map { danger("d$it") }
        for (count in 0..5) {
            val live = all.take(count)
            val runState = running(checked = 49 + count, live = live)
            state = state.withScanRunState(runState, failureLabel, findingsOf(live))
            assertEquals(count, state.scanThreatsFound)
            assertEquals(count, displayedThreatCount(state))
            assertEquals(count, state.displayedDangers.size)
            assertEquals(
                if (count == 0) {
                    ThreatsSectionMode.SCANNING_NONE_YET
                } else {
                    ThreatsSectionMode.SCANNING_FINDINGS
                },
                threatsSectionMode(state),
            )
        }
    }

    @Test
    fun progressOnlyEmissionKeepsLiveBoxes() {
        val live = listOf(danger("d1"), danger("d2"))
        val bound = DashboardUiState()
            .withScanRunState(running(live = live), failureLabel, findingsOf(live))
        // Next progress emission: same run, mapping unchanged (null).
        val progressed = bound.withScanRunState(
            running(checked = 60, live = live), failureLabel, liveFindings = null,
        )
        assertEquals(60, progressed.scanCheckedCount)
        assertEquals(2, progressed.liveDangers.size)
        assertEquals(2, progressed.scanThreatsFound)
    }

    @Test
    fun newRunResetsLiveList() {
        val live = listOf(danger("d1"))
        val bound = DashboardUiState()
            .withScanRunState(running(runId = 7L, live = live), failureLabel, findingsOf(live))
        // A fresh run (new runId) starts from an empty live list
        // even before its first mapping lands.
        val fresh = bound.withScanRunState(
            running(runId = 8L, checked = 0, live = emptyList()),
            failureLabel,
            liveFindings = null,
        )
        assertEquals(0, fresh.liveDangers.size)
        assertEquals(0, fresh.scanThreatsFound)
        assertEquals(ThreatsSectionMode.SCANNING_NONE_YET, threatsSectionMode(fresh))
    }

    @Test
    fun previousReportDangersDoNotMaskLiveScan() {
        // Completed scan had 1 danger; a rescan finds 2 different
        // ones. Mid-scan the section shows THIS scan's findings.
        val previous = DashboardUiState(
            score = 88,
            scanPhase = ScanPhase.DONE,
            dangers = findingsOf(listOf(danger("old"))),
        )
        val live = listOf(danger("new1"), danger("new2"))
        val bound = previous.withScanRunState(
            running(live = live), failureLabel, findingsOf(live),
        )
        assertEquals(listOf("new1", "new2"), bound.displayedDangers.map { it.id })
        assertEquals(2, displayedThreatCount(bound))
    }

    // -- Completion + restart ---------------------------------------------

    @Test
    fun completionTransitionsToFinalList() {
        val live = listOf(danger("d1"), danger("d2"))
        val scanning = DashboardUiState()
            .withScanRunState(running(live = live), failureLabel, findingsOf(live))
        val done = scanning.withScanRunState(
            ScanCoordinator.RunState.Done(report(live), upToDate = false, runId = 7L),
            failureLabel,
        )
        // Binding clears live state; the ViewModel's applyReport
        // installs the report findings as the displayed list.
        assertEquals(ScanPhase.DONE, done.scanPhase)
        assertTrue(done.liveDangers.isEmpty())
        assertEquals(0, done.scanThreatsFound)
        val applied = done.copy(dangers = findingsOf(live))
        assertEquals(ThreatsSectionMode.ACTIVE, threatsSectionMode(applied))
        assertEquals(2, displayedThreatCount(applied))
    }

    @Test
    fun completedCleanScanIsTheOnlyProtectedState() {
        val done = DashboardUiState().withScanRunState(
            ScanCoordinator.RunState.Done(report(emptyList()), upToDate = false, runId = 7L),
            failureLabel,
        )
        assertEquals(ThreatsSectionMode.PROTECTED, threatsSectionMode(done))
        assertEquals(100, done.score)
    }

    @Test
    fun persistedReportRendersAfterRestart() {
        // Process death + restart: a fresh state binds the
        // persisted report (Done) and the threats render from it.
        val dangers = listOf(
            danger("d1"),
            danger("d2", DangerKind.OFFLINE_MALWARE),
        )
        val restored = DashboardUiState()
            .withScanRunState(
                ScanCoordinator.RunState.Done(report(dangers), upToDate = false, runId = 3L),
                failureLabel,
            )
            .copy(dangers = findingsOf(dangers))
        assertEquals(ThreatsSectionMode.ACTIVE, threatsSectionMode(restored))
        assertEquals(2, displayedThreatCount(restored))
        assertEquals(
            ScoreEngine.score(dangers),
            restored.score,
        )
    }

    // -- Cancel / partial ---------------------------------------------------

    @Test
    fun cancelKeepsPartialFindingsVisible() {
        val live = listOf(danger("d1"), danger("d2"))
        val scanning = DashboardUiState()
            .withScanRunState(running(live = live), failureLabel, findingsOf(live))
        val failed = ScanCoordinator.RunState.Failed(
            message = "Scan cancelled",
            kind = ScanCoordinator.FailureKind.CANCELLED,
            runId = 7L,
            partialDangers = live,
            partialAppsChecked = 49,
            partialTotalApps = 498,
        )
        val bound = scanning.withScanRunState(failed, failureLabel, findingsOf(live))

        assertEquals(ScanPhase.PARTIAL, bound.scanPhase)
        assertEquals(ThreatsSectionMode.PARTIAL_FINDINGS, threatsSectionMode(bound))
        assertEquals(listOf("d1", "d2"), bound.displayedDangers.map { it.id })
        assertEquals(2, bound.scanThreatsFound)
        assertEquals(49, bound.scanCheckedCount)
        assertEquals(498, bound.scanTotalCount)
        assertEquals("label-CANCELLED", bound.scanProgressLabel)
    }

    @Test
    fun cancelWithNoFindingsShowsPartialNoneNotProtected() {
        val failed = ScanCoordinator.RunState.Failed(
            message = "Scan cancelled",
            kind = ScanCoordinator.FailureKind.CANCELLED,
            runId = 7L,
            partialDangers = emptyList(),
            partialAppsChecked = 49,
            partialTotalApps = 498,
        )
        val bound = DashboardUiState()
            .withScanRunState(failed, failureLabel, emptyList())
        assertEquals(ScanPhase.PARTIAL, bound.scanPhase)
        assertEquals(ThreatsSectionMode.PARTIAL_NONE, threatsSectionMode(bound))
    }

    @Test
    fun scanFailureWithPartialsIsPartial() {
        val live = listOf(danger("d1"))
        val failed = ScanCoordinator.RunState.Failed(
            message = "boom",
            kind = ScanCoordinator.FailureKind.SCAN_FAILED,
            runId = 7L,
            partialDangers = live,
            partialAppsChecked = 200,
            partialTotalApps = 498,
        )
        assertTrue(isPartialFailure(failed))
        val bound = DashboardUiState()
            .withScanRunState(failed, failureLabel, findingsOf(live))
        assertEquals(ScanPhase.PARTIAL, bound.scanPhase)
        assertEquals(1, displayedThreatCount(bound))
    }

    @Test
    fun startFailureKeepsPreviousReportTruth() {
        val previous = DashboardUiState(
            score = 88,
            scanPhase = ScanPhase.DONE,
            dangers = findingsOf(listOf(danger("old"))),
        )
        val failed = ScanCoordinator.RunState.Failed(
            message = "could not start",
            kind = ScanCoordinator.FailureKind.START_FAILED,
            runId = 9L,
        )
        val bound = previous.withScanRunState(failed, failureLabel, emptyList())
        assertEquals(ScanPhase.FAILED, bound.scanPhase)
        // The last completed report remains the displayed truth.
        assertEquals(listOf("old"), bound.displayedDangers.map { it.id })
        assertEquals(ThreatsSectionMode.ACTIVE, threatsSectionMode(bound))
    }

    // -- The invariant Jit's screenshot broke -------------------------------

    @Test
    fun protectedIsUnreachableWhileScanningOrPartialOrFindingsExist() {
        val phases = ScanPhase.entries
        for (phase in phases) {
            for (liveCount in listOf(0, 1, 5)) {
                for (dangerCount in listOf(0, 1, 5)) {
                    for (score in listOf(null, 40, 100)) {
                        val state = DashboardUiState(
                            score = score,
                            scanPhase = phase,
                            dangers = findingsOf((1..dangerCount).map { danger("r$it") }),
                            liveDangers = findingsOf((1..liveCount).map { danger("l$it") }),
                            scanThreatsFound = liveCount,
                        )
                        val mode = threatsSectionMode(state)
                        if (phase == ScanPhase.SCANNING || phase == ScanPhase.PARTIAL) {
                            assertNotEquals(
                                "phase=$phase live=$liveCount dangers=$dangerCount score=$score",
                                ThreatsSectionMode.PROTECTED, mode,
                            )
                        }
                        if (state.displayedDangers.isNotEmpty()) {
                            assertNotEquals(
                                "phase=$phase live=$liveCount dangers=$dangerCount score=$score",
                                ThreatsSectionMode.PROTECTED, mode,
                            )
                        }
                        if (mode == ThreatsSectionMode.PROTECTED) {
                            assertTrue(state.displayedDangers.isEmpty())
                            assertTrue(score != null)
                        }
                    }
                }
            }
        }
    }

    @Test
    fun neverScannedPromptsInsteadOfClaimingProtection() {
        val fresh = DashboardUiState()
        assertEquals(ThreatsSectionMode.NEVER_SCANNED, threatsSectionMode(fresh))
        // A failed first scan (no score yet) also never claims protection.
        val failedFirst = fresh.withScanRunState(
            ScanCoordinator.RunState.Failed(
                message = "could not start",
                kind = ScanCoordinator.FailureKind.START_FAILED,
                runId = 1L,
            ),
            failureLabel,
            emptyList(),
        )
        assertEquals(ThreatsSectionMode.NEVER_SCANNED, threatsSectionMode(failedFirst))
    }

    // -- Action resolution at state level -----------------------------------

    @Test
    fun resolvingABoxRestoresItsPoints() {
        val d1 = danger("d1")
        val d2 = danger("d2")
        val before = ScoreEngine.score(listOf(d1, d2))
        val marginals = ScoreEngine.marginalDeductions(listOf(d1, d2))
        // The ViewModel's success path: remove the resolved danger
        // from the report and recompute — score rises by exactly
        // the box's marginal points.
        val after = ScoreEngine.score(listOf(d2))
        assertEquals(before + (marginals[d1.id] ?: 0), after)
        assertTrue(after > before)

        val stateBefore = DashboardUiState(
            score = before,
            scanPhase = ScanPhase.DONE,
            dangers = findingsOf(listOf(d1, d2)),
        )
        val stateAfter = stateBefore.copy(
            score = after,
            dangers = findingsOf(listOf(d2)),
        )
        assertEquals(2, displayedThreatCount(stateBefore))
        assertEquals(1, displayedThreatCount(stateAfter))
        assertEquals(listOf("d2"), stateAfter.displayedDangers.map { it.id })
    }
}
