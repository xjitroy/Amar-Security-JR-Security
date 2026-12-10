package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.engine.ScanCoordinator
import com.appcontrol.pro.v2.engine.ScanCoordinatorCore
import com.appcontrol.pro.v2.engine.ScanOutcome
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Dashboard scan-state binding (v2.1.2): the dashboard renders the
 * coordinator's actual state — a running scan (whoever started it)
 * shows live per-app progress in-app, resume re-attaches mid-scan,
 * completion shows score + report, and "—" appears only when no
 * scan has ever run.
 */
class ScanUiBindingTest {

    private val failureLabel: (ScanCoordinator.FailureKind) -> String =
        { kind -> "label-$kind" }

    /** Test-side mirror of the ViewModel's live mapping (id-preserving). */
    private fun liveFindingsOf(
        runState: ScanCoordinator.RunState,
    ): List<DangerFinding>? = when (runState) {
        is ScanCoordinator.RunState.Running -> runState.liveDangers.map { danger ->
            DangerFinding(
                id = danger.id,
                packageName = danger.app?.packageName ?: "",
                appName = danger.app?.label ?: "Device",
                title = danger.title,
                reason = danger.reason,
                severity = Severity.HIGH,
            )
        }
        is ScanCoordinator.RunState.Failed -> runState.partialDangers.map { danger ->
            DangerFinding(
                id = danger.id,
                packageName = danger.app?.packageName ?: "",
                appName = danger.app?.label ?: "Device",
                title = danger.title,
                reason = danger.reason,
                severity = Severity.HIGH,
            )
        }
        else -> null
    }

    private fun report(score: Int = 87, appsScanned: Int = 499): ScanReport = ScanReport(
        score = score,
        dangers = emptyList(),
        appsScanned = appsScanned,
        scannedAtMs = 1_700_000_000_000L,
        trackingUsed = false,
        notes = emptyList(),
    )

    private fun running(
        checked: Int = 120,
        total: Int = 499,
        app: String? = "WhatsApp",
        threats: Int = 2,
    ): ScanCoordinator.RunState.Running = ScanCoordinator.RunState.Running(
        trigger = ScanCoordinator.Trigger.MANUAL,
        progressLabel = "Checking apps… $checked/$total",
        checkedCount = checked,
        totalCount = total,
        threatsFound = threats,
        currentAppLabel = app,
        runId = 7L,
        // v2.1.3: the live list is the count's source.
        liveDangers = (1..threats).map { i ->
            com.appcontrol.pro.v2.domain.Danger(
                id = "combo-com.example.app$i",
                app = null,
                kind = com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO,
                severity = com.appcontrol.pro.v2.domain.DangerSeverity.HIGH,
                title = "t$i",
                reason = "r$i",
                evidence = "e$i",
                action = null,
            )
        },
    )

    @Test
    fun runningStateBindsLiveProgress() {
        val runState = running()
        val bound = DashboardUiState()
            .withScanRunState(runState, failureLabel, liveFindingsOf(runState))

        assertEquals(ScanPhase.SCANNING, bound.scanPhase)
        assertEquals(120, bound.scanCheckedCount)
        assertEquals(499, bound.scanTotalCount)
        assertEquals("WhatsApp", bound.scanCurrentApp)
        assertEquals(2, bound.scanThreatsFound)
        // v2.1.3: the count IS the displayed live list.
        assertEquals(2, bound.liveDangers.size)
        assertEquals(bound.liveDangers.size, displayedThreatCount(bound))
        assertEquals(ScoreRingMode.SCANNING_PROGRESS, scoreRingMode(bound))
        assertEquals(120f / 499f, scanProgressFraction(bound)!!, 0.001f)
    }

    @Test
    fun resumeDuringScanReattachesProgress() {
        // Dashboard previously completed a scan; the user returns
        // while a background-started scan is mid-flight.
        val before = DashboardUiState(
            score = 100,
            scanPhase = ScanPhase.DONE,
            lastScanTimeLabel = "8 Dec 2026 1:13 am",
            lastScanAppsChecked = 499,
        )
        val runState = running()
        val bound = before.withScanRunState(runState, failureLabel, liveFindingsOf(runState))

        assertEquals(ScanPhase.SCANNING, bound.scanPhase)
        assertEquals(120, bound.scanCheckedCount)
        assertEquals("WhatsApp", bound.scanCurrentApp)
        // Previous score stays available under the progress ring.
        assertEquals(100, bound.score)
        assertEquals(ScoreRingMode.SCANNING_PROGRESS, scoreRingMode(bound))
    }

    @Test
    fun completionBindsScoreAndResetsProgress() {
        val scanning = DashboardUiState(
            scanPhase = ScanPhase.SCANNING,
            scanCheckedCount = 499,
            scanTotalCount = 499,
            scanCurrentApp = "WhatsApp",
            scanThreatsFound = 2,
        )
        val bound = scanning.withScanRunState(
            ScanCoordinator.RunState.Done(report(score = 87), upToDate = false, runId = 9L),
            failureLabel,
        )

        assertEquals(ScanPhase.DONE, bound.scanPhase)
        assertEquals(87, bound.score)
        assertEquals(499, bound.lastScanAppsChecked)
        assertNull(bound.scanCurrentApp)
        assertEquals(0, bound.scanTotalCount)
        assertEquals(0, bound.scanThreatsFound)
        assertEquals(ScoreRingMode.SCORE, scoreRingMode(bound))
        assertNull(scanProgressFraction(bound))
    }

    @Test
    fun neverScannedShowsDashOnlyWhenIdle() {
        val fresh = DashboardUiState()
        assertEquals(ScoreRingMode.NEVER_SCANNED, scoreRingMode(fresh))
        assertNull(scanProgressFraction(fresh))
        // Idle binding leaves the never-scanned state untouched.
        assertEquals(fresh, fresh.withScanRunState(ScanCoordinator.RunState.Idle, failureLabel))

        // Scanning with unknown totals is indeterminate — never "—".
        val starting = fresh.withScanRunState(
            running(checked = 0, total = 0, app = null, threats = 0),
            failureLabel,
        )
        assertEquals(ScanPhase.SCANNING, starting.scanPhase)
        assertEquals(ScoreRingMode.SCANNING_INDETERMINATE, scoreRingMode(starting))
        assertNull(scanProgressFraction(starting))
    }

    @Test
    fun failureBindsVisibleError() {
        val bound = DashboardUiState(scanPhase = ScanPhase.SCANNING).withScanRunState(
            ScanCoordinator.RunState.Failed(
                message = "boom",
                kind = ScanCoordinator.FailureKind.START_FAILED,
                runId = 3L,
            ),
            failureLabel,
        )
        assertEquals(ScanPhase.FAILED, bound.scanPhase)
        assertEquals("label-START_FAILED", bound.scanProgressLabel)
        assertNull(bound.scanCurrentApp)
    }

    /**
     * End-to-end state unification: a manual request accepted by the
     * coordinator (even while queued behind ScanGate) immediately
     * binds the dashboard to live progress — the notification and
     * the in-app UI can no longer disagree.
     */
    @Test
    fun coordinatorRunningStateDrivesDashboardProgress(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val gateMutex = Mutex()
            gateMutex.lock() // background worker holds the gate
            val scanGate = CompletableDeferred<Unit>()
            val core = ScanCoordinatorCore(
                gate = gateMutex,
                automaticAllowed = { false },
                startForegroundShell = { _, _ -> },
                runScan = { trigger, runId, emit ->
                    emit(
                        ScanCoordinator.RunState.Running(
                            trigger = trigger,
                            progressLabel = "Checking apps… 120/499",
                            checkedCount = 120,
                            totalCount = 499,
                            threatsFound = 1,
                            currentAppLabel = "WhatsApp",
                            runId = runId,
                            liveDangers = listOf(
                                com.appcontrol.pro.v2.domain.Danger(
                                    id = "combo-com.example.app",
                                    app = null,
                                    kind = com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO,
                                    severity = com.appcontrol.pro.v2.domain.DangerSeverity.HIGH,
                                    title = "t",
                                    reason = "r",
                                    evidence = "e",
                                    action = null,
                                ),
                            ),
                        ),
                    )
                    scanGate.await()
                    ScanOutcome(report(), upToDate = false)
                },
                scope = scope,
                launchJob = { block -> scope.launch { block() } },
            )

            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(runId > 0)

            // Queued behind the gate, the dashboard already shows
            // scanning (this is the resume/re-attach read).
            val queued = DashboardUiState()
                .withScanRunState(core.state.value, failureLabel, liveFindingsOf(core.state.value))
            assertEquals(ScanPhase.SCANNING, queued.scanPhase)

            gateMutex.unlock()
            // Live progress flows into the binding once the scan runs.
            var bound = queued
            val deadline = System.currentTimeMillis() + 5_000
            while (bound.scanCheckedCount != 120 && System.currentTimeMillis() < deadline) {
                bound = DashboardUiState()
                    .withScanRunState(core.state.value, failureLabel, liveFindingsOf(core.state.value))
                if (bound.scanCheckedCount != 120) {
                    kotlinx.coroutines.delay(20)
                }
            }
            assertEquals(120, bound.scanCheckedCount)
            assertEquals("WhatsApp", bound.scanCurrentApp)
            assertEquals(ScoreRingMode.SCANNING_PROGRESS, scoreRingMode(bound))
            // v2.1.3: ring count == live boxes == coordinator count.
            assertEquals(1, bound.scanThreatsFound)
            assertEquals(1, bound.liveDangers.size)
            assertEquals(
                ThreatsSectionMode.SCANNING_FINDINGS,
                threatsSectionMode(bound),
            )

            scanGate.complete(Unit)
        } finally {
            scope.cancel()
        }
    }
}
