package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.ScanReport
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Instant scan cancel (v2.1.4, Worker F): tapping Cancel must
 * show the stopped state in the tap frame, not after coroutine
 * cancellation propagates through the gate wait / engine
 * collect. cancelCurrent() therefore publishes the terminal
 * Failed(CANCELLED) synchronously before cancelling the job.
 */
class ScanCoordinatorCancelTest {

    @Test
    fun cancelPublishesTerminalStateSynchronously() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val gate = CompletableDeferred<Unit>()
            val core = ScanCoordinatorCore(
                gate = Mutex(),
                automaticAllowed = { true },
                startForegroundShell = { _, _ -> },
                runScan = { trigger, runId, emit ->
                    emit(
                        ScanCoordinator.RunState.Running(
                            trigger = trigger,
                            progressLabel = "Checking apps… 1/2",
                            checkedCount = 1,
                            totalCount = 2,
                            threatsFound = 0,
                            currentAppLabel = "Example App",
                            runId = runId,
                        ),
                    )
                    gate.await()
                    ScanOutcome(
                        ScanReport(
                            score = 100,
                            dangers = emptyList(),
                            appsScanned = 2,
                            scannedAtMs = 1_700_000_000_000L,
                            trackingUsed = false,
                            notes = emptyList(),
                        ),
                        upToDate = false,
                    )
                },
                scope = scope,
                log = { _, _ -> },
                launchJob = { block -> scope.launch { block() } },
            )

            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(runId > 0)
            // Scan-start flips to Running synchronously on tap
            // (also pinned by ScanCoordinatorCoreTest).
            assertTrue(core.state.value is ScanCoordinator.RunState.Running)

            // Wait until the engine is parked on the gate, then
            // cancel: the terminal state must be visible in the
            // same call, with no suspension in between.
            withTimeout(5_000) {
                core.state.first {
                    it is ScanCoordinator.RunState.Running && it.checkedCount == 1
                }
            }
            core.cancelCurrent()

            val after = core.state.value
            assertTrue(after is ScanCoordinator.RunState.Failed)
            after as ScanCoordinator.RunState.Failed
            assertEquals(ScanCoordinator.FailureKind.CANCELLED, after.kind)
            assertEquals(runId, after.runId)
            assertEquals(1, after.partialAppsChecked)
            assertEquals(2, after.partialTotalApps)

            // The job winds down without resurrecting Running.
            withTimeout(5_000) {
                while (core.isActive()) {
                    kotlinx.coroutines.delay(20)
                }
            }
            assertTrue(core.state.value is ScanCoordinator.RunState.Failed)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun cancelWithNoActiveScanIsNoOp() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val core = ScanCoordinatorCore(
                gate = Mutex(),
                automaticAllowed = { true },
                startForegroundShell = { _, _ -> },
                runScan = { _, _, _ -> error("must not run") },
                scope = scope,
                log = { _, _ -> },
                launchJob = { block -> scope.launch { block() } },
            )
            core.cancelCurrent()
            assertTrue(core.state.value is ScanCoordinator.RunState.Idle)
        } finally {
            scope.cancel()
        }
    }
}
