package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.ScanReport
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

/**
 * ScanCoordinator regression contract (v2.1.2, Jit's Vivo T4 5G
 * finding: tapping Smart Scan did nothing while the notification sat
 * at "Starting scan…").
 *
 * Root cause covered here: the old pipeline dropped a scan request
 * when [ScanGate] was momentarily held by a background worker
 * (tryLock → pending → nobody drained it), so the coordinator never
 * entered Running: the foreground shell showed "Starting scan…"
 * forever and the dashboard stayed idle.
 */
class ScanCoordinatorCoreTest {

    private class FakeScan {
        val invocations = CopyOnWriteArrayList<ScanCoordinator.Trigger>()

        @Volatile
        var failure: Throwable? = null

        private val gatesLock = Any()
        private val gates = ArrayDeque<CompletableDeferred<Unit>>()

        fun gateNext(): CompletableDeferred<Unit> =
            CompletableDeferred<Unit>().also { gate ->
                synchronized(gatesLock) { gates.addLast(gate) }
            }

        suspend fun run(
            trigger: ScanCoordinator.Trigger,
            runId: Long,
            emit: (ScanCoordinator.RunState.Running) -> Unit,
        ): ScanOutcome {
            invocations.add(trigger)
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
            failure?.let { throw it }
            val gate = synchronized(gatesLock) { gates.removeFirstOrNull() }
            gate?.await()
            return ScanOutcome(report(), upToDate = false)
        }

        fun report(): ScanReport = ScanReport(
            score = 100,
            dangers = emptyList(),
            appsScanned = 2,
            scannedAtMs = 1_700_000_000_000L,
            trackingUsed = false,
            notes = emptyList(),
        )
    }

    private fun newCore(
        scope: CoroutineScope,
        gate: Mutex = Mutex(),
        automaticAllowed: () -> Boolean = { true },
        resumeAvailable: () -> Boolean = { false },
        fake: FakeScan = FakeScan(),
        shell: (ScanCoordinator.Trigger, Long) -> Unit = { _, _ -> },
        launchJob: ((suspend () -> Unit) -> Job)? = null,
        logs: MutableList<String> = CopyOnWriteArrayList(),
        recordAttempt: (ScanCoordinator.FailureKind?) -> Unit = {},
    ): ScanCoordinatorCore = ScanCoordinatorCore(
        gate = gate,
        automaticAllowed = automaticAllowed,
        resumeAvailable = resumeAvailable,
        startForegroundShell = shell,
        runScan = fake::run,
        scope = scope,
        log = { message, _ -> logs.add(message) },
        launchJob = launchJob ?: { block -> scope.launch { block() } },
        recordAttempt = recordAttempt,
    )

    private suspend fun awaitState(
        core: ScanCoordinatorCore,
        predicate: (ScanCoordinator.RunState) -> Boolean,
    ): ScanCoordinator.RunState = withTimeout(5_000) { core.state.first(predicate) }

    private suspend fun awaitInactive(core: ScanCoordinatorCore) {
        withTimeout(5_000) {
            while (core.isActive()) delay(20)
        }
    }

    // -- (i) Manual scans bypass the interval gate ---------------------

    @Test
    fun manualScanBypassesIntervalGate() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gate = fake.gateNext()
            val core = newCore(scope, automaticAllowed = { false }, fake = fake)

            // Interval not due: automatic triggers stay suppressed…
            assertEquals(
                ScanCoordinator.SUPPRESSED,
                core.request(ScanCoordinator.Trigger.APP_OPEN),
            )
            assertEquals(
                ScanCoordinator.SUPPRESSED,
                core.request(ScanCoordinator.Trigger.SCHEDULED),
            )
            assertTrue(core.state.value is ScanCoordinator.RunState.Idle)

            // …but a manual tap runs immediately, with synchronous
            // Running feedback before the engine emits anything.
            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(runId > 0)
            val running = core.state.value
            assertTrue(running is ScanCoordinator.RunState.Running)
            assertEquals(runId, (running as ScanCoordinator.RunState.Running).runId)

            gate.complete(Unit)
            val done = awaitState(core) { it is ScanCoordinator.RunState.Done }
            assertEquals(runId, (done as ScanCoordinator.RunState.Done).runId)
            assertEquals(
                listOf(ScanCoordinator.Trigger.MANUAL),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun dangerScanBypassesIntervalGate() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val core = newCore(scope, automaticAllowed = { false }, fake = fake)
            val runId = core.request(ScanCoordinator.Trigger.DANGER)
            assertTrue(runId > 0)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
            assertEquals(
                listOf(ScanCoordinator.Trigger.DANGER),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun automaticScanRunsWhenDue() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val core = newCore(scope, automaticAllowed = { true }, fake = fake)
            val runId = core.request(ScanCoordinator.Trigger.APP_OPEN)
            assertTrue(runId > 0)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
            assertEquals(
                listOf(ScanCoordinator.Trigger.APP_OPEN),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    // -- (ii) State resets after completion ----------------------------

    @Test
    fun secondManualScanRunsAfterCompletion() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val core = newCore(scope, fake = fake)

            val firstGate = fake.gateNext()
            val firstRun = core.request(ScanCoordinator.Trigger.MANUAL)
            firstGate.complete(Unit)
            awaitState(core) {
                it is ScanCoordinator.RunState.Done && it.runId == firstRun
            }
            awaitInactive(core)

            // A second tap starts a fresh scan (button not stuck).
            val secondGate = fake.gateNext()
            val secondRun = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(secondRun > firstRun)
            assertTrue(core.state.value is ScanCoordinator.RunState.Running)
            secondGate.complete(Unit)
            val done = awaitState(core) {
                it is ScanCoordinator.RunState.Done && it.runId == secondRun
            }
            assertEquals(100, (done as ScanCoordinator.RunState.Done).report.score)
            assertEquals(2, fake.invocations.size)
        } finally {
            scope.cancel()
        }
    }

    // -- Root-cause regression: gate contention must not drop taps ----

    @Test
    fun gateContentionDoesNotDropManualScan() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gateMutex = Mutex()
            gateMutex.lock() // a background worker holds ScanGate
            val core = newCore(scope, gate = gateMutex, fake = fake)

            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(runId > 0)
            // Visible feedback while waiting for the gate…
            assertTrue(core.state.value is ScanCoordinator.RunState.Running)
            delay(200)
            // …and the request is queued, not dropped or failed.
            assertTrue(core.state.value is ScanCoordinator.RunState.Running)
            assertTrue(fake.invocations.isEmpty())
            assertTrue(core.isActive())

            gateMutex.unlock()
            val done = awaitState(core) { it is ScanCoordinator.RunState.Done }
            assertEquals(runId, (done as ScanCoordinator.RunState.Done).runId)
            assertEquals(
                listOf(ScanCoordinator.Trigger.MANUAL),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    // -- (iii) Failures surface as visible Failed state ----------------

    @Test
    fun scanFailureEmitsVisibleFailedState(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            fake.failure = RuntimeException("engine boom")
            val core = newCore(scope, fake = fake)

            core.request(ScanCoordinator.Trigger.MANUAL)
            val failed = awaitState(core) { it is ScanCoordinator.RunState.Failed }
                as ScanCoordinator.RunState.Failed
            assertEquals(ScanCoordinator.FailureKind.SCAN_FAILED, failed.kind)
            assertTrue(failed.message.contains("engine boom"))
            assertFalse(core.state.value is ScanCoordinator.RunState.Idle)

            // Recovery: the next manual tap runs again.
            fake.failure = null
            awaitInactive(core)
            core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun foregroundShellFailureStillRunsScan() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val logs = CopyOnWriteArrayList<String>()
            val core = newCore(
                scope,
                fake = fake,
                shell = { _, _ -> throw IllegalStateException("FGS refused") },
                logs = logs,
            )
            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(runId > 0)
            // Shell failure is logged; the scan itself still completes.
            awaitState(core) { it is ScanCoordinator.RunState.Done }
            assertEquals(1, fake.invocations.size)
            assertTrue(logs.any { it.contains("shell", ignoreCase = true) })
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun launchFailureEmitsStartFailed() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val core = newCore(
                scope,
                launchJob = { throw IllegalStateException("no threads") },
            )
            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(runId > 0)
            val failed = core.state.value
            assertTrue(failed is ScanCoordinator.RunState.Failed)
            assertEquals(
                ScanCoordinator.FailureKind.START_FAILED,
                (failed as ScanCoordinator.RunState.Failed).kind,
            )
            assertFalse(core.isActive())
        } finally {
            scope.cancel()
        }
    }

    // -- Coalescing discipline ------------------------------------------

    @Test
    fun pendingManualSurvivesAppOpenRequest() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val firstGate = fake.gateNext()
            val secondGate = fake.gateNext()
            val core = newCore(scope, automaticAllowed = { true }, fake = fake)

            core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { fake.invocations.size == 1 }
            val manualRun = core.request(ScanCoordinator.Trigger.MANUAL)
            // An ON_RESUME app-open request must not overwrite the
            // queued manual scan.
            core.request(ScanCoordinator.Trigger.APP_OPEN)

            firstGate.complete(Unit)
            awaitState(core) { fake.invocations.size == 2 }
            secondGate.complete(Unit)
            val done = awaitState(core) {
                it is ScanCoordinator.RunState.Done && it.runId == manualRun
            }
            assertEquals(manualRun, (done as ScanCoordinator.RunState.Done).runId)
            assertEquals(
                listOf(
                    ScanCoordinator.Trigger.MANUAL,
                    ScanCoordinator.Trigger.MANUAL,
                ),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun queuedAutomaticScanRecheckedAtDrain() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gate = fake.gateNext()
            var allowed = true
            val core = newCore(scope, automaticAllowed = { allowed }, fake = fake)

            val manualRun = core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { fake.invocations.size == 1 }
            // A schedule request queues while due; the running manual
            // scan closes the interval gate by drain time.
            core.request(ScanCoordinator.Trigger.SCHEDULED)
            allowed = false
            gate.complete(Unit)

            awaitState(core) {
                it is ScanCoordinator.RunState.Done && it.runId == manualRun
            }
            awaitInactive(core)
            assertEquals(
                listOf(ScanCoordinator.Trigger.MANUAL),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun cancelWhileWaitingForGateEmitsCancelled(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gateMutex = Mutex()
            gateMutex.lock()
            val core = newCore(scope, gate = gateMutex, fake = fake)

            core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(core.state.value is ScanCoordinator.RunState.Running)
            core.cancelCurrent()
            val failed = awaitState(core) { it is ScanCoordinator.RunState.Failed }
                as ScanCoordinator.RunState.Failed
            assertEquals(ScanCoordinator.FailureKind.CANCELLED, failed.kind)

            gateMutex.unlock()
            delay(150)
            assertTrue(fake.invocations.isEmpty())

            // A fresh tap after cancellation runs normally.
            core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
        } finally {
            scope.cancel()
        }
    }

    // -- v2.1.3: stopped scans keep their partial findings -----------------

    private fun liveDanger(id: String): com.appcontrol.pro.v2.domain.Danger =
        com.appcontrol.pro.v2.domain.Danger(
            id = id,
            app = null,
            kind = com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO,
            severity = com.appcontrol.pro.v2.domain.DangerSeverity.HIGH,
            title = "t-$id",
            reason = "r-$id",
            evidence = "e-$id",
            action = null,
        )

    @Test
    fun cancelMidScanCarriesPartialFindings(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val partials = listOf(liveDanger("d1"), liveDanger("d2"))
            val started = CompletableDeferred<Unit>()
            val core = ScanCoordinatorCore(
                gate = Mutex(),
                automaticAllowed = { true },
                startForegroundShell = { _, _ -> },
                runScan = { trigger, runId, emit ->
                    emit(
                        ScanCoordinator.RunState.Running(
                            trigger = trigger,
                            progressLabel = "Checking apps… 49/498",
                            checkedCount = 49,
                            totalCount = 498,
                            threatsFound = partials.size,
                            currentAppLabel = "Example",
                            runId = runId,
                            liveDangers = partials,
                        ),
                    )
                    started.complete(Unit)
                    // The real executeScan converts cancellation
                    // into ScanCancelledException with partials.
                    try {
                        CompletableDeferred<Unit>().await()
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw ScanCancelledException(partials, 49, 498)
                    }
                    ScanOutcome(
                        ScanReport(100, emptyList(), 498, 1L, false, emptyList()),
                        upToDate = false,
                    )
                },
                scope = scope,
                launchJob = { block -> scope.launch { block() } },
            )
            core.request(ScanCoordinator.Trigger.MANUAL)
            withTimeout(5_000) { started.await() }
            core.cancelCurrent()
            val failed = awaitState(core) { it is ScanCoordinator.RunState.Failed }
                as ScanCoordinator.RunState.Failed
            assertEquals(ScanCoordinator.FailureKind.CANCELLED, failed.kind)
            assertEquals(listOf("d1", "d2"), failed.partialDangers.map { it.id })
            assertEquals(49, failed.partialAppsChecked)
            assertEquals(498, failed.partialTotalApps)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun scanFailureCarriesPartialFindings(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val partials = listOf(liveDanger("d1"))
            val fake = FakeScan()
            fake.failure = PartialScanException(
                partials, 200, 498, IllegalStateException("engine boom"),
            )
            val core = newCore(scope, fake = fake)
            core.request(ScanCoordinator.Trigger.MANUAL)
            val failed = awaitState(core) { it is ScanCoordinator.RunState.Failed }
                as ScanCoordinator.RunState.Failed
            assertEquals(ScanCoordinator.FailureKind.SCAN_FAILED, failed.kind)
            assertEquals("engine boom", failed.message)
            assertEquals(listOf("d1"), failed.partialDangers.map { it.id })
            assertEquals(200, failed.partialAppsChecked)
            assertEquals(498, failed.partialTotalApps)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun cancelBeforeStartHasEmptyPartials(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val gateMutex = Mutex()
            gateMutex.lock()
            val core = newCore(scope, gate = gateMutex)
            core.request(ScanCoordinator.Trigger.MANUAL)
            core.cancelCurrent()
            val failed = awaitState(core) { it is ScanCoordinator.RunState.Failed }
                as ScanCoordinator.RunState.Failed
            assertEquals(ScanCoordinator.FailureKind.CANCELLED, failed.kind)
            assertTrue(failed.partialDangers.isEmpty())
            assertEquals(0, failed.partialAppsChecked)
            gateMutex.unlock()
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun awaitTerminalReturnsCompletedReport() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gate = fake.gateNext()
            val core = newCore(scope, fake = fake)

            val runId = core.request(ScanCoordinator.Trigger.SCHEDULED)
            val terminal = async { core.awaitTerminal(runId) }
            delay(150)
            assertFalse(terminal.isCompleted)

            gate.complete(Unit)
            val result = withTimeout(5_000) { terminal.await() }
            assertTrue(result is ScanCoordinator.RunState.Done)
            assertEquals(runId, (result as ScanCoordinator.RunState.Done).runId)
            assertEquals(100, result.report.score)
        } finally {
            scope.cancel()
        }
    }

    // -- v2.1.7: no repeat scans, stop is final (Jit 19:06 IST) --

    @Test
    fun automaticRequestCannotReviveStoppedScan() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gate = fake.gateNext()
            // Production wiring: cancelCurrent records CANCELLED
            // synchronously, which arms stop suppression in the
            // schedule store; the automatic gate then refuses.
            // Model that chain here.
            val attempts = CopyOnWriteArrayList<ScanCoordinator.FailureKind?>()
            val core = newCore(
                scope, fake = fake,
                automaticAllowed = {
                    attempts.none { it == ScanCoordinator.FailureKind.CANCELLED }
                },
                recordAttempt = { kind -> attempts.add(kind) },
            )
            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(runId > 0)
            awaitState(core) { it is ScanCoordinator.RunState.Running }

            // User stops the scan; the job is cancelling (gate
            // still closed, so the fake is mid-run).
            core.cancelCurrent()
            // An automatic trigger arriving now must NOT revive it.
            assertEquals(
                ScanCoordinator.SUPPRESSED,
                core.request(ScanCoordinator.Trigger.SCHEDULED),
            )
            assertEquals(
                ScanCoordinator.SUPPRESSED,
                core.request(ScanCoordinator.Trigger.APP_OPEN),
            )
            gate.complete(Unit)
            awaitInactive(core)
            // Only the original manual run ever executed.
            assertEquals(
                listOf(ScanCoordinator.Trigger.MANUAL),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun manualRequestStillRevivesAfterStop() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gate = fake.gateNext()
            val core = newCore(scope, fake = fake)
            core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { it is ScanCoordinator.RunState.Running && it.checkedCount == 1 }
            core.cancelCurrent()
            // Explicit manual request may queue behind the cancel.
            val second = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(second > 0)
            gate.complete(Unit)
            withTimeout(5_000) { core.awaitInactive() }
            assertEquals(
                listOf(
                    ScanCoordinator.Trigger.MANUAL,
                    ScanCoordinator.Trigger.MANUAL,
                ),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun manualRequestAfterCancelBeforeFirstDispatchIsNotLost() = kotlinx.coroutines.test.runTest {
        val dispatcher = kotlinx.coroutines.test.StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val fake = FakeScan()
            val core = newCore(scope, fake = fake)
            core.request(ScanCoordinator.Trigger.MANUAL)
            core.cancelCurrent()
            val second = core.request(ScanCoordinator.Trigger.MANUAL)
            testScheduler.advanceUntilIdle()
            assertEquals(listOf(ScanCoordinator.Trigger.MANUAL), fake.invocations.toList())
            assertEquals(second, (core.state.value as ScanCoordinator.RunState.Done).runId)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun skippedScheduledFollowUpUnblocksItsTerminalWaiter() = kotlinx.coroutines.test.runTest {
        val dispatcher = kotlinx.coroutines.test.StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val fake = FakeScan()
            val held = fake.gateNext()
            var allowed = true
            val core = newCore(scope, fake = fake, automaticAllowed = { allowed })
            val first = core.request(ScanCoordinator.Trigger.MANUAL)
            testScheduler.runCurrent()
            val scheduled = core.request(ScanCoordinator.Trigger.SCHEDULED)
            val waiter = async { core.awaitTerminal(scheduled) }
            testScheduler.runCurrent()
            assertFalse(waiter.isCompleted)
            allowed = false
            held.complete(Unit)
            testScheduler.advanceUntilIdle()
            val terminal = withTimeout(1_000) { waiter.await() } as ScanCoordinator.RunState.Done
            assertEquals(first, terminal.runId)
            assertEquals(listOf(ScanCoordinator.Trigger.MANUAL), fake.invocations.toList())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun completedScanStartsNoSecondScanWhenGateCloses() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val gate = fake.gateNext()
            var allowed = true
            val core = newCore(
                scope, automaticAllowed = { allowed }, fake = fake,
            )
            core.request(ScanCoordinator.Trigger.SCHEDULED)
            awaitState(core) { it is ScanCoordinator.RunState.Running }
            // A second scheduled request queues as pending while
            // the first runs…
            core.request(ScanCoordinator.Trigger.SCHEDULED)
            // …but by completion the schedule gate has closed
            // (the completed scan recorded its finish), so the
            // queued automatic request must not start a new scan.
            allowed = false
            gate.complete(Unit)
            awaitInactive(core)
            assertEquals(
                listOf(ScanCoordinator.Trigger.SCHEDULED),
                fake.invocations.toList(),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun terminalOutcomesAreRecordedForSuppression() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val attempts = CopyOnWriteArrayList<ScanCoordinator.FailureKind?>()
            val fake = FakeScan()
            val core = newCore(
                scope, fake = fake,
                recordAttempt = { kind -> attempts.add(kind) },
            )
            // Completed run records null (success).
            core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
            awaitInactive(core)
            assertEquals(listOf<ScanCoordinator.FailureKind?>(null), attempts.toList())

            // Failed run records SCAN_FAILED.
            attempts.clear()
            fake.failure = RuntimeException("boom")
            core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { it is ScanCoordinator.RunState.Failed }
            awaitInactive(core)
            assertEquals(
                listOf<ScanCoordinator.FailureKind?>(
                    ScanCoordinator.FailureKind.SCAN_FAILED,
                ),
                attempts.toList(),
            )

            // Stopped run records CANCELLED.
            attempts.clear()
            fake.failure = null
            val gate = fake.gateNext()
            core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) { it is ScanCoordinator.RunState.Running }
            core.cancelCurrent()
            gate.complete(Unit)
            awaitInactive(core)
            assertTrue(
                attempts.contains(ScanCoordinator.FailureKind.CANCELLED),
            )
        } finally {
            scope.cancel()
        }
    }

    /**
     * v2.1.8 Problem 2 (Jit, 22:17 IST): a notification tap
     * recreates the UI layer, which re-issues an APP_OPEN
     * request while a scan runs. That request must never
     * cancel or restart the running scan: the same run keeps
     * running and the scan body executes exactly once.
     */
    @Test
    fun appOpenRequestWhileRunningNeverCancelsScan() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            // Production gate: due before the scan, no longer
            // due after it completes (recordFullScan) — so a
            // coalesced APP_OPEN drains to a skip, never a
            // second scan.
            val core = newCore(
                scope,
                automaticAllowed = { fake.invocations.isEmpty() },
                fake = fake,
            )
            val gate = fake.gateNext()
            val firstId = core.request(ScanCoordinator.Trigger.MANUAL)
            val running = awaitState(core) {
                it is ScanCoordinator.RunState.Running
            } as ScanCoordinator.RunState.Running
            assertEquals(firstId, running.runId)

            // Simulated notification-tap recreation: a fresh
            // APP_OPEN request lands mid-scan.
            core.request(ScanCoordinator.Trigger.APP_OPEN)
            delay(150)

            val still = core.state.value as ScanCoordinator.RunState.Running
            assertEquals("same run survives the tap", firstId, still.runId)
            assertTrue(core.isActive())

            gate.complete(Unit)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
            awaitInactive(core)
            assertEquals(
                "scan body ran exactly once",
                1, fake.invocations.size,
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun launcherAndNotificationAttachEvenWhenScheduleRemainsDue() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val held = fake.gateNext()
            val shellRequests = CopyOnWriteArrayList<Long>()
            val core = newCore(scope, fake = fake, shell = { _, runId -> shellRequests += runId })
            val runId = core.request(ScanCoordinator.Trigger.MANUAL)
            val running = awaitState(core) {
                it is ScanCoordinator.RunState.Running && it.checkedCount == 1
            }
            repeat(3) {
                assertEquals(runId, core.request(ScanCoordinator.Trigger.APP_OPEN))
                assertEquals(runId, core.request(ScanCoordinator.Trigger.FIRST_LAUNCH))
            }
            assertEquals(running, core.state.value)
            assertEquals(listOf(runId), shellRequests.toList())
            held.complete(Unit)
            withTimeout(5_000) { core.awaitInactive() }
            assertEquals(listOf(ScanCoordinator.Trigger.MANUAL), fake.invocations.toList())
            assertEquals(runId, (core.state.value as ScanCoordinator.RunState.Done).runId)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun staleNotificationCancelCannotStopDifferentRun() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val core = newCore(scope, fake = fake)
            val firstId = core.request(ScanCoordinator.Trigger.MANUAL)
            withTimeout(5_000) { core.awaitInactive() }
            val held = fake.gateNext()
            val secondId = core.request(ScanCoordinator.Trigger.MANUAL)
            awaitState(core) {
                it is ScanCoordinator.RunState.Running && it.runId == secondId && it.checkedCount == 1
            }
            var checkpointClears = 0
            core.cancelCurrent(firstId) { checkpointClears++ }
            assertEquals(secondId, (core.state.value as ScanCoordinator.RunState.Running).runId)
            assertEquals(0, checkpointClears)
            core.cancelCurrent(secondId) { checkpointClears++ }
            assertEquals(secondId, (core.state.value as ScanCoordinator.RunState.Failed).runId)
            assertEquals(1, checkpointClears)
            held.complete(Unit)
            withTimeout(5_000) { core.awaitInactive() }
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun stickyRecoveryRequiresCheckpointAndDoesNotRestartItsShell() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            var hasCheckpoint = false
            val shellRequests = CopyOnWriteArrayList<Long>()
            val core = newCore(
                scope, fake = fake, resumeAvailable = { hasCheckpoint },
                shell = { _, id -> shellRequests += id },
            )
            val trigger = ScanCoordinator.Trigger.APP_OPEN
            assertEquals(
                ScanCoordinator.SUPPRESSED,
                core.request(trigger, checkpointOnly = true, startShell = false),
            )
            hasCheckpoint = true
            val runId = core.request(trigger, checkpointOnly = true, startShell = false)
            assertTrue(runId > 0)
            withTimeout(5_000) { core.awaitInactive() }
            assertEquals(listOf(trigger), fake.invocations.toList())
            assertTrue(shellRequests.isEmpty())
        } finally {
            scope.cancel()
        }
    }

    /**
     * v2.1.8 Problem 3 (Jit, 22:18 IST): with a resumable
     * checkpoint, an automatic APP_OPEN trigger runs even
     * when the 14-day schedule is not due — reopening the
     * app resumes the interrupted scan. Without a
     * checkpoint the schedule gate still suppresses it.
     */
    @Test
    fun resumeCheckpointBypassesAutomaticGate() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            var resumable = false
            val core = newCore(
                scope,
                automaticAllowed = { false },
                resumeAvailable = { resumable },
                fake = fake,
            )
            assertEquals(
                ScanCoordinator.SUPPRESSED,
                core.request(ScanCoordinator.Trigger.APP_OPEN),
            )
            resumable = true
            val runId = core.request(ScanCoordinator.Trigger.APP_OPEN)
            assertTrue(runId != ScanCoordinator.SUPPRESSED)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
            awaitInactive(core)
            assertEquals(1, fake.invocations.size)
        } finally {
            scope.cancel()
        }
    }

    /**
     * Jit's 14-day guarantee (10 Dec 2026 00:13 IST): after a
     * completed full scan, NO automatic path starts another
     * full scan before 14 days — app open, first-launch and
     * scheduled wakeups are all suppressed while the schedule
     * says not-due (the schedule clock runs from the last
     * COMPLETED full scan; see ScanScheduleTest). Manual
     * Scan now always runs. A checkpoint resume is the one
     * automatic exception, and it completes the SAME scan.
     */
    @Test
    fun fourteenDayGuaranteeAutomaticSuppressedManualRuns() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeScan()
            val core = newCore(
                scope,
                automaticAllowed = { false }, // last full scan < 14 days ago
                resumeAvailable = { false },
                fake = fake,
            )
            for (trigger in listOf(
                ScanCoordinator.Trigger.APP_OPEN,
                ScanCoordinator.Trigger.FIRST_LAUNCH,
                ScanCoordinator.Trigger.SCHEDULED,
            )) {
                assertEquals(
                    "$trigger must be suppressed inside 14 days",
                    ScanCoordinator.SUPPRESSED,
                    core.request(trigger),
                )
            }
            assertEquals(0, fake.invocations.size)

            // Manual Scan now remains available anytime.
            val manualId = core.request(ScanCoordinator.Trigger.MANUAL)
            assertTrue(manualId != ScanCoordinator.SUPPRESSED)
            awaitState(core) { it is ScanCoordinator.RunState.Done }
            awaitInactive(core)
            assertEquals(1, fake.invocations.size)
        } finally {
            scope.cancel()
        }
    }
}
