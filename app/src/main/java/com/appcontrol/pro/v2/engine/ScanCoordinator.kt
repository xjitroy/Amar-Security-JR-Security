package com.appcontrol.pro.v2.engine

import android.util.Log
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.ScanReport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Process-wide single-flight gate for everything that scans or writes
 * scan state (full scans, single-package install checks,
 * report merges, snapshot replacement). WorkManager workers run in the
 * app process, so one mutex serializes them all and removes the
 * read-modify-write races between a running full scan and a background
 * install check (verdict cache / report / snapshot). The notification
 * dedupe store has its own lock inside DangerNotifierCore and never
 * acquires this gate, so lock ordering is safe.
 */
object ScanGate {
    val mutex = Mutex()

    suspend fun <T> withLock(block: suspend () -> T): T = mutex.withLock { block() }
}

/** Result of one executed full scan (report + up-to-date label). */
internal data class ScanOutcome(val report: ScanReport, val upToDate: Boolean)

/**
 * A scan cancelled mid-run, carrying the findings produced so far
 * (v2.1.3) so the terminal Failed state can show them as partial
 * results instead of discarding them.
 */
internal class ScanCancelledException(
    val partialDangers: List<Danger>,
    val appsChecked: Int,
    val totalApps: Int,
) : CancellationException("Scan cancelled")

/** A scan that failed mid-run, carrying its partial findings (v2.1.3). */
internal class PartialScanException(
    val partialDangers: List<Danger>,
    val appsChecked: Int,
    val totalApps: Int,
    cause: Throwable,
) : Exception(cause)

/**
 * Live-findings accumulator for one scan run (v2.1.3).
 *
 * Two feeds reconcile into the one list every surface shows:
 *  - streamed detections (per-app heuristics, offline matches,
 *    behavior findings) land the moment they are found, through
 *    [displayFilter] — the same display policy the final report
 *    applies, so a finding the final pass would suppress (core
 *    system-app warning, non-threat-marked detection) never
 *    appears live and then vanishes at completion;
 *  - each completed scan stage emits a policy-applied report
 *    (heuristic report, offline report): adopting it as the base
 *    folds in stage-level refinements (OEM warning merge,
 *    generated excessive-permission warnings, escalations) and
 *    drops streamed entries the stage pass superseded.
 *
 * Streamed detections after the latest stage report overlay the
 * base by danger id (a mid-run escalation replaces its earlier
 * form). Pure and unit-tested; the Android/policy seams live in
 * [displayFilter].
 */
internal class LiveDangerAccumulator(
    private val displayFilter: (List<Danger>) -> List<Danger> = { it },
) {
    private var base: List<Danger> = emptyList()
    private var baseSignature: String = ""
    private val streamed = LinkedHashMap<String, Danger>()
    private var cached: List<Danger> = emptyList()

    /** Adds one streamed detection batch (already trusted/OEM-gated by the engine). */
    fun onDetections(batch: List<Danger>) {
        if (batch.isEmpty()) return
        var changed = false
        for (danger in displayFilter(batch)) {
            if (streamed[danger.id] != danger) {
                streamed[danger.id] = danger
                changed = true
            }
        }
        if (changed) cached = merge()
    }

    /**
     * Adopts a completed stage's report as the base list.
     * Progress-only updates carry an empty report
     * (appsScanned = 0) and are ignored; re-emitting the same
     * stage report (offline progress reuses the heuristic
     * report) is a no-op.
     */
    fun onStageReport(report: ScanReport) {
        if (report.appsScanned <= 0) return
        val signature = signatureOf(report.dangers)
        if (signature == baseSignature) return
        base = report.dangers
        baseSignature = signature
        streamed.clear()
        cached = base
    }

    /** The current live list: stage base overlaid with newer streamed detections. */
    fun snapshot(): List<Danger> = cached

    private fun merge(): List<Danger> {
        if (streamed.isEmpty()) return base
        val merged = LinkedHashMap<String, Danger>()
        for (danger in base) merged[danger.id] = danger
        for (danger in streamed.values) merged[danger.id] = danger
        return merged.values.toList()
    }

    private fun signatureOf(dangers: List<Danger>): String =
        dangers.joinToString("|") { "${it.id}:${it.severity}:${it.evidence.hashCode()}" }
}

/**
 * Single-flight scan pipeline shared by every trigger (Jit 18:56):
 * first launch, every app open, manual Smart Scan, Smart Run schedule,
 * new-app install/update, and danger-detection re-scans. Concurrent
 * requests coalesce: while a scan runs, further requests set a pending
 * flag and exactly one follow-up scan runs afterwards.
 *
 * v2.1.2 (manual-tap fix): execution is owned by the coordinator, not
 * by [ScanService]. An accepted request flips [state] to Running
 * synchronously (visible feedback in the same frame), then the scan
 * job *waits* for [ScanGate] instead of dropping the request when a
 * background worker momentarily holds the gate. The foreground
 * service is a best-effort shell (progress notification + swipe-away
 * survival); its failure is logged and never blocks or swallows the
 * scan. A scan that cannot start or cannot finish lands in
 * [RunState.Failed] — never a silent no-op.
 *
 * Every-open scans stay fast: offline verdicts are memoized per unchanged
 * APK, so a repeat open mostly refreshes signals/findings. When the
 * package set is unchanged and the last scan is very recent, the run is
 * labeled up-to-date instead of pretending heavy work happened.
 */
object ScanCoordinator {

    enum class Trigger { FIRST_LAUNCH, APP_OPEN, MANUAL, SCHEDULED, PACKAGE_CHANGE, DANGER }

    /** Why a run failed; the UI maps each kind to localized copy. */
    enum class FailureKind { START_FAILED, SCAN_FAILED, CANCELLED }

    sealed interface RunState {
        data object Idle : RunState
        data class Running(
            val trigger: Trigger,
            val progressLabel: String?,
            /** Per-app progress (Jit 23:42: counts 50, 51, 52…). */
            val checkedCount: Int = 0,
            val totalCount: Int = 0,
            /**
             * Distinct dangers detected so far this run. Always
             * equals [liveDangers].size (v2.1.3): the notification,
             * the score ring and the threats section read the same
             * list, so their counts cannot disagree.
             */
            val threatsFound: Int = 0,
            /** App being checked right now (v2.1.2 live progress). */
            val currentAppLabel: String? = null,
            /** Monotonic id of the accepted request this state belongs to. */
            val runId: Long = 0L,
            /**
             * Dangers found so far this run (v2.1.3 live threats):
             * streamed detections through the same display policy
             * the final report applies (system-app rule + non-threat
             * suppression), reconciled with each completed scan
             * stage's policy-applied report. The dashboard renders
             * these as live threat boxes while the scan runs.
             */
            val liveDangers: List<Danger> = emptyList(),
            /**
             * v2.1.8: this run resumed an interrupted full
             * scan from its checkpoint (within 24 h). The
             * dashboard labels it honestly ("Resumed scan").
             */
            val resumed: Boolean = false,
        ) : RunState
        data class Done(
            val report: ScanReport,
            val upToDate: Boolean,
            val runId: Long = 0L,
        ) : RunState
        data class Failed(
            val message: String,
            val kind: FailureKind = FailureKind.SCAN_FAILED,
            val runId: Long = 0L,
            /**
             * Findings the run had already produced when it stopped
             * (v2.1.3): shown honestly as "results so far" instead
             * of falling back to the previous report. Empty when
             * the scan never got going.
             */
            val partialDangers: List<Danger> = emptyList(),
            /** Apps fully checked before the run stopped. */
            val partialAppsChecked: Int = 0,
            /** Total apps the run was checking (0 = unknown). */
            val partialTotalApps: Int = 0,
        ) : RunState
    }

    /** Returned by [requestScan] when an automatic trigger is gated off. */
    const val SUPPRESSED: Long = -1L

    /**
     * v2.1.8 full-scan checkpoint store (Jit, 22:18 IST):
     * an interrupted full scan resumes within 24 h instead of
     * restarting from zero; a manual Stop clears it.
     */
    private val checkpointStore: FullScanCheckpointStore by lazy {
        FullScanCheckpointStore(
            java.io.File(AppGraph.appContext.filesDir, "full_scan_checkpoint.json"),
        )
    }

    private fun resumableCheckpoint(): FullScanCheckpoint? =
        runCatching { checkpointStore.loadResumable(System.currentTimeMillis()) }
            .getOrNull()

    private val core = ScanCoordinatorCore(
        gate = ScanGate.mutex,
        resumeAvailable = { resumableCheckpoint() != null },
        automaticAllowed = {
            // Fail-closed (v2.1.7): a schedule-read error must never
            // turn into "scan now" — that default fed the repeat
            // loop Jit reported. Manual scans bypass this gate.
            runCatching {
                com.appcontrol.pro.v2.platform.ScanScheduleStore
                    .automaticScanAllowedNow(AppGraph.appContext)
            }.getOrDefault(false)
        },
        recordAttempt = { kind ->
            // Stop/failure suppression bookkeeping (v2.1.7): the
            // schedule store remembers the last stopped/failed
            // attempt so automatic triggers back off instead of
            // restarting the scan Jit just stopped.
            runCatching {
                val store = com.appcontrol.pro.v2.platform
                    .ScanScheduleStore(AppGraph.appContext)
                when (kind) {
                    FailureKind.CANCELLED ->
                        store.recordStopped(System.currentTimeMillis())
                    FailureKind.SCAN_FAILED, FailureKind.START_FAILED ->
                        store.recordFailedAttempt(System.currentTimeMillis())
                    null -> Unit // completion records via recordFullScan
                }
            }
        },
        startForegroundShell = { trigger, runId ->
            ScanService.start(AppGraph.appContext, trigger, runId)
        },
        runScan = { trigger, runId, emitProgress ->
            executeScan(trigger, runId, emitProgress)
        },
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
        log = { message, error ->
            if (error != null) Log.e(TAG, message, error) else Log.w(TAG, message)
        },
    )

    val state: StateFlow<RunState> = core.state

    /**
     * Requests a scan; coalesces with any in-flight scan.
     *
     * Automatic triggers (APP_OPEN / SCHEDULED / FIRST_LAUNCH) run only
     * when the full-scan schedule allows (default every 14 days, battery
     * not critically low) — opening the app shows the last report
     * instead of rescanning. Manual, danger and package-change scans
     * always run immediately, regardless of interval state.
     *
     * Accepted requests set [state] to Running synchronously, before
     * this function returns. Returns the accepted run id, or
     * [SUPPRESSED] when an automatic trigger is gated off.
     */
    fun requestScan(trigger: Trigger): Long = core.request(trigger)

    /** Sticky service recreation resumes only interrupted work, never starts a new scan. */
    fun resumeFromServiceRestart(): Long = core.request(
        Trigger.APP_OPEN, checkpointOnly = true, startShell = false,
    )

    /** True while a scan job is running or queued behind [ScanGate]. */
    fun isActive(): Boolean = core.isActive()

    /**
     * Suspends until the run with [runId] (or a later coalesced run)
     * reaches Done/Failed. Returns the terminal state. Used by
     * SmartRunWorker, which delegates its full scan to the coordinator
     * instead of holding [ScanGate] invisibly.
     */
    suspend fun awaitTerminal(runId: Long): RunState = core.awaitTerminal(runId)

    /**
     * Suspends until no scan job is active (including a queued
     * follow-up draining after a terminal state), without polling.
     */
    suspend fun awaitInactive() = core.awaitInactive()

    /**
     * Cancels the running scan (progress-notification Cancel
     * action / Stop buttons). v2.1.8: a manual Stop is user
     * intent — it clears the resumable checkpoint, so
     * reopening the app never auto-resumes a stopped scan.
     * Interruption (kill/crash) keeps the checkpoint.
     */
    fun cancelCurrent(expectedRunId: Long? = null) {
        core.cancelCurrent(expectedRunId) { runCatching { checkpointStore.clear() } }
    }

    /**
     * Legacy entry point kept for compatibility: execution is owned by
     * [requestScan] since v2.1.2; the service is a shell only.
     */
    fun executeFromService(trigger: Trigger) {
        requestScan(trigger)
    }

    /** One full scan: engine stream + completion bookkeeping. */
    private suspend fun executeScan(
        trigger: Trigger,
        runId: Long,
        emitProgress: (RunState.Running) -> Unit,
    ): ScanOutcome {
        val upToDate = trigger == Trigger.APP_OPEN && isUpToDate()
        // Real-time threat alerts (Jit 22:14): dangers notify the moment
        // they are detected mid-scan, not at completion. Dedupe in
        // DangerNotifier prevents a second alert at completion.
        // v2.1.3: the same detections feed the live list every
        // surface renders (notification count, ring, threat boxes),
        // through the display policy the final report applies — so
        // the live list and the final list cannot contradict.
        val hashCache = mutableMapOf<String, String?>()
        val accumulator = LiveDangerAccumulator(
            displayFilter = { batch -> filterForLiveDisplay(batch, hashCache) },
        )
        var report: ScanReport? = null
        var maxChecked = 0
        var maxTotal = 0
        var stageAppsScanned = 0
        fun partialAppsChecked(): Int = maxOf(stageAppsScanned, maxChecked)
        // v2.1.8: resume an interrupted full scan from its
        // checkpoint when one exists inside the 24 h window.
        // The engine skips checked packages, appends new
        // apps, and persists fresh checkpoints as it runs.
        val checkpoint = resumableCheckpoint()
        val resumed = checkpoint != null
        try {
            AppGraph.scanEngine.scanFlow(
                onDetection = { dangers ->
                    accumulator.onDetections(dangers)
                    com.appcontrol.pro.v2.platform.DangerNotifier.onDangersAsync(
                        AppGraph.appContext, dangers, DangerSource.SCAN_STREAM,
                    )
                },
                resume = checkpoint,
                onCheckpoint = { snapshot ->
                    runCatching { checkpointStore.save(snapshot) }
                },
            ).collect { update ->
                accumulator.onStageReport(update.report)
                if (update.report.appsScanned > 0) {
                    stageAppsScanned = update.report.appsScanned
                }
                if (update.totalCount > 0) {
                    maxTotal = maxOf(maxTotal, update.totalCount)
                    maxChecked = maxOf(maxChecked, update.checkedCount)
                }
                val live = accumulator.snapshot()
                emitProgress(
                    RunState.Running(
                        trigger = trigger,
                        progressLabel = update.progressLabel,
                        checkedCount = update.checkedCount,
                        totalCount = update.totalCount,
                        threatsFound = live.size,
                        currentAppLabel = update.currentApp,
                        runId = runId,
                        liveDangers = live,
                        resumed = resumed,
                    ),
                )
                report = update.report
            }
        } catch (e: CancellationException) {
            // Manual stop (the only cancellation source):
            // the checkpoint goes with it — no auto-resume.
            runCatching { checkpointStore.clear() }
            throw ScanCancelledException(
                accumulator.snapshot(), partialAppsChecked(), maxTotal,
            )
        } catch (e: Throwable) {
            throw PartialScanException(
                accumulator.snapshot(), partialAppsChecked(), maxTotal, e,
            )
        }
        var finalReport = report ?: error("Scan did not produce a report")
        // Summary truth (Jit, 9 Dec 2026): a completed scan that
        // checked apps never reports "0 apps checked" — fall
        // back to the progress-tracked checked count.
        if (finalReport.appsScanned <= 0 && partialAppsChecked() > 0) {
            finalReport = finalReport.copy(appsScanned = partialAppsChecked())
        }
        // Completion: notify anything new/changed the stream missed and
        // resolve dangers that are gone (recurrence will notify again).
        runCatching {
            com.appcontrol.pro.v2.platform.DangerNotifier.onScanCompleted(
                AppGraph.appContext, finalReport,
            )
        }
        runCatching {
            com.appcontrol.pro.v2.platform.ScanScheduleStore(AppGraph.appContext)
                .recordFullScan(finalReport.scannedAtMs, finalReport.appsScanned)
        }
        // A completed (possibly resumed) full scan clears
        // its checkpoint; the schedule above already moved.
        runCatching { checkpointStore.clear() }
        return ScanOutcome(finalReport, upToDate)
    }

    /**
     * Display policy for streamed detections (v2.1.3): the same
     * gates the final report applies — the system-app rule
     * ([ThreatPolicy.filter]: core system apps silent for
     * permissions, malware always listed) and non-threat
     * suppression (package + detection + APK hash). The engine
     * already applied the trusted-apps and OEM gates before
     * streaming, and stage reports arrive fully policy-applied, so
     * the live list matches the final list instead of showing
     * findings that vanish at completion. Marks reload per batch
     * so a mark made mid-scan suppresses later re-emissions at
     * the source. Mirrors DangerNotifier's alerting boundary.
     */
    private fun filterForLiveDisplay(
        batch: List<Danger>,
        hashCache: MutableMap<String, String?>,
    ): List<Danger> {
        if (batch.isEmpty()) return batch
        val changeable = runCatching {
            AppGraph.shizukuManager.status.value is
                com.appcontrol.pro.privileged.ShizukuStatus.Connected
        }.getOrDefault(false)
        // #16: single-signal findings never stream as live
        // threats (they land as info notes in the final report).
        val afterSystem = TwoSignalGate.apply(
            ThreatPolicy.filter(batch, changeable),
        ).dangers
        val marks = runCatching {
            com.appcontrol.pro.v2.platform.NonThreatStore(AppGraph.appContext).load()
        }.getOrDefault(emptyList())
        if (marks.isEmpty()) return afterSystem
        return afterSystem.filterNot { danger ->
            if (!NonThreatLogic.hasMarkFor(danger, marks)) {
                false
            } else {
                val pkg = danger.app?.packageName
                val hash = if (pkg == null) {
                    null
                } else {
                    hashCache.getOrPut(pkg) {
                        runCatching {
                            val sourceDir = AppGraph.appContext.packageManager
                                .getApplicationInfo(pkg, 0).sourceDir
                            com.appcontrol.pro.v2.data.ApkHashing
                                .sha256Hex(java.io.File(sourceDir))
                        }.getOrNull()
                    }
                }
                NonThreatLogic.isSuppressed(danger, marks, hash)
            }
        }
    }

    /**
     * True when the installed-package set (name + version + update time)
     * matches the persisted snapshot and the last scan finished < 30 min
     * ago. The scan still runs (findings refresh), it is just labeled
     * up-to-date and reuses memoized offline verdicts.
     */
    private suspend fun isUpToDate(): Boolean = runCatching {
        val last = AppGraph.db.latestScanReport() ?: return false
        if (System.currentTimeMillis() - last.scannedAtMs > UP_TO_DATE_WINDOW_MS) return false
        val snapshot = AppGraph.db.snapshotStore.loadAll()
        if (snapshot.isEmpty()) return false
        val apps = AppGraph.inventory.listApps()
        if (apps.size != snapshot.size) return false
        apps.all { app ->
            val entry = snapshot[app.packageName] ?: return false
            entry.versionCode == app.versionCode && entry.lastUpdateMs == app.lastUpdateMs
        }
    }.getOrDefault(false)

    private const val UP_TO_DATE_WINDOW_MS = 30L * 60 * 1000
    private const val TAG = "ScanCoordinator"
}

/**
 * Testable core of [ScanCoordinator]: single-flight queueing, interval
 * gating, gate waiting and failure surfacing, with Android/engine
 * seams injected. See ScanCoordinatorCoreTest for the regression
 * contract (manual bypass, re-run after completion, visible failure,
 * gate-contention survival).
 */
internal class ScanCoordinatorCore(
    private val gate: Mutex,
    private val automaticAllowed: () -> Boolean,
    /**
     * v2.1.8: a resumable full-scan checkpoint exists
     * (interrupted scan inside its 24 h window). Automatic
     * triggers may run to RESUME it even when the 14-day
     * schedule is not due — reopening the app continues the
     * interrupted scan instead of ignoring it.
     */
    private val resumeAvailable: () -> Boolean = { false },
    private val startForegroundShell: (ScanCoordinator.Trigger, Long) -> Unit,
    private val runScan: suspend (
        ScanCoordinator.Trigger,
        Long,
        (ScanCoordinator.RunState.Running) -> Unit,
    ) -> ScanOutcome,
    private val scope: CoroutineScope,
    private val log: (String, Throwable?) -> Unit = { _, _ -> },
    private val launchJob: (suspend () -> Unit) -> Job = { block -> scope.launch { block() } },
    /**
     * Terminal-outcome bookkeeping (v2.1.7): null = completed,
     * otherwise the failure kind. Feeds stop/failure suppression
     * so an automatic trigger never restarts a stopped scan.
     */
    private val recordAttempt: (ScanCoordinator.FailureKind?) -> Unit = {},
) {

    private data class PendingRequest(val trigger: ScanCoordinator.Trigger, val runId: Long)

    private val lock = Any()
    private var runIdCounter: Long = 0L
    private var pending: PendingRequest? = null
    private var cancelRequested: Boolean = false

    private val activeJobState = MutableStateFlow<Job?>(null)
    private var activeJob: Job?
        get() = activeJobState.value
        set(value) { activeJobState.value = value }

    private val _state =
        MutableStateFlow<ScanCoordinator.RunState>(ScanCoordinator.RunState.Idle)
    val state: StateFlow<ScanCoordinator.RunState> = _state.asStateFlow()

    fun request(
        trigger: ScanCoordinator.Trigger,
        checkpointOnly: Boolean = false,
        startShell: Boolean = true,
    ): Long {
        // Foregrounding / recreating the UI is an observer attach, not a
        // second scan request. Check before storage reads and again under
        // the enqueue lock, covering a run started while checking the schedule.
        if (trigger.isAppAttach) {
            synchronized(lock) { attachToCurrent() }?.let { return it }
        }
        // Full-scan schedule (Jit, 8 Dec 00:13): automatic triggers
        // run only when due (default every 14 days) and battery is
        // not critically low. Manual/danger scans always run.
        if ((checkpointOnly || (trigger.isAutomatic && !automaticAllowed())) &&
            !resumeAvailable()
        ) {
            log("Automatic scan suppressed ($trigger): interval not due or battery low", null)
            return ScanCoordinator.SUPPRESSED
        }
        var shellRunId: Long? = null
        val runId: Long
        synchronized(lock) {
            if (trigger.isAppAttach) attachToCurrent()?.let { return it }
            val job = activeJob
            if (job != null && cancelRequested && trigger.isAutomatic) {
                // v2.1.7: an automatic trigger must never revive a
                // scan the user just stopped. Only an explicit
                // manual/danger request may queue behind a cancel.
                log("Automatic scan suppressed ($trigger): scan was stopped", null)
                return ScanCoordinator.SUPPRESSED
            }
            runId = ++runIdCounter
            if (job != null) {
                // A fresh explicit request after Cancel revives the
                // queue: the cancelling job's completion relaunches
                // this request instead of dropping it.
                cancelRequested = false
                pending = mergePending(pending, PendingRequest(trigger, runId))
                shellRunId = runId
            } else {
                cancelRequested = false
                // Visible feedback first: Running is set synchronously,
                // before the job waits for the gate or the shell starts.
                _state.value = ScanCoordinator.RunState.Running(
                    trigger = trigger,
                    progressLabel = null,
                    runId = runId,
                )
                if (startJob(PendingRequest(trigger, runId))) shellRunId = runId
            }
        }
        // Foreground shell (progress notification + swipe-away
        // survival) is best-effort: a refused FGS start is logged and
        // the scan still runs in-process. Never a silent no-op.
        shellRunId?.takeIf { startShell }?.let { id ->
            runCatching { startForegroundShell(trigger, id) }
                .onFailure { error ->
                    log(
                        "Foreground scan shell failed to start (trigger=$trigger, run=$id); " +
                            "scan continues in-process",
                        error,
                    )
                }
        }
        return runId
    }

    /** Start and own a job under [lock], including cancellation before the body runs. */
    private fun startJob(req: PendingRequest): Boolean {
        val job = runCatching { launchJob { executeLoop(req) } }
            .onFailure { error ->
                log("Scan job could not start (trigger=${req.trigger}, run=${req.runId})", error)
                _state.value = ScanCoordinator.RunState.Failed(
                    message = "Scan could not start: ${error.message ?: "unknown error"}",
                    kind = ScanCoordinator.FailureKind.START_FAILED,
                    runId = req.runId,
                )
                recordAttempt(ScanCoordinator.FailureKind.START_FAILED)
            }.getOrNull()
        activeJob = job
        if (job == null) return false
        job.invokeOnCompletion {
            synchronized(lock) {
                if (activeJob !== job) return@synchronized
                val queued = pending
                pending = null
                if (queued != null && !cancelRequested) {
                    if (queued.trigger.isAutomatic && !automaticAllowed() && !resumeAvailable()) {
                        activeJob = null
                        log(
                            "Skipping queued automatic scan (${queued.trigger}, " +
                                "run=${queued.runId}): interval not due",
                            null,
                        )
                    } else {
                        _state.value = ScanCoordinator.RunState.Running(
                            trigger = queued.trigger,
                            progressLabel = null,
                            runId = queued.runId,
                        )
                        startJob(queued)
                    }
                } else {
                    activeJob = null
                }
            }
        }
        return true
    }

    /** Call while holding [lock]. Terminal state can briefly precede job completion. */
    private fun attachToCurrent(): Long? {
        if (activeJob == null) return null
        if (cancelRequested) return ScanCoordinator.SUPPRESSED
        return when (val current = _state.value) {
            is ScanCoordinator.RunState.Running -> current.runId
            is ScanCoordinator.RunState.Done -> current.runId
            is ScanCoordinator.RunState.Failed -> current.runId
            ScanCoordinator.RunState.Idle -> null
        }
    }

    fun isActive(): Boolean = activeJob != null

    /** Wait for both the current job and any queued follow-up, without polling. */
    suspend fun awaitInactive() {
        activeJobState.first { it == null }
    }

    suspend fun awaitTerminal(runId: Long): ScanCoordinator.RunState {
        if (runId == ScanCoordinator.SUPPRESSED) return _state.value
        // A queued automatic request can be skipped without another
        // progress emission. Observe ownership as well as report state.
        return combine(_state, activeJobState) { current, job ->
            val terminalRunId = when (current) {
                is ScanCoordinator.RunState.Done -> current.runId
                is ScanCoordinator.RunState.Failed -> current.runId
                else -> null
            }
            current.takeIf { terminalRunId != null && (terminalRunId >= runId || job == null) }
        }.filterNotNull().first()
    }

    fun cancelCurrent(expectedRunId: Long? = null, onAccepted: () -> Unit = {}) {
        synchronized(lock) {
            val job = activeJob?.takeIf { it.isActive } ?: return
            val current = _state.value as? ScanCoordinator.RunState.Running
            // A queued tap from a notification of an older run must
            // never stop a newer run or remove its recovery checkpoint.
            if (expectedRunId != null && current?.runId != expectedRunId) return
            cancelRequested = true
            pending = null
            // Publish the partial results immediately, including when
            // cancelled before the job body has started.
            if (current != null) _state.value = cancelledFailed(current)
            onAccepted()
            recordAttempt(ScanCoordinator.FailureKind.CANCELLED)
            job.cancel()
        }
    }

    /** Failed(CANCELLED) carrying the running state's live findings (v2.1.3). */
    private fun cancelledFailed(
        running: ScanCoordinator.RunState.Running,
    ): ScanCoordinator.RunState.Failed = ScanCoordinator.RunState.Failed(
        message = "Scan cancelled",
        kind = ScanCoordinator.FailureKind.CANCELLED,
        runId = running.runId,
        partialDangers = running.liveDangers,
        partialAppsChecked = running.checkedCount,
        partialTotalApps = running.totalCount,
    )

    /** Partials from the current Running state, for failure paths without an exception payload. */
    private fun partialsFromCurrent(): Triple<List<Danger>, Int, Int> {
        val current = _state.value
        return if (current is ScanCoordinator.RunState.Running) {
            Triple(current.liveDangers, current.checkedCount, current.totalCount)
        } else {
            Triple(emptyList(), 0, 0)
        }
    }

    private suspend fun executeLoop(first: PendingRequest) {
        var locked = false
        try {
            // Wait for the gate instead of dropping the request: a
            // background worker holding ScanGate (targeted install
            // check, report merge) must never swallow a manual scan.
            // State is already Running, so the wait is visible.
            gate.lock()
            locked = true
            var current: PendingRequest? = first
            var isFirst = true
            while (current != null) {
                val req = current
                current = null
                if (!isFirst && req.trigger.isAutomatic && !automaticAllowed() && !resumeAvailable()) {
                    log(
                        "Skipping queued automatic scan (${req.trigger}, run=${req.runId}): " +
                            "interval not due",
                        null,
                    )
                } else {
                    runOne(req)
                }
                currentCoroutineContext().ensureActive()
                isFirst = false
                current = synchronized(lock) {
                    if (cancelRequested) null else pending.also { pending = null }
                }
            }
        } catch (e: CancellationException) {
            val currentState = _state.value
            if (currentState is ScanCoordinator.RunState.Running) {
                _state.value = cancelledFailed(currentState)
            }
            throw e
        } finally {
            if (locked) gate.unlock()
        }
    }

    private suspend fun runOne(req: PendingRequest) {
        val runContext = currentCoroutineContext()
        synchronized(lock) {
            runContext.ensureActive()
            _state.value = ScanCoordinator.RunState.Running(
                trigger = req.trigger,
                progressLabel = null,
                runId = req.runId,
            )
        }
        try {
            val outcome = runScan(req.trigger, req.runId) { progress ->
                synchronized(lock) {
                    runContext.ensureActive()
                    // The user may have stopped this run just before
                    // the cancellation is delivered to the engine.
                    if (_state.value is ScanCoordinator.RunState.Running) {
                        _state.value = progress
                    }
                }
            }
            synchronized(lock) {
                runContext.ensureActive()
                _state.value = ScanCoordinator.RunState.Done(
                    report = outcome.report,
                    upToDate = outcome.upToDate,
                    runId = req.runId,
                )
                recordAttempt(null)
            }
        } catch (e: CancellationException) {
            // v2.1.3: the cancelled run's findings survive as
            // partial results — from the exception payload when
            // the scan body produced one, else from the last
            // Running emission.
            val (partials, checked, total) = if (e is ScanCancelledException) {
                Triple(e.partialDangers, e.appsChecked, e.totalApps)
            } else {
                partialsFromCurrent()
            }
            _state.value = ScanCoordinator.RunState.Failed(
                message = "Scan cancelled",
                kind = ScanCoordinator.FailureKind.CANCELLED,
                runId = req.runId,
                partialDangers = partials,
                partialAppsChecked = checked,
                partialTotalApps = total,
            )
            recordAttempt(ScanCoordinator.FailureKind.CANCELLED)
            throw e
        } catch (e: Throwable) {
            log("Scan failed (trigger=${req.trigger}, run=${req.runId})", e)
            val (partials, checked, total) = if (e is PartialScanException) {
                Triple(e.partialDangers, e.appsChecked, e.totalApps)
            } else {
                partialsFromCurrent()
            }
            _state.value = ScanCoordinator.RunState.Failed(
                message = (e as? PartialScanException)?.cause?.message
                    ?: e.message ?: "Scan failed",
                kind = ScanCoordinator.FailureKind.SCAN_FAILED,
                runId = req.runId,
                partialDangers = partials,
                partialAppsChecked = checked,
                partialTotalApps = total,
            )
            recordAttempt(ScanCoordinator.FailureKind.SCAN_FAILED)
        }
    }

    /**
     * Coalescing priority: manual/danger requests outrank automatic
     * ones, so an ON_RESUME app-open request can never overwrite a
     * queued manual scan (which the drain-time interval re-check
     * would then skip). Latest wins within the same class.
     */
    private fun mergePending(
        existing: PendingRequest?,
        next: PendingRequest,
    ): PendingRequest {
        if (existing == null) return next
        return if (priority(next.trigger) >= priority(existing.trigger)) next else existing
    }

    private fun priority(trigger: ScanCoordinator.Trigger): Int = when (trigger) {
        ScanCoordinator.Trigger.MANUAL,
        ScanCoordinator.Trigger.DANGER -> 2
        ScanCoordinator.Trigger.PACKAGE_CHANGE -> 1
        ScanCoordinator.Trigger.FIRST_LAUNCH,
        ScanCoordinator.Trigger.APP_OPEN,
        ScanCoordinator.Trigger.SCHEDULED -> 0
    }

    private val ScanCoordinator.Trigger.isAppAttach: Boolean
        get() = this == ScanCoordinator.Trigger.APP_OPEN ||
            this == ScanCoordinator.Trigger.FIRST_LAUNCH

    private val ScanCoordinator.Trigger.isAutomatic: Boolean
        get() = this == ScanCoordinator.Trigger.APP_OPEN ||
            this == ScanCoordinator.Trigger.SCHEDULED ||
            this == ScanCoordinator.Trigger.FIRST_LAUNCH

}
