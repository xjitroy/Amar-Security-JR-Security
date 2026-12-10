package com.appcontrol.pro.ui.v2

import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.os.Build
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.ui.v2.state.DnsUiState
import com.appcontrol.pro.ui.v2.state.ScanPhase
import com.appcontrol.pro.ui.v2.state.Severity
import com.appcontrol.pro.ui.v2.state.V2DnsOptions
import com.appcontrol.pro.ui.v2.state.V2Language
import com.appcontrol.pro.ui.v2.state.withFindingRestored
import com.appcontrol.pro.ui.v2.state.withHistoryAllowed
import com.appcontrol.pro.ui.v2.state.withHistoryIgnored
import com.appcontrol.pro.ui.v2.state.withHistoryReactivated
import com.appcontrol.pro.ui.v2.state.withHistorySolved
import com.appcontrol.pro.ui.v2.state.withMarkReconciled
import com.appcontrol.pro.ui.v2.state.withOptimisticMark
import com.appcontrol.pro.ui.v2.state.withOptimisticUnmark
import com.appcontrol.pro.ui.v2.state.withPersistedMark
import com.appcontrol.pro.ui.v2.state.withRefreshedScorePoints
import com.appcontrol.pro.ui.v2.state.withScanRunState
import com.appcontrol.pro.ui.v2.state.withScanStarted
import com.appcontrol.pro.ui.v2.state.withThreatsResolved
import com.appcontrol.pro.ui.v2.state.withUnmarkReconciled
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.platform.NotificationPermissionChecker
import com.appcontrol.pro.v2.platform.NotificationPermissionLogic
import com.appcontrol.pro.v2.platform.NotificationPermissionPrefs
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.ScanReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import java.util.Locale

class DashboardViewModel : ViewModel() {

    private val _state = MutableStateFlow(DashboardUiState())
    val state: StateFlow<DashboardUiState> = _state.asStateFlow()

    /**
     * In-app language choice, tracked so danger guidance strings resolve
     * in the language the UI is showing (AppGraph.appContext alone would
     * resolve in the system locale). Guidance is re-resolved for the
     * displayed findings when the language changes (v2.1).
     */
    private var currentLanguage: V2Language = V2Language.SYSTEM
    private var lastReport: ScanReport? = null

    /**
     * Settled Shizuku connected-ness (v2.1.4 Worker L): true
     * from Connected until a settled non-connected state.
     * Connecting (initial bind or reconnect) keeps the previous
     * value, so action execution, counts and availability never
     * flap mid-rebind — gateway calls simply await the
     * reconnect. Updated by the status collector in init.
     */
    @Volatile
    private var settledShizukuConnected: Boolean = false

    /**
     * Settled Shizuku truth read synchronously at tap time
     * (v2.1.4 latency/truth): the status collector maintains
     * [settledShizukuConnected] for UI/remap, but an action tap
     * must never take the guided path merely because the
     * collector has not run its next turn yet (e.g. Shizuku
     * connected a frame ago). Reading the manager's current
     * status through the same stability rule keeps the gate
     * instant AND correct; Connecting still keeps the previous
     * settled value, so nothing flaps mid-rebind.
     *
     * The gate also honors the settled truth already published
     * into UI state — the truth that rendered the tapped card's
     * one-click action. The manager republishes its status on
     * every connection-machine dispatch (a background probe or
     * op-kick can land between render and tap), so manager-only
     * reading could silently reroute a one-click tap to the
     * guided path and no acting state would ever bind. When
     * the published state says settled-connected, the tap
     * executes the offered one-click action and binds its
     * acting state in the tap frame; the gateway's
     * verify-after-write stays authoritative — a genuinely
     * lost connection fails honestly with a plain error and
     * the acting state clears, never a silent guided detour.
     */
    private fun settledConnectedNow(): Boolean {
        val connected = stableDirectControl(
            AppGraph.shizukuManager.status.value,
            settledShizukuConnected,
        ) || _state.value.shizukuSettledConnected
        settledShizukuConnected = connected
        return connected
    }

    /**
     * Guided Private DNS target awaiting the user's Save in
     * system Settings (Worker M): refresh clears the guidance
     * only when the readback proves this target is active.
     */
    private var pendingGuidedDnsHostname: String? = null
    private var pendingGuidedDnsAutomatic: Boolean = false

    /**
     * v2.1.4 instant interactions: optimistic UI updates land in
     * the tap frame; the writes behind them (APK hash, stores,
     * report merger) run afterwards, serialized in tap order by
     * [persistenceMutex] so a mark and an unmark can never write
     * out of order. [pendingMarkIds] tracks optimistic marks
     * whose write has not landed yet, so a history reload cannot
     * clobber them.
     */
    private val persistenceMutex = Mutex()
    private val pendingMarkIds = mutableSetOf<String>()

    /** Last full resume refresh (v2.1.4: resume work is throttled). */
    private var lastResumeRefreshMs: Long = 0L

    /**
     * History entry behind the open detail sheet when it shows
     * recorded (non-live) details. Report applications re-resolve
     * the sheet against live findings first and fall back to this
     * entry — they must never null the sheet out from under a
     * history tap (v2.1.3 dead-tap fix).
     */
    private var selectedHistoryEntry:
        com.appcontrol.pro.v2.engine.DangerHistoryEntry? = null

    /**
     * Danger id whose deep link exhausted every resolution path
     * (not live, not in history, rescan found nothing). MainActivity
     * routes to Threat History — an honest landing, never blank.
     */
    private val _deepLinkFallback = MutableStateFlow<String?>(null)
    val deepLinkFallback: StateFlow<String?> = _deepLinkFallback.asStateFlow()

    fun onDeepLinkFallbackConsumed() {
        _deepLinkFallback.value = null
    }

    init {
        // Settled Shizuku truth from the first frame: seed the
        // gate synchronously from the manager's current status
        // instead of waiting for the collector's first turn.
        settledShizukuConnected = stableDirectControl(
            AppGraph.shizukuManager.status.value, false,
        )
        // v2.1.2 (Finding 1): resolve POST_NOTIFICATIONS state at once
        // so the first frame already knows whether to explain, prompt,
        // or show the guidance card.
        refreshNotificationPermission()
        // v2.1.3: threat history + non-threat marks load at once,
        // so both sections render real data from the first frame
        // (including after process death) instead of waiting for
        // the first resume. v2.1.4: the load itself runs on IO —
        // decoding both stores synchronously here blocked the
        // first frame; the data still lands immediately, just
        // without main-thread I/O.
        refreshThreatHistory()
        // v2.1.4 Danger Mode: a saved snapshot (Restore offer)
        // must be visible from the first frame after restart.
        refreshDangerModeSnapshot()
        refreshSafeList()
        // Danger Mode background run (Jit, 9 Dec 2026): the
        // run lives in DangerModeRunController; this collector
        // mirrors it into UI state so leaving/returning
        // reattaches to live progress.
        viewModelScope.launch {
            var lastReport: com.appcontrol.pro.v2.engine.DangerModeReport? = null
            var lastRestore: com.appcontrol.pro.v2.engine.DangerModeRestoreReport? = null
            var lastDangerScanKey: String? = null
            var lastRestoreScanKey: String? = null
            com.appcontrol.pro.v2.platform.DangerModeRunController.state
                .collect { run ->
                    _state.update { state ->
                        val dm = state.dangerMode
                        val phase = when {
                            run.preparedReady &&
                                dm.phase == com.appcontrol.pro.ui.v2.state.DangerModePhase.PREPARING ->
                                com.appcontrol.pro.ui.v2.state.DangerModePhase.CONFIRMING
                            run.preparing ->
                                com.appcontrol.pro.ui.v2.state.DangerModePhase.PREPARING
                            run.running ->
                                com.appcontrol.pro.ui.v2.state.DangerModePhase.RUNNING
                            run.restoring ->
                                com.appcontrol.pro.ui.v2.state.DangerModePhase.RESTORING
                            run.report != null &&
                                dm.phase == com.appcontrol.pro.ui.v2.state.DangerModePhase.RUNNING ->
                                com.appcontrol.pro.ui.v2.state.DangerModePhase.REPORT
                            run.restoreReport != null &&
                                dm.phase == com.appcontrol.pro.ui.v2.state.DangerModePhase.RESTORING ->
                                com.appcontrol.pro.ui.v2.state.DangerModePhase.RESTORE_REPORT
                            run.error != null &&
                                dm.phase == com.appcontrol.pro.ui.v2.state.DangerModePhase.PREPARING ->
                                com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE
                            else -> dm.phase
                        }
                        state.copy(
                            dangerMode = dm.copy(
                                phase = phase,
                                plan = if (phase ==
                                    com.appcontrol.pro.ui.v2.state.DangerModePhase.CONFIRMING
                                ) {
                                    com.appcontrol.pro.v2.platform.DangerModeRunController
                                        .preparedPlan()?.also {
                                            preparedDangerMode = it
                                        }?.plan ?: dm.plan
                                } else {
                                    dm.plan
                                },
                                resumed = run.resumed,
                                progress = run.progress ?: dm.progress,
                                results = run.results,
                                prepareChecked = run.prepareChecked,
                                prepareTotal = run.prepareTotal,
                                prepareCurrentApp = run.prepareCurrentApp,
                                report = run.report ?: dm.report,
                                restoreReport = run.restoreReport ?: dm.restoreReport,
                                error = run.error ?: dm.error,
                                sheetHidden = if (phase ==
                                    com.appcontrol.pro.ui.v2.state.DangerModePhase.REPORT ||
                                    phase ==
                                    com.appcontrol.pro.ui.v2.state.DangerModePhase.RESTORE_REPORT
                                ) {
                                    false
                                } else {
                                    dm.sheetHidden
                                },
                                snapshotAvailable = when {
                                    run.report != null ->
                                        !run.report.blockedNoShizuku &&
                                            !run.report.snapshotFailed
                                    run.restoreReport != null ->
                                        run.restoreReport.fullyRestored != true
                                    else -> dm.snapshotAvailable
                                },
                            ),
                        )
                    }
                    if (run.report != null && run.report !== lastReport) {
                        lastReport = run.report
                        refreshThreatHistory()
                        refreshSafeList()
                        requestCountsRefresh()
                        // v2.1.7: exactly one verification scan per
                        // Danger Mode run, keyed by run identity —
                        // never by object reference alone.
                        val scanKey = "${run.report.snapshotId}|${run.report.finishedMs}"
                        if (!run.report.blockedNoShizuku &&
                            !run.report.snapshotFailed &&
                            scanKey != lastDangerScanKey
                        ) {
                            lastDangerScanKey = scanKey
                            com.appcontrol.pro.v2.engine.ScanCoordinator
                                .requestScan(
                                    com.appcontrol.pro.v2.engine.ScanCoordinator.Trigger.DANGER,
                                )
                        }
                    }
                    if (run.restoreReport != null &&
                        run.restoreReport !== lastRestore
                    ) {
                        lastRestore = run.restoreReport
                        refreshThreatHistory()
                        refreshSafeList()
                        requestCountsRefresh()
                        val restoreScanKey =
                            "${run.restoreReport.snapshotId}|${run.restoreReport.finishedMs}"
                        if (!run.restoreReport.blockedNoShizuku &&
                            restoreScanKey != lastRestoreScanKey
                        ) {
                            lastRestoreScanKey = restoreScanKey
                            com.appcontrol.pro.v2.engine.ScanCoordinator
                                .requestScan(
                                    com.appcontrol.pro.v2.engine.ScanCoordinator.Trigger.DANGER,
                                )
                        }
                    }
                }
        }
        // #11: pre-existing Safe List apps get their automatic
        // non-threat marks on first run of this build.
        syncSafeListMarks()
        viewModelScope.launch {
            runCatching {
                AppGraph.appContext.v2Prefs.data.collect { prefs ->
                    val language = prefs[V2PrefsKeys.LANGUAGE]
                        ?.let { name -> runCatching { V2Language.valueOf(name) }.getOrNull() }
                        ?: V2Language.SYSTEM
                    if (language != currentLanguage) {
                        currentLanguage = language
                        // v2.1.4: mapped findings carry guidance in
                        // the old language — drop the reuse caches
                        // so everything re-resolves.
                        invalidateFindingCaches()
                        lastReport?.let { applyReport(it) }
                        // v2.1.3: live/partial findings re-resolve
                        // their guidance in the new language too.
                        applyRunState(
                            com.appcontrol.pro.v2.engine.ScanCoordinator.state.value,
                        )
                    }
                }
            }
        }
        viewModelScope.launch {
            // v2.1.4: tier/counts/DNS refreshes run only when the
            // connected-ness actually changes (or first emission).
            // The status flow re-emits on every refreshStatus()
            // poll; re-running three privileged reads per poll
            // competed with taps for the main thread's coroutines.
            var lastConnected: Boolean? = null
            AppGraph.shizukuManager.status.collect { status ->
                // Connecting keeps the previous tier (v2.1.4
                // Worker L): badges, counts and threat actions
                // must not flap while the shared manager
                // rebinds; only settled transitions remap. The
                // settled value is published into state so the
                // dashboard's capability UI reads the same
                // steady truth as the action gates.
                val connected = stableDirectControl(
                    status, lastConnected ?: false,
                )
                _state.update {
                    it.copy(
                        shizukuStatus = status,
                        shizukuSettledConnected = connected,
                    )
                }
                if (connected != lastConnected) {
                    lastConnected = connected
                    settledShizukuConnected = connected
                    refreshTier()
                    requestCountsRefresh()
                    if (connected) {
                        viewModelScope.launch { refreshDns() }
                    }
                    // v2.1.4: findings' action options/fixability
                    // derive from Shizuku availability — remap so
                    // cards offer the actions that can now (or no
                    // longer) work, without waiting for a resume.
                    // Cache validity already excludes stale reuse.
                    lastReport?.let { applyReport(it) }
                    applyRunState(
                        com.appcontrol.pro.v2.engine.ScanCoordinator.state.value,
                    )
                }
            }
        }
        viewModelScope.launch {
            // v2.1: offline DB status line (signatures, last update, updating).
            var lastUnrecoverable = false
            AppGraph.offlineDbManager.state.collect { dbState ->
                _state.update {
                    it.copy(
                        offlineDbReady = dbState.ready,
                        offlineSignatureCount = dbState.pack?.totalSignatures ?: 0,
                        offlineDbUpdatedMs = dbState.lastUpdatedMs,
                        offlineDbUpdating = dbState.updating,
                        offlineDbError = dbState.lastError,
                        offlineDbUnrecoverable = dbState.unrecoverable,
                    )
                }
                // v2.1.2: the plain database warning is upserted /
                // removed in the persisted report by the updater's
                // surfacing; reload dangers when it flips so the
                // Threats section matches at once.
                if (dbState.unrecoverable != lastUnrecoverable) {
                    lastUnrecoverable = dbState.unrecoverable
                    refreshDangersFromStore()
                }
            }
        }
        viewModelScope.launch {
            // v2.1.1: Global VPN entry summary (separate dashboard place).
            AppGraph.egress.state.collect { egress ->
                val session = egress.session
                _state.update {
                    it.copy(
                        vpnConnected = egress.isConnected,
                        vpnBusy = egress.isBusy,
                        vpnCountryLabel = when (session) {
                            is com.appcontrol.pro.v2.vpnmode.VpnSessionState.Connected ->
                                session.countryName
                            is com.appcontrol.pro.v2.vpnmode.VpnSessionState.Connecting ->
                                session.countryName
                            is com.appcontrol.pro.v2.vpnmode.VpnSessionState.Verifying ->
                                session.countryName
                            is com.appcontrol.pro.v2.vpnmode.VpnSessionState.Reconnecting ->
                                session.countryName
                            is com.appcontrol.pro.v2.vpnmode.VpnSessionState.Waiting ->
                                session.countryName
                            else -> egress.selectedCountryCode?.let { code ->
                                egress.country(code)?.name
                            }
                        },
                    )
                }
            }
        }
        viewModelScope.launch {
            // v2.1.2 single source of truth: the dashboard card renders
            // from the snapshot derived from ACTUAL service state —
            // never from the user preference alone (the v2.1.1 switch
            // showed ON while monitoring was really off).
            var lastMonitoringActive: Boolean? = null
            AppGraph.tracking.monitoringState.collect { snapshot ->
                _state.update {
                    it.copy(
                        trackingEnabled = snapshot.monitoringActive,
                        monitoringUserEnabled = snapshot.userEnabled,
                        monitoringStatus = snapshot.status,
                        monitoringServiceRunning = snapshot.serviceRunning,
                        monitoringEgressActive = snapshot.egressActive,
                    )
                }
                // v2.1.4: the flagged-destination DB query runs
                // only when monitoring actually toggles, not on
                // every snapshot emission.
                if (snapshot.monitoringActive != lastMonitoringActive) {
                    lastMonitoringActive = snapshot.monitoringActive
                    refreshTrackingFlagged()
                }
            }
        }
        viewModelScope.launch {
            val last = runCatching { AppGraph.db.latestScanReport() }.getOrNull()
            if (last != null) applyReport(last)
            _state.update {
                it.copy(
                    smartRunSummary = AppGraph.smartRunScheduler.summaryLabel(localizedContext()),
                )
            }
            refreshDns()
            // Automatic scan triggers (Jit 18:56): first launch runs a full
            // scan automatically; every open refreshes findings.
            if (last == null) {
                com.appcontrol.pro.v2.engine.ScanCoordinator
                    .requestScan(com.appcontrol.pro.v2.engine.ScanCoordinator.Trigger.FIRST_LAUNCH)
            } else {
                onAppOpened()
            }
            // Bind to the coordinator's live state at once (v2.1.2): a
            // scan already running (background-started) shows progress
            // immediately; the loaded report never masks it as idle.
            syncScanStateFromCoordinator()
        }
        observeScanCoordinator()
        observeTargetedChecks()
    }

    fun onSmartScan() {
        requestScanInstant(
            com.appcontrol.pro.v2.engine.ScanCoordinator.Trigger.MANUAL,
        )
    }

    /**
     * Every app open auto-starts a scan (Jit 18:56); coalesced
     * single-flight. v2.1.8 (Jit, 22:17 IST): when a scan is
     * already running — e.g. this ViewModel was recreated by
     * a notification tap — an app-open must NOT queue a new
     * request behind it or rebind the dashboard to a fresh
     * zero-progress state. It only mirrors the running scan.
     * The explicit Stop buttons stay the only stop path.
     */
    fun onAppOpened() {
        if (com.appcontrol.pro.v2.engine.ScanCoordinator.isActive()) {
            syncScanStateFromCoordinator()
            return
        }
        requestScanInstant(
            com.appcontrol.pro.v2.engine.ScanCoordinator.Trigger.APP_OPEN,
        )
    }

    /** Cancels the running scan (dashboard Cancel while scanning). */
    fun onCancelScan() {
        com.appcontrol.pro.v2.engine.ScanCoordinator.cancelCurrent()
        // Instant UI: the cancelled (partial-results) state binds
        // in the tap frame, not whenever the collector next runs.
        bindCoordinatorStateNow()
    }

    /**
     * Requests a scan and binds its state synchronously (v2.1.4
     * seam #2, instant-UI rule): the coordinator sets Running
     * before requestScan returns, so the dashboard flips to
     * SCANNING in the tap frame instead of waiting for the
     * viewModelScope collector. A suppressed automatic trigger
     * changes nothing. Progress and findings reconcile through
     * the collector behind this first binding.
     */
    private fun requestScanInstant(
        trigger: com.appcontrol.pro.v2.engine.ScanCoordinator.Trigger,
    ) {
        val runId = com.appcontrol.pro.v2.engine.ScanCoordinator
            .requestScan(trigger)
        if (runId == com.appcontrol.pro.v2.engine.ScanCoordinator.SUPPRESSED) {
            return
        }
        bindCoordinatorStateNow(expectedRunId = runId)
    }

    /** In-process targeted recheck job (v2.1.7); Stop cancels it. */
    private var recheckJob: Job? = null

    /**
     * Targeted recheck of ONE app (v2.1.7, Jit's scan rules):
     * single-app changes — safe-list removal, unmarking, ignore,
     * a settings return — re-derive only that app's findings
     * through the same engine + merge path as install checks,
     * never a full scan. Bursts coalesce: a new recheck joins
     * the running one instead of chaining scans. The dashboard
     * shows the check with a Stop control while it runs.
     */
    private fun recheckPackage(
        packageName: String,
        kind: com.appcontrol.pro.v2.engine.InstallKind,
    ) {
        if (packageName.isBlank()) return
        val existing = recheckJob
        if (existing != null && existing.isActive) {
            // Coalesce into the running pass: queue this package
            // behind it in the same job chain.
            recheckJob = viewModelScope.launch {
                existing.join()
                runRecheck(packageName, kind)
            }
            return
        }
        recheckJob = viewModelScope.launch { runRecheck(packageName, kind) }
    }

    private suspend fun runRecheck(
        packageName: String,
        kind: com.appcontrol.pro.v2.engine.InstallKind,
    ) {
        val label = runCatching {
            AppGraph.inventory.listApps()
                .firstOrNull { it.packageName == packageName }?.label
        }.getOrNull() ?: packageName
        _state.update { it.copy(targetedCheckLabel = label) }
        try {
            val visible = com.appcontrol.pro.v2.engine.ScanGate.withLock {
                val found = AppGraph.scanEngine.scanPackage(packageName) { streamed ->
                    com.appcontrol.pro.v2.platform.DangerNotifier.onDangersAsync(
                        AppGraph.appContext, streamed,
                        com.appcontrol.pro.v2.engine.DangerSource.SCAN_STREAM,
                    )
                }
                val visibleDangers = com.appcontrol.pro.v2.platform.DangerNotifier
                    .visibleDangers(AppGraph.appContext, found)
                com.appcontrol.pro.v2.engine.DangerReportMerger.replacePackage(
                    AppGraph.db, packageName, visibleDangers,
                    safeListed = runCatching {
                        com.appcontrol.pro.v2.platform.SafeListStore(AppGraph.appContext)
                            .packages()
                    }.getOrDefault(emptySet()),
                )
                visibleDangers
            }
            com.appcontrol.pro.v2.platform.DangerNotifier.onDangers(
                AppGraph.appContext, visible,
                com.appcontrol.pro.v2.engine.DangerSource.SCAN_STREAM,
                com.appcontrol.pro.v2.engine.ResolveScope.Package(packageName),
            )
            runCatching {
                com.appcontrol.pro.v2.platform.RunHistoryStore(AppGraph.appContext).record(
                    com.appcontrol.pro.v2.engine.RunHistoryEntry.targeted(
                        finishedMs = System.currentTimeMillis(),
                        packageName = packageName,
                        detail = label,
                        threatsFound = visible.size,
                        installKind = kind,
                    ),
                )
            }
            refreshDangersFromStore()
            refreshThreatHistory()
        } catch (e: kotlinx.coroutines.CancellationException) {
            // Stopped by the user: findings already merged stay
            // merged; nothing restarts (v2.1.7).
            throw e
        } catch (e: Exception) {
            // A failed recheck never escalates to a full scan;
            // the next real trigger re-checks the app.
        } finally {
            if (recheckJob?.isActive != true) {
                _state.update { it.copy(targetedCheckLabel = null) }
            }
        }
    }

    /**
     * Stops the running targeted check (v2.1.7): cancels the
     * in-process recheck and any tagged package-check work.
     * Already-merged findings stay; nothing auto-restarts.
     */
    fun onStopTargetedCheck() {
        recheckJob?.cancel()
        recheckJob = null
        runCatching {
            androidx.work.WorkManager.getInstance(AppGraph.appContext)
                .cancelAllWorkByTag(
                    com.appcontrol.pro.v2.engine.SmartRunScheduler.PACKAGE_SCAN_TAG,
                )
        }
        _state.update { it.copy(targetedCheckLabel = null) }
    }

    /**
     * Reflects background targeted checks (install/update
     * workers) on the dashboard (v2.1.7): while tagged package
     * work runs and no in-process recheck owns the label, the
     * dashboard shows the check with its Stop control.
     */
    private fun observeTargetedChecks() {
        viewModelScope.launch {
            runCatching {
                androidx.work.WorkManager.getInstance(AppGraph.appContext)
                    .getWorkInfosByTagFlow(
                        com.appcontrol.pro.v2.engine.SmartRunScheduler.PACKAGE_SCAN_TAG,
                    )
            }.getOrNull()?.collect { infos ->
                val running = infos.any {
                    it.state == androidx.work.WorkInfo.State.RUNNING ||
                        it.state == androidx.work.WorkInfo.State.ENQUEUED
                }
                _state.update { state ->
                    when {
                        running && state.targetedCheckLabel == null ->
                            state.copy(targetedCheckLabel = "")
                        !running && state.targetedCheckLabel == "" ->
                            state.copy(targetedCheckLabel = null)
                        else -> state
                    }
                }
            }
        }
    }

    /**
     * Applies the coordinator's current state at once. When the
     * accepted run is queued behind a cancelling scan it has no
     * coordinator state yet (the cancelling run's Failed state is
     * still current) — the tap-frame SCANNING binding for the
     * accepted run id is applied instead, and the collector
     * binds real progress when the run starts.
     */
    private fun bindCoordinatorStateNow(expectedRunId: Long? = null) {
        val runState = com.appcontrol.pro.v2.engine.ScanCoordinator.state.value
        val stateRunId = when (runState) {
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running ->
                runState.runId
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Failed ->
                runState.runId
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Done ->
                runState.runId
            com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Idle -> null
        }
        if (expectedRunId != null && stateRunId != expectedRunId) {
            // v2.1.8: a DIFFERENT run is actively scanning —
            // bind its real progress, never a zeroed
            // withScanStarted frame. The queued request runs
            // after it (coordinator drain rules decide), and
            // the collector rebinds when it starts.
            if (runState is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running) {
                applyRunState(runState)
                return
            }
            _state.update { it.withScanStarted(expectedRunId) }
            return
        }
        applyRunState(runState)
    }

    // -------------------------------------------------------------------
    // Danger Mode (v2.1.4): emergency lockdown at the dashboard bottom.
    // All heavy work runs in DangerModeRunner on IO; this layer only
    // mirrors progress into state (Worker F: taps stay instant).
    // -------------------------------------------------------------------

    private var dangerModeJob: Job? = null
    private var dangerModeCancelRequested: Boolean = false
    private var preparedDangerMode:
        com.appcontrol.pro.v2.platform.DangerModeRunner.Prepared? = null

    private fun dangerModeRunner() =
        com.appcontrol.pro.v2.platform.DangerModeRunner(localizedContext())

    /** Loads the persisted snapshot/report so Restore survives restart. */
    fun refreshDangerModeSnapshot() {
        viewModelScope.launch {
            val (snapshot, report) = withContext(Dispatchers.IO) {
                val runner = dangerModeRunner()
                runner.activeSnapshot() to runner.lastReport()
            }
            _state.update { current ->
                current.copy(
                    dangerMode = current.dangerMode.copy(
                        snapshotAvailable = snapshot != null,
                        snapshotCreatedMs = snapshot?.createdMs ?: 0L,
                        report = current.dangerMode.report ?: report,
                    ),
                )
            }
        }
    }

    /**
     * Danger Mode tap: without Shizuku, explain and guide to
     * connect (never a fake partial run); with Shizuku, prepare
     * the exact plan (fresh scan + counts) for confirmation.
     */
    fun onDangerModeTap() {
        val current = _state.value.dangerMode
        if (current.busy || current.phase == com.appcontrol.pro.ui.v2.state.DangerModePhase.CONFIRMING) {
            return
        }
        // Worker L coordination: while Shizuku is Connecting,
        // the section shows the connecting treatment and no
        // run may start — Danger Mode requires a stable
        // Connected state (the runner re-gates on stability).
        if (_state.value.shizukuStatus is ShizukuStatus.Connecting) {
            return
        }
        if (!_state.value.shizukuConnected) {
            _state.update {
                it.copy(dangerMode = it.dangerMode.copy(showShizukuGuidance = true))
            }
            return
        }
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.PREPARING,
                    error = null,
                    progress = null,
                    results = emptyList(),
                    sheetHidden = false,
                ),
            )
        }
        com.appcontrol.pro.v2.platform.DangerModeRunController
            .startPrepare(localizedContext())
    }

    /** User confirmed the exact plan: snapshot, then execute. */
    fun onDangerModeConfirm() {
        val prepared = preparedDangerMode ?: return
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.RUNNING,
                    progress = null,
                    results = emptyList(),
                    sheetHidden = false,
                ),
            )
        }
        com.appcontrol.pro.v2.platform.DangerModeRunController
            .startExecute(localizedContext())
    }

    /** Cooperative cancel: execution stops between items. */
    fun onDangerModeCancel() {
        com.appcontrol.pro.v2.platform.DangerModeRunController.cancel()
        if (_state.value.dangerMode.phase ==
            com.appcontrol.pro.ui.v2.state.DangerModePhase.PREPARING
        ) {
            _state.update {
                it.copy(
                    dangerMode = it.dangerMode.copy(
                        phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE,
                    ),
                )
            }
        }
    }

    /** Sheet dismissed: the run continues in the background. */
    fun onDangerModeRunInBackground() {
        _state.update {
            it.copy(dangerMode = it.dangerMode.copy(sheetHidden = true))
        }
    }

    fun onDangerModeViewProgress() {
        _state.update {
            it.copy(dangerMode = it.dangerMode.copy(sheetHidden = false))
        }
    }

    fun onDangerModeDismissConfirmation() {
        preparedDangerMode = null
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE,
                    plan = null,
                ),
            )
        }
    }

    fun onDangerModeDismissReport() {
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE,
                    progress = null,
                ),
            )
        }
        refreshDangerModeSnapshot()
    }

    /** One-tap Restore from the persisted snapshot. */
    fun onDangerModeRestoreTap() {
        val current = _state.value.dangerMode
        if (current.busy || !current.snapshotAvailable) return
        if (_state.value.shizukuStatus is ShizukuStatus.Connecting) {
            return
        }
        if (!_state.value.shizukuConnected) {
            _state.update {
                it.copy(dangerMode = it.dangerMode.copy(showShizukuGuidance = true))
            }
            return
        }
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.RESTORING,
                    progress = null,
                    results = emptyList(),
                    sheetHidden = false,
                    error = null,
                ),
            )
        }
        com.appcontrol.pro.v2.platform.DangerModeRunController
            .startRestore(localizedContext())
    }

    fun onDangerModeDismissRestoreReport() {
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE,
                    progress = null,
                ),
            )
        }
        refreshDangerModeSnapshot()
    }

    /** Reopens the last lockdown report from the section summary. */
    fun onDangerModeViewReport() {
        if (_state.value.dangerMode.report == null) return
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.REPORT,
                ),
            )
        }
    }

    fun onDangerModeDismissGuidance() {
        _state.update {
            it.copy(dangerMode = it.dangerMode.copy(showShizukuGuidance = false))
        }
    }

    fun onDangerModeDismissError() {
        _state.update {
            it.copy(dangerMode = it.dangerMode.copy(error = null))
        }
    }

    // -------------------------------------------------------------------
    // Safe List (v2.1.4, Worker J): apps kept outside the Danger
    // Zone. Taps update state synchronously (Worker F latency
    // standard); persistence + stored-report repair follow on IO.
    // Adding an app converts its current permission findings to
    // info records at once (score restored immediately, exactly
    // like a non-threat mark); removing one re-derives findings
    // with a rescan. Malware is never softened by either path.
    // -------------------------------------------------------------------

    private fun safeListStore() =
        com.appcontrol.pro.v2.platform.SafeListStore(AppGraph.appContext)

    /** Packages the latest report matched to the malware database. */
    private fun malwareMatchedPackages(): Set<String> =
        lastReport?.dangers.orEmpty()
            .filter { com.appcontrol.pro.v2.engine.ThreatCategoryClassifier.isMalware(it) }
            .mapNotNullTo(mutableSetOf()) { it.app?.packageName }

    /** Loads the persisted safe list (restart-proof section state). */
    fun refreshSafeList() {
        viewModelScope.launch {
            val entries = withContext(Dispatchers.IO) {
                val stored = runCatching { safeListStore().load() }.getOrDefault(emptyList())
                val installed = runCatching {
                    AppGraph.inventory.listApps().associateBy { it.packageName }
                }.getOrDefault(emptyMap())
                val malwarePkgs = malwareMatchedPackages()
                stored.map { entry ->
                    val app = installed[entry.packageName]
                    com.appcontrol.pro.ui.v2.state.SafeListEntryUi(
                        packageName = entry.packageName,
                        label = app?.label ?: entry.labelAtAdd,
                        isSystemApp = app?.isSystem ?: entry.isSystemApp,
                        installed = app != null,
                        malwareMatched = entry.packageName in malwarePkgs,
                    )
                }
            }
            _state.update { current ->
                current.copy(
                    dangerMode = current.dangerMode.copy(
                        safeList = current.dangerMode.safeList.copy(entries = entries),
                    ),
                )
            }
        }
    }

    /** Opens the searchable app picker and loads the inventory. */
    fun onSafeListChooseTap() {
        // Never while a plan is being prepared/confirmed/executed:
        // changing the list then would stale the exact counts.
        if (_state.value.dangerMode.phase !=
            com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE
        ) {
            return
        }
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    safeList = it.dangerMode.safeList.copy(
                        pickerOpen = true,
                        pickerLoading = true,
                        error = null,
                    ),
                ),
            )
        }
        viewModelScope.launch {
            val apps = withContext(Dispatchers.IO) {
                val safePkgs = runCatching { safeListStore().packages() }
                    .getOrDefault(emptySet())
                val malwarePkgs = malwareMatchedPackages()
                runCatching { AppGraph.inventory.listApps() }
                    .getOrDefault(emptyList())
                    .filter {
                        com.appcontrol.pro.v2.engine.SafeListLogic.isListable(it.packageName)
                    }
                    .sortedWith(compareBy({ it.label.lowercase() }, { it.packageName }))
                    .map { app ->
                        com.appcontrol.pro.ui.v2.state.SafeListPickerAppUi(
                            packageName = app.packageName,
                            label = app.label,
                            isSystemApp = app.isSystem,
                            hasLauncher = app.hasLauncher,
                            safeListed = app.packageName in safePkgs,
                            malwareMatched = app.packageName in malwarePkgs,
                        )
                    }
            }
            _state.update { current ->
                current.copy(
                    dangerMode = current.dangerMode.copy(
                        safeList = current.dangerMode.safeList.copy(
                            pickerLoading = false,
                            pickerApps = apps,
                            error = if (apps.isEmpty()) {
                                localizedContext().getString(R.string.v214j_load_failed)
                            } else {
                                null
                            },
                        ),
                    ),
                )
            }
        }
    }

    fun onSafeListDismissPicker() {
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    safeList = it.dangerMode.safeList.copy(pickerOpen = false),
                ),
            )
        }
    }

    fun onSafeListQueryChange(query: String) {
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    safeList = it.dangerMode.safeList.copy(pickerQuery = query),
                ),
            )
        }
    }

    fun onSafeListToggleSystemApps() {
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    safeList = it.dangerMode.safeList.copy(
                        showSystemApps = !it.dangerMode.safeList.showSystemApps,
                    ),
                ),
            )
        }
    }

    fun onSafeListDismissError() {
        _state.update {
            it.copy(
                dangerMode = it.dangerMode.copy(
                    safeList = it.dangerMode.safeList.copy(error = null),
                ),
            )
        }
    }

    /**
     * Adds one app to the Safe List: instant state update +
     * instant conversion of its current permission findings to
     * info records (score restored now), then persistence and
     * stored-report repair on IO. A malware match on the app is
     * untouched (still a danger, still deleted by Danger Mode).
     */
    fun onSafeListAdd(packageName: String) {
        if (_state.value.dangerMode.phase !=
            com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE
        ) {
            return
        }
        val current = _state.value.dangerMode.safeList
        if (current.entries.any { it.packageName == packageName }) return
        val pickerApp = current.pickerApps.firstOrNull { it.packageName == packageName }
        // J-2 defense in depth: the picker never offers
        // "Keep safe" for a malware-matched app, and the add
        // path refuses one too — malware overrides the safe
        // list, so keeping it safe would be a false promise.
        if (pickerApp?.malwareMatched == true) return
        val label = pickerApp?.label ?: packageName
        val isSystem = pickerApp?.isSystemApp ?: false
        val nowMs = System.currentTimeMillis()
        val malwarePkgs = malwareMatchedPackages()

        // Convert this app's current permission findings (report
        // + live run) to info records immediately.
        val report = lastReport
        val reportOutcome = report?.let {
            com.appcontrol.pro.v2.engine.SafeListPolicy.apply(it.dangers) { pkg ->
                pkg == packageName
            }
        }
        val convertedIds = if (report != null && reportOutcome != null) {
            report.dangers.map { it.id }.toSet() -
                reportOutcome.dangers.map { it.id }.toSet()
        } else {
            emptySet()
        }
        val liveDangers = currentLiveDomainDangers()
        val liveOutcome = com.appcontrol.pro.v2.engine.SafeListPolicy.apply(
            liveDangers,
        ) { pkg -> pkg == packageName }
        val liveConvertedIds = liveDangers.map { it.id }.toSet() -
            liveOutcome.dangers.map { it.id }.toSet()
        dismissedLiveIds += liveConvertedIds
        val resolvedIds = convertedIds + liveConvertedIds
        if (report != null && reportOutcome != null && convertedIds.isNotEmpty()) {
            lastReport = report.copy(
                dangers = reportOutcome.dangers,
                score = com.appcontrol.pro.v2.engine.ScoreEngine
                    .score(reportOutcome.dangers),
                infoNotes = (report.infoNotes + reportOutcome.infoNotes)
                    .distinctBy { it.id },
            )
        }
        val newNotes = (reportOutcome?.infoNotes.orEmpty() + liveOutcome.infoNotes)
            .distinctBy { it.id }
        _state.update { state ->
            val base = if (resolvedIds.isNotEmpty()) {
                state.withThreatsResolved(
                    resolvedIds = resolvedIds,
                    remainingReportDangers = reportOutcome?.dangers,
                    remainingLiveDangers = liveOutcome.dangers,
                    shizukuChangeable = state.shizukuConnected,
                )
            } else {
                state
            }
            base.copy(
                infoNotes = (base.infoNotes + newNotes).distinctBy { it.id },
                dangerMode = base.dangerMode.copy(
                    safeList = base.dangerMode.safeList.copy(
                        entries = base.dangerMode.safeList.entries +
                            com.appcontrol.pro.ui.v2.state.SafeListEntryUi(
                                packageName = packageName,
                                label = label,
                                isSystemApp = isSystem,
                                installed = true,
                                malwareMatched = packageName in malwarePkgs,
                            ),
                        pickerApps = base.dangerMode.safeList.pickerApps.map { app ->
                            if (app.packageName == packageName) {
                                app.copy(safeListed = true)
                            } else {
                                app
                            }
                        },
                    ),
                ),
            )
        }
        viewModelScope.launch {
            val persisted = runCatching {
                withContext(Dispatchers.IO) {
                    safeListStore().add(
                        com.appcontrol.pro.v2.engine.SafeListEntry(
                            packageName = packageName,
                            labelAtAdd = label,
                            isSystemApp = isSystem,
                            addedAtMs = nowMs,
                        ),
                    )
                }
            }.isSuccess
            if (!persisted) {
                _state.update { state ->
                    state.copy(
                        dangerMode = state.dangerMode.copy(
                            safeList = state.dangerMode.safeList.copy(
                                error = localizedContext()
                                    .getString(R.string.v214j_save_failed),
                            ),
                        ),
                    )
                }
                refreshSafeList()
                return@launch
            }
            // History: converted findings become KEPT_SAFE info
            // records at once (Worker I's recordInfoNotes also
            // runs on every report apply, so scans stay in sync).
            if (newNotes.isNotEmpty()) {
                runCatching {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).recordInfoNotes(newNotes, nowMs)
                    }
                }
                refreshThreatHistory()
            }
            // #11: Safe List membership automatically marks the
            // app non-threat (hash/version-bound, package-wide
            // for permission/behavior findings) so it appears in
            // Non-threats and stays out of Threats across scans.
            persistSafeListMark(packageName, label, isSystem)
            // Repair the stored report + silence alerts for the
            // converted findings (same verified path as marks).
            if (convertedIds.isNotEmpty()) {
                removeIdsFromStoredReport(convertedIds)
                convertedIds.forEach { id ->
                    runCatching {
                        com.appcontrol.pro.v2.platform.DangerNotifier
                            .cancelDanger(AppGraph.appContext, id)
                    }
                }
            }
        }
    }

    /**
     * Removes one app from the Safe List: instant state update,
     * persistence on IO, then a rescan re-derives its findings
     * (permission findings become dangers again only from real
     * scan evidence).
     */
    fun onSafeListRemove(packageName: String) {
        if (_state.value.dangerMode.phase !=
            com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE
        ) {
            return
        }
        _state.update { state ->
            state.copy(
                dangerMode = state.dangerMode.copy(
                    safeList = state.dangerMode.safeList.copy(
                        entries = state.dangerMode.safeList.entries
                            .filterNot { it.packageName == packageName },
                        pickerApps = state.dangerMode.safeList.pickerApps.map { app ->
                            if (app.packageName == packageName) {
                                app.copy(safeListed = false)
                            } else {
                                app
                            }
                        },
                    ),
                ),
            )
        }
        viewModelScope.launch {
            val persisted = runCatching {
                withContext(Dispatchers.IO) { safeListStore().remove(packageName) }
            }.isSuccess
            if (!persisted) {
                _state.update { state ->
                    state.copy(
                        dangerMode = state.dangerMode.copy(
                            safeList = state.dangerMode.safeList.copy(
                                error = localizedContext()
                                    .getString(R.string.v214j_save_failed),
                            ),
                        ),
                    )
                }
                refreshSafeList()
                return@launch
            }
            // #11: leaving the Safe List removes only the
            // Safe-List mark; manual marks stay. The targeted
            // recheck below re-derives this app's findings from
            // real evidence (v2.1.7: no full scan for one app).
            removeSafeListMark(packageName)
            recheckPackage(
                packageName,
                com.appcontrol.pro.v2.engine.InstallKind.PERMISSION_CHANGE,
            )
        }
    }

    /**
     * #11: persists the Safe List non-threat mark for
     * [packageName] (hash + version identity from the package
     * manager, same read as manual marks) and refreshes the
     * Non-threats list. Best-effort: the Safe List conversion
     * already removed current findings; the mark keeps future
     * scans suppressed and makes the app visible in Non-threats.
     */
    private suspend fun persistSafeListMark(
        packageName: String,
        label: String,
        isSystem: Boolean,
    ) {
        runCatching {
            val mark = withContext(Dispatchers.IO) {
                val pm = AppGraph.appContext.packageManager
                val info = runCatching {
                    pm.getPackageInfo(packageName, 0)
                }.getOrNull()
                val hash = info?.applicationInfo?.sourceDir?.let { dir ->
                    com.appcontrol.pro.v2.data.ApkHashing
                        .sha256Hex(java.io.File(dir))
                }
                com.appcontrol.pro.v2.engine.NonThreatLogic.safeListMark(
                    app = com.appcontrol.pro.v2.domain.AppRef(
                        packageName = packageName,
                        label = label,
                        uid = info?.applicationInfo?.uid ?: 0,
                        isSystem = isSystem,
                        versionCode = info?.longVersionCode ?: 0L,
                        installer = null,
                        firstInstallMs = info?.firstInstallTime ?: 0L,
                        lastUpdateMs = info?.lastUpdateTime ?: 0L,
                        hasLauncher = true,
                    ),
                    apkSha256 = hash,
                    nowMs = System.currentTimeMillis(),
                )
            }
            withContext(Dispatchers.IO) {
                com.appcontrol.pro.v2.platform.NonThreatStore(
                    AppGraph.appContext,
                ).add(mark)
            }
        }
        refreshThreatHistory()
    }

    /** #11: removes only the Safe-List mark for [packageName]. */
    private suspend fun removeSafeListMark(packageName: String) {
        runCatching {
            withContext(Dispatchers.IO) {
                com.appcontrol.pro.v2.platform.NonThreatStore(
                    AppGraph.appContext,
                ).remove(
                    packageName,
                    com.appcontrol.pro.v2.engine.NonThreatLogic
                        .safeListDetectionId(packageName),
                )
            }
        }
        refreshThreatHistory()
    }

    /**
     * #11 upgrade path: every app already on the Safe List
     * (e.g. the 21 kept safe before this build) receives its
     * non-threat mark once, so it appears in Non-threats and
     * its permission/behavior findings stay suppressed.
     */
    private fun syncSafeListMarks() {
        viewModelScope.launch {
            val missing = runCatching {
                withContext(Dispatchers.IO) {
                    val safe = safeListStore().load()
                    val marks = com.appcontrol.pro.v2.platform.NonThreatStore(
                        AppGraph.appContext,
                    ).load()
                    safe.filter { entry ->
                        marks.none {
                            it.packageName == entry.packageName && it.fromSafeList
                        }
                    }
                }
            }.getOrDefault(emptyList())
            missing.forEach { entry ->
                persistSafeListMark(
                    entry.packageName, entry.labelAtAdd, entry.isSystemApp,
                )
            }
        }
    }

    private fun observeScanCoordinator() {
        viewModelScope.launch {
            com.appcontrol.pro.v2.engine.ScanCoordinator.state.collect { runState ->
                applyRunState(runState)
            }
        }
    }

    /**
     * Applies one coordinator state to the dashboard (v2.1.2): the
     * coordinator is the single source of truth shared with the
     * foreground-service notification, so a running scan always shows
     * live progress here — whoever started it.
     *
     * v2.1.3: Running/Failed states carry the live/partial danger
     * lists; they are mapped to findings here (cached by content
     * signature so per-app progress emissions don't re-map) and
     * the binding derives every count from the mapped list.
     */
    /** #15: scan report deferred until the bulk-fix run ends. */
    private var pendingDoneReport: com.appcontrol.pro.v2.domain.ScanReport? = null

    private fun applyRunState(
        runState: com.appcontrol.pro.v2.engine.ScanCoordinator.RunState,
    ) {
        when (runState) {
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Done -> {
                progressFlushJob?.cancel()
                pendingProgressState = null
                // #15: during a bulk-fix run the threats list
                // and its count stay frozen on the run's own
                // findings — a scan completing mid-run applies
                // only after the run finishes, so the total can
                // never grow while items are being fixed.
                if (_state.value.fixAllProgress?.finished == false) {
                    pendingDoneReport = runState.report
                    _state.update { it.copy(scanUpToDate = runState.upToDate) }
                    return
                }
                // applyReport filters this run's dismissed findings
                // first; only then is the live-mapping cache reset.
                applyReport(runState.report)
                refreshSafeList()
                resetLiveMapping()
                _state.update { it.copy(scanUpToDate = runState.upToDate) }
                requestCountsRefresh()
            }
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running -> {
                val liveFindings = liveFindingsFor(runState)
                if (liveFindings != null) {
                    // New findings land at once — never throttled.
                    progressFlushJob?.cancel()
                    pendingProgressState = null
                    lastProgressAppliedMs = System.currentTimeMillis()
                    _state.update {
                        it.withScanRunState(runState, ::failureLabel, liveFindings)
                    }
                } else {
                    applyProgressThrottled(runState)
                }
            }
            else -> {
                progressFlushJob?.cancel()
                pendingProgressState = null
                val liveFindings = liveFindingsFor(runState)
                _state.update {
                    it.withScanRunState(runState, ::failureLabel, liveFindings)
                }
            }
        }
    }

    // -- v2.1.4 progress conflation ---------------------------------------
    // The coordinator emits Running per app checked (hundreds per
    // scan). Applying every emission recomposed the whole
    // dashboard per app. Progress-only updates now apply at most
    // every PROGRESS_THROTTLE_MS (a trailing flush guarantees the
    // latest counts land); finding changes and terminal states
    // always apply immediately. The scan-start flip is never
    // throttled: the first Running of a run applies at once.

    private var lastProgressAppliedMs: Long = 0L
    private var pendingProgressState:
        com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running? = null
    private var progressFlushJob: Job? = null

    private fun applyProgressThrottled(
        runState: com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running,
    ) {
        val current = _state.value
        val isFirstOfRun = current.scanPhase != ScanPhase.SCANNING ||
            current.scanRunId != runState.runId
        val finished = runState.totalCount > 0 &&
            runState.checkedCount >= runState.totalCount
        val now = System.currentTimeMillis()
        if (isFirstOfRun || finished ||
            now - lastProgressAppliedMs >= PROGRESS_THROTTLE_MS
        ) {
            progressFlushJob?.cancel()
            pendingProgressState = null
            lastProgressAppliedMs = now
            _state.update { it.withScanRunState(runState, ::failureLabel, null) }
            return
        }
        pendingProgressState = runState
        if (progressFlushJob?.isActive != true) {
            progressFlushJob = viewModelScope.launch {
                delay(PROGRESS_THROTTLE_MS)
                val pending = pendingProgressState ?: return@launch
                pendingProgressState = null
                lastProgressAppliedMs = System.currentTimeMillis()
                _state.update { it.withScanRunState(pending, ::failureLabel, null) }
            }
        }
    }

    // -- v2.1.3 live findings mapping -------------------------------------
    // The coordinator emits Running on every app checked; mapping
    // dangers to findings (guidance strings, score marginals) only
    // re-runs when the live list's content actually changes.
    // v2.1.4: the change check is an allocation-free content hash
    // (the previous joined-string signature allocated per
    // emission), and unchanged findings keep their instances so
    // their rows skip recomposition.

    private var liveMappedRunId: Long = -1L
    private var liveMappedHash: Int = Int.MIN_VALUE

    /** Language/Shizuku the cached finding mappings were built with. */
    private var mappedLanguage: V2Language = V2Language.SYSTEM
    private var mappedShizukuConnected: Boolean = false

    /**
     * Findings the user resolved during the current run (fix action
     * succeeded or marked non-threat): filtered out of every later
     * live mapping and out of the run's final report application,
     * so a resolved box never reappears mid-scan or at completion.
     */
    private val dismissedLiveIds = mutableSetOf<String>()

    private fun resetLiveMapping() {
        liveMappedRunId = -1L
        liveMappedHash = Int.MIN_VALUE
        dismissedLiveIds.clear()
        liveMappedDangers = emptyMap()
    }

    /**
     * Domain dangers behind the currently displayed live/report
     * findings (v2.1.4 reuse caches): a finding is reused only
     * when its source danger is structurally identical, so every
     * derived field (guidance, plain text, action options) is
     * provably unchanged.
     */
    private var liveMappedDangers: Map<String, com.appcontrol.pro.v2.domain.Danger> =
        emptyMap()
    private var reportMappedDangers: Map<String, com.appcontrol.pro.v2.domain.Danger> =
        emptyMap()

    /** Drops finding-reuse caches (language or Shizuku state changed). */
    private fun invalidateFindingCaches() {
        liveMappedHash = Int.MIN_VALUE
        liveMappedDangers = emptyMap()
        reportMappedDangers = emptyMap()
        mappedLanguage = currentLanguage
        mappedShizukuConnected = _state.value.shizukuConnected
    }

    /** True while cached findings still match language + Shizuku state. */
    private fun findingCachesValid(): Boolean =
        mappedLanguage == currentLanguage &&
            mappedShizukuConnected == _state.value.shizukuConnected

    /**
     * Mapped live/partial findings for [runState], or null when the
     * mapping is unchanged (progress-only emission) and the
     * binding should keep the current live list.
     */
    private fun liveFindingsFor(
        runState: com.appcontrol.pro.v2.engine.ScanCoordinator.RunState,
    ): List<DangerFinding>? {
        val (dangers, runId) = when (runState) {
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running ->
                runState.liveDangers to runState.runId
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Failed ->
                runState.partialDangers to runState.runId
            else -> return null
        }
        if (runId != liveMappedRunId) {
            liveMappedRunId = runId
            liveMappedHash = Int.MIN_VALUE
            dismissedLiveIds.clear()
        }
        val hash = liveContentHash(dangers)
        if (hash == liveMappedHash && findingCachesValid()) {
            return null
        }
        liveMappedHash = hash
        mappedLanguage = currentLanguage
        mappedShizukuConnected = _state.value.shizukuConnected
        return mapLiveFindings(dangers)
    }

    /**
     * Allocation-free content hash of a danger list (ids,
     * severities, evidence) plus the dismissed set — a dismissal
     * changes the mapping without the danger list changing.
     */
    private fun liveContentHash(
        dangers: List<com.appcontrol.pro.v2.domain.Danger>,
    ): Int {
        var hash = dangers.size
        for (danger in dangers) {
            hash = hash * 31 + danger.id.hashCode()
            hash = hash * 31 + danger.severity.ordinal
            hash = hash * 31 + danger.evidence.hashCode()
        }
        hash = hash * 31 + dismissedLiveIds.hashCode()
        return hash
    }

    /**
     * Live dangers → findings (v2.1.3): same mapping as report
     * findings, with score points from marginals over the
     * found-so-far set (fixing a live box restores its points;
     * the final report recomputes over the full set at Done).
     * Dismissed findings (resolved during this run) stay out.
     * v2.1.4: findings whose danger did not change keep their
     * instance (only score points refresh), so their rows skip.
     */
    private fun mapLiveFindings(
        dangers: List<com.appcontrol.pro.v2.domain.Danger>,
    ): List<DangerFinding> {
        val visible = dangers.filterNot { it.id in dismissedLiveIds }
        val mapped = mapDangers(
            dangers = visible,
            reusableFindings = _state.value.liveDangers,
            reusableDangers = liveMappedDangers,
        )
        liveMappedDangers = visible.associateBy { it.id }
        // Card-state stamp (v2.1.4): live-streamed findings are
        // LIVE_FOUND until the completed report re-maps them.
        return mapped.map { finding ->
            if (finding.liveFound) finding else finding.copy(liveFound = true)
        }
    }

    /**
     * Dangers → findings with instance reuse (v2.1.4): a finding
     * whose source danger is structurally identical to the one
     * it was mapped from keeps its instance (score points still
     * refresh); only new/changed dangers pay the full mapping
     * (guidance + plain-text string resolution). Reuse also
     * requires the language/Shizuku caches to be current, since
     * guidance and action options derive from both.
     */
    private fun mapDangers(
        dangers: List<com.appcontrol.pro.v2.domain.Danger>,
        reusableFindings: List<DangerFinding>,
        reusableDangers: Map<String, com.appcontrol.pro.v2.domain.Danger>,
    ): List<DangerFinding> {
        val shizukuChangeable = _state.value.shizukuConnected
        val findingsById = if (findingCachesValid()) {
            reusableFindings.associateBy { it.id }
        } else {
            emptyMap()
        }
        val context = localizedContext()
        // #16: corroborating signals per app, for the card's
        // "Also:" line and cache correctness.
        val signalsByPkg = com.appcontrol.pro.v2.engine.TwoSignalGate
            .signalsByPackage(dangers)
        val mapped = dangers.map { danger ->
            val signals = signalsByPkg[danger.app?.packageName]
                ?.map { it.name }?.sorted() ?: emptyList()
            val existing = findingsById[danger.id]
            if (existing != null && reusableDangers[danger.id] == danger &&
                existing.corroborationSignals == signals &&
                existing.networkBlocked == networkBlockedFor(danger)
            ) {
                existing
            } else {
                danger.toFinding(context, corroborationSignals = signals)
            }
        }
        return mapped.withRefreshedScorePoints(dangers, shizukuChangeable)
    }

    /** Domain live dangers of the current run, minus dismissed ids. */
    private fun currentLiveDomainDangers(): List<com.appcontrol.pro.v2.domain.Danger> =
        when (
            val runState = com.appcontrol.pro.v2.engine.ScanCoordinator.state.value
        ) {
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running ->
                runState.liveDangers.filterNot { it.id in dismissedLiveIds }
            is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Failed ->
                runState.partialDangers.filterNot { it.id in dismissedLiveIds }
            else -> emptyList()
        }

    /**
     * Re-attaches the dashboard to the coordinator's current state
     * (init + every resume): a scan running in the background shows
     * its live progress immediately instead of idle, and a scan that
     * finished while the dashboard was away applies its report.
     */
    private fun syncScanStateFromCoordinator() {
        val current = com.appcontrol.pro.v2.engine.ScanCoordinator.state.value
        if (current is com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Done &&
            lastReport?.scannedAtMs == current.report.scannedAtMs
        ) {
            return // already applied
        }
        applyRunState(current)
    }

    /** Localized, user-visible text for a scan failure kind. */
    private fun failureLabel(
        kind: com.appcontrol.pro.v2.engine.ScanCoordinator.FailureKind,
    ): String = localizedContext().getString(
        when (kind) {
            com.appcontrol.pro.v2.engine.ScanCoordinator.FailureKind.START_FAILED ->
                R.string.v212_scan_start_failed
            com.appcontrol.pro.v2.engine.ScanCoordinator.FailureKind.CANCELLED ->
                R.string.v212_scan_cancelled
            com.appcontrol.pro.v2.engine.ScanCoordinator.FailureKind.SCAN_FAILED ->
                R.string.v2_scan_failed
        },
    )

    /** Danger id from a threat-notification tap, resolved on next report. */
    private var pendingDangerId: String? = null

    /**
     * Opens the detail sheet for [dangerId] (threat-notification /
     * island deep link). Resolution order (v2.1.3, via
     * [com.appcontrol.pro.v2.engine.DangerDeepLinkResolver]):
     * live finding → latest report → recorded history details
     * (with resolved state) → one rescan → Threat History
     * fallback. A tap never lands on a blank dashboard: a danger
     * resolved between notification and tap opens its recorded
     * details, and cold starts resolve from persisted state.
     */
    fun selectDangerById(dangerId: String) {
        _state.update { it.copy(highlightedDangerId = dangerId) }
        resolveAndOpen(dangerId, rescanAlreadyTried = false)
    }

    /**
     * Revokes an allow-decision from its History row ("Block
     * again", v2.1.4): the destination is blocked again in
     * the decision store (verified acceptance required), the
     * history record returns to ACTIVE, and a targeted rescan
     * re-checks the app so the danger resurfaces live if the
     * connection is still attempted. Failure leaves the
     * record ALLOWED and surfaces honestly.
     */
    fun onRevokeAllowedDestination(
        entry: com.appcontrol.pro.v2.engine.DangerHistoryEntry,
    ) {
        val ip = entry.destinationIp
        if (ip.isNullOrBlank()) return
        viewModelScope.launch {
            val blocked = runCatching {
                AppGraph.egress.firewallPolicy.blockDestination(
                    entry.destinationHost, ip,
                )
            }.getOrDefault(false)
            if (!blocked) {
                _state.update {
                    it.copy(
                        dashboardActionError = localizedContext().getString(
                            R.string.v214i_revoke_failed,
                        ),
                    )
                }
                return@launch
            }
            val nowMs = System.currentTimeMillis()
            _state.update { it.withHistoryReactivated(listOf(entry.id), nowMs) }
            val saved = runCatching {
                persistenceMutex.withLock {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).markReactivated(listOf(entry.id), nowMs)
                    }
                }
            }.isSuccess
            if (!saved) refreshThreatHistory()
            // v2.1.7: re-derive only this entry's app.
            entry.packageName?.let { pkg ->
                recheckPackage(
                    pkg,
                    com.appcontrol.pro.v2.engine.InstallKind.PERMISSION_CHANGE,
                )
            }
        }
    }

    /** Opens a history entry's Threat Details (recorded evidence + outcome). */
    fun onHistoryEntryTap(entry: com.appcontrol.pro.v2.engine.DangerHistoryEntry) {
        _state.update { it.copy(highlightedDangerId = entry.id) }
        val live = _state.value.displayedDangers.firstOrNull { it.id == entry.id }
        if (live != null) {
            openLive(live)
        } else {
            openRecorded(entry)
        }
    }

    private fun resolveAndOpen(dangerId: String, rescanAlreadyTried: Boolean) {
        viewModelScope.launch {
            val liveIds = _state.value.displayedDangers.map { it.id }.toSet()
            val report = runCatching { AppGraph.db.latestScanReport() }.getOrNull()
            val reportIds = report?.dangers?.map { it.id }?.toSet() ?: emptySet()
            val entry = runCatching {
                com.appcontrol.pro.v2.platform.DangerHistoryStore(
                    AppGraph.appContext,
                ).byId(dangerId)
            }.getOrNull()
            when (
                val resolution = com.appcontrol.pro.v2.engine.DangerDeepLinkResolver
                    .resolve(dangerId, liveIds, reportIds, entry, rescanAlreadyTried)
            ) {
                is com.appcontrol.pro.v2.engine.DangerDeepLinkResolver.Resolution.OpenLive -> {
                    val live = _state.value.displayedDangers
                        .firstOrNull { it.id == dangerId }
                    when {
                        live != null -> openLive(live)
                        report != null -> {
                            applyReport(report)
                            val applied = _state.value.displayedDangers
                                .firstOrNull { it.id == dangerId }
                            if (applied != null) {
                                openLive(applied)
                            } else if (entry != null) {
                                openRecorded(entry)
                            } else {
                                openHistoryFallback(dangerId)
                            }
                        }
                        entry != null -> openRecorded(entry)
                        else -> openHistoryFallback(dangerId)
                    }
                }
                is com.appcontrol.pro.v2.engine.DangerDeepLinkResolver.Resolution.OpenRecorded ->
                    openRecorded(resolution.entry)
                is com.appcontrol.pro.v2.engine.DangerDeepLinkResolver.Resolution.RescanThenResolve -> {
                    // v2.1.7 (Jit, 19:20 IST): a notification tap
                    // never starts a scan. Resolve from what is
                    // already recorded instead — recorded details
                    // when the entry exists, else the History
                    // fallback. (RescanThenResolve is only
                    // returned when no entry exists, so in
                    // practice this is the History fallback.)
                    if (entry != null) {
                        openRecorded(entry)
                    } else {
                        openHistoryFallback(dangerId)
                    }
                }
                is com.appcontrol.pro.v2.engine.DangerDeepLinkResolver.Resolution.OpenHistoryFallback ->
                    openHistoryFallback(dangerId)
            }
        }
    }

    /** Opens live details for a finding present in the displayed list. */
    private fun openLive(finding: DangerFinding) {
        selectedHistoryEntry = null
        onDangerTap(finding)
    }

    /**
     * Opens recorded details for a history entry: original
     * evidence, honest outcome line (resolved/ignored/non-threat),
     * live actions only when they can still act.
     */
    private fun openRecorded(entry: com.appcontrol.pro.v2.engine.DangerHistoryEntry) {
        selectedHistoryEntry = entry
        refreshThreatHistory()
        viewModelScope.launch {
            val installed = isAppInstalled(entry.packageName)
            _state.update {
                it.copy(
                    selectedDanger = recordedFinding(entry, installed),
                    actionError = null,
                )
            }
        }
    }

    /** Last-resort landing: Threat History (never a blank screen). */
    private fun openHistoryFallback(dangerId: String) {
        selectedHistoryEntry = null
        _state.update { it.copy(selectedDanger = null, actionError = null) }
        refreshThreatHistory()
        _deepLinkFallback.value = dangerId
    }

    /** True when [packageName] is still installed (null package = device danger). */
    private suspend fun isAppInstalled(packageName: String?): Boolean {
        if (packageName == null) return true
        return runCatching {
            AppGraph.inventory.listApps().any { it.packageName == packageName }
        }.getOrDefault(true)
    }

    /**
     * Builds the detail finding for recorded (non-live) details:
     * recorded evidence + outcome line on top of the guidance, and
     * live actions only when [com.appcontrol.pro.v2.engine.HistoryDetailPolicy]
     * allows them (never for resolved/ignored/non-threat entries
     * or uninstalled apps).
     */
    private fun recordedFinding(
        entry: com.appcontrol.pro.v2.engine.DangerHistoryEntry,
        appInstalled: Boolean,
    ): DangerFinding {
        val context = localizedContext()
        val presentation = com.appcontrol.pro.v2.engine.HistoryDetailPolicy.present(
            entry = entry,
            livePresent = false,
            appInstalled = appInstalled,
        )
        val base = entry.toDanger().toFinding(context)
        val outcomeLine = when (presentation.outcomeLine) {
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.NONE -> null
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.RESOLVED ->
                context.getString(
                    R.string.v213_detail_resolved_fmt,
                    formatDetailDate(entry.resolvedMs ?: entry.lastSeenMs),
                )
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.IGNORED ->
                context.getString(R.string.v213_detail_ignored)
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.NON_THREAT ->
                context.getString(R.string.v213_detail_non_threat)
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.DELETED ->
                context.getString(
                    R.string.v214h_detail_deleted_fmt,
                    formatDetailDate(entry.resolvedMs ?: entry.lastSeenMs),
                )
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.CONTAINED ->
                context.getString(
                    R.string.v214h_detail_contained_fmt,
                    formatDetailDate(entry.resolvedMs ?: entry.lastSeenMs),
                )
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.RECORDED_ACTIVE ->
                context.getString(
                    R.string.v213_detail_recorded_fmt,
                    formatDetailDate(entry.lastSeenMs),
                )
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.KEPT_SAFE ->
                context.getString(R.string.v214i_detail_kept_safe)
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.ALLOWED ->
                context.getString(
                    R.string.v214i_detail_allowed_fmt,
                    formatDetailDate(entry.resolvedMs ?: entry.lastSeenMs),
                )
            com.appcontrol.pro.v2.engine.HistoryDetailPolicy.OutcomeLine.CHECKED_SAFE ->
                context.getString(
                    R.string.v214i_detail_checked_safe_fmt,
                    formatDetailDate(entry.resolvedMs ?: entry.lastSeenMs),
                )
        }
        val goneLine = if (presentation.appGone) {
            context.getString(R.string.v213_detail_app_gone)
        } else {
            null
        }
        // Clean install/update checks are info records, not
        // dangers: their details carry check wording, never
        // danger guidance or technical evidence (v2.1.4).
        val checkedSafe =
            entry.outcome == com.appcontrol.pro.v2.engine.DangerOutcome.CHECKED_SAFE
        val titled = if (checkedSafe) {
            base.copy(
                title = context.getString(
                    if (entry.installCheckUpdate) {
                        R.string.v214i_check_title_update
                    } else {
                        R.string.v214i_check_title_new
                    },
                ),
                reason = context.getString(R.string.v214i_check_reason),
                evidence = null,
            )
        } else {
            base
        }
        val guidance = if (checkedSafe) {
            listOfNotNull(outcomeLine, goneLine).joinToString("\n\n")
        } else {
            listOfNotNull(
                outcomeLine,
                goneLine,
                base.guidance.takeIf { it.isNotBlank() },
            ).joinToString("\n\n")
        }
        return titled.copy(
            guidance = guidance,
            // Recorded details are not part of the current score:
            // never promise restored points from a history entry.
            scorePoints = 0,
            action = if (presentation.showLiveActions) base.action else DangerAction.NONE,
            secondaryAction = if (presentation.showLiveActions) base.secondaryAction else null,
            additionalActions = if (presentation.showLiveActions) {
                base.additionalActions
            } else {
                emptyList()
            },
            // v2.1.4: recorded details without live actions must
            // not render action buttons from the options list.
            actionOptions = if (presentation.showLiveActions) {
                base.actionOptions
            } else {
                emptyList()
            },
        )
    }

    private fun formatDetailDate(ms: Long): String =
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
            .format(Date(ms))

    /** Refreshes the full-scan schedule line (last/next automatic). */
    fun refreshScanSchedule() {
        val store = runCatching {
            com.appcontrol.pro.v2.platform.ScanScheduleStore(AppGraph.appContext)
        }.getOrNull() ?: return
        val last = store.lastFullScanMs
        // v2.1.7: next automatic scan includes stop/failure
        // suppression, so the line never promises a scan the
        // gate would refuse.
        val next = com.appcontrol.pro.v2.engine.ScanSchedule.nextAutoScanMs(
            lastFullScanMs = last.takeIf { it > 0L },
            intervalDays = store.intervalDays,
            lastStoppedMs = store.lastStoppedMs,
            lastFailedMs = store.lastFailedMs,
            nowMs = System.currentTimeMillis(),
        ) ?: 0L
        _state.update {
            it.copy(
                lastFullScanMs = last,
                nextAutoScanMs = next,
                scanIntervalDays = store.intervalDays,
                // The summary pairs the full-scan time with the
                // count recorded at that scan (Jit, 9 Dec 2026);
                // pre-fix installs keep their report-derived
                // count until the next full scan records one.
                lastScanAppsChecked = if (store.lastFullScanAppsChecked > 0) {
                    store.lastFullScanAppsChecked
                } else {
                    it.lastScanAppsChecked
                },
            )
        }
    }

    /**
     * Reloads the persisted threat history into state (v2.1.1).
     * v2.1.4: loads on IO behind [persistenceMutex] (previously
     * two synchronous prefs JSON decodes on the main thread, on
     * init and every resume), and merges optimistic marks whose
     * writes are still in flight so a reload never clobbers a
     * just-tapped mark.
     */
    /** "today 9:04 AM" / "yesterday …" / medium date (freshness). */
    private fun formatLastScanLabel(scannedAtMs: Long): String {
        val now = java.util.Calendar.getInstance()
        val then = java.util.Calendar.getInstance().apply {
            timeInMillis = scannedAtMs
        }
        val time = DateFormat.getTimeInstance(DateFormat.SHORT)
            .format(Date(scannedAtMs))
        val sameDay = now.get(java.util.Calendar.YEAR) ==
            then.get(java.util.Calendar.YEAR) &&
            now.get(java.util.Calendar.DAY_OF_YEAR) ==
            then.get(java.util.Calendar.DAY_OF_YEAR)
        val yesterday = java.util.Calendar.getInstance().apply {
            add(java.util.Calendar.DAY_OF_YEAR, -1)
        }
        val isYesterday = yesterday.get(java.util.Calendar.YEAR) ==
            then.get(java.util.Calendar.YEAR) &&
            yesterday.get(java.util.Calendar.DAY_OF_YEAR) ==
            then.get(java.util.Calendar.DAY_OF_YEAR)
        return when {
            sameDay -> localizedContext().getString(
                R.string.v216_last_scan_today_fmt, time,
            )
            isYesterday -> localizedContext().getString(
                R.string.v216_last_scan_yesterday_fmt, time,
            )
            else -> DateFormat.getDateTimeInstance(
                DateFormat.MEDIUM, DateFormat.SHORT,
            ).format(Date(scannedAtMs))
        }
    }

    /** Weekly summary counts from real recorded data (7 days). */
    fun refreshWeeklySummary() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val since = System.currentTimeMillis() - WEEK_MS
                val blocked = AppGraph.flowStore
                    .blockedCountsByCountry(since).values.sum()
                val firewall = AppGraph.tracking.firewallPolicy
                val flagged = com.appcontrol.pro.v2.engine
                    .SmartRunSettingsStore(AppGraph.appContext)
                    .blockedCountries()
                var reviews = 0
                AppGraph.flowStore.destinationsByApp(since).values
                    .flatten().forEach { flow ->
                        val decision = firewall.decisionFor(flow.host, flow.ip)
                        val isReview = when {
                            decision ==
                                com.appcontrol.pro.v2.vpnmode.DestinationDecision.ALLOW ->
                                false
                            firewall.isAppCountryAllowed(
                                flow.packageName, flow.country,
                            ) -> false
                            flow.blocked || firewall.isBlockedDestination(
                                flow.host, flow.ip,
                            ) -> false
                            flow.threatMatch -> true
                            flow.country != null && flow.country in flagged -> true
                            else -> false
                        }
                        if (isReview) reviews++
                    }
                val malware = com.appcontrol.pro.v2.platform.DangerHistoryStore(
                    AppGraph.appContext,
                )
                    .load().count { entry ->
                        entry.firstSeenMs >= since &&
                            com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
                                .isMalware(entry.toDanger())
                    }
                _state.update {
                    it.copy(
                        weeklyBlocked = blocked,
                        weeklyReviews = reviews,
                        weeklyMalware = malware,
                    )
                }
            }
        }
    }

    fun refreshThreatHistory() {
        refreshWeeklySummary()
        viewModelScope.launch {
            val (entries, marks) = persistenceMutex.withLock {
                withContext(Dispatchers.IO) {
                    val loadedEntries = runCatching {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).load()
                    }.getOrDefault(emptyList())
                    val loadedMarks = runCatching {
                        com.appcontrol.pro.v2.platform.NonThreatStore(
                            AppGraph.appContext,
                        ).load()
                    }.getOrDefault(emptyList())
                    loadedEntries to loadedMarks
                }
            }
            _state.update { current ->
                val pending = pendingMarkIds.toSet()
                val mergedMarks = if (pending.isEmpty()) {
                    marks
                } else {
                    val storedIds = marks.map { it.detectionId }.toSet()
                    val optimistic = current.nonThreats.filter {
                        it.detectionId in pending && it.detectionId !in storedIds
                    }
                    optimistic.fold(marks) { acc, mark ->
                        com.appcontrol.pro.v2.engine.NonThreatLogic.addMark(acc, mark)
                    }
                }
                val mergedEntries = if (pending.isEmpty()) {
                    entries
                } else {
                    com.appcontrol.pro.v2.engine.DangerHistoryLogic.nonThreat(
                        entries,
                        pending,
                        System.currentTimeMillis(),
                    )
                }
                current.copy(threatHistory = mergedEntries, nonThreats = mergedMarks)
            }
            // #10: marks may land after the report was applied
            // (cold start) — re-apply so suppressed findings
            // leave Threats at once.
            lastReport?.let { applyReport(it) }
            refreshNonThreatDisableable()
            refreshTrustedApps()
        }
    }

    private var trustedAppsGeneration = 0

    /**
     * Rebuilds the ONE trusted-apps list (v2.1.7, Jit):
     * verified apps (signer DB / Google certs), Safe List apps
     * and user-trusted apps unified, behavior info notes
     * attached per app. Spoof verdicts never enter the list.
     * Dashboard card count == this list's size (one truth).
     */
    fun refreshTrustedApps() {
        val generation = ++trustedAppsGeneration
        viewModelScope.launch {
            val entries = withContext(Dispatchers.IO) {
                buildTrustedApps()
            }
            if (generation != trustedAppsGeneration) return@launch
            _state.update { it.copy(trustedApps = entries) }
        }
    }

    private fun buildTrustedApps(): List<com.appcontrol.pro.ui.v2.state.TrustedAppEntry> {
        val context = AppGraph.appContext
        val pm = context.packageManager
        val marks = _state.value.nonThreats
        val userPackages = marks.map { it.packageName }.toSet()
        val safePackages = runCatching {
            com.appcontrol.pro.v2.platform.SafeListStore(context).packages()
        }.getOrDefault(emptySet())
        val notesByPackage = _state.value.infoNotes.groupBy { it.packageName }
        val installed = runCatching {
            pm.getInstalledPackages(0)
        }.getOrDefault(emptyList())
        val labels = HashMap<String, String>()
        val verified = HashSet<String>()
        val systemPackages = HashSet<String>()
        for (pkg in installed) {
            val name = pkg.packageName ?: continue
            if ((pkg.applicationInfo?.flags ?: 0) and
                android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0
            ) {
                systemPackages += name
            }
            labels[name] = pkg.applicationInfo?.let { info ->
                runCatching { pm.getApplicationLabel(info).toString() }
                    .getOrDefault(name)
            } ?: name
            if (name == context.packageName) continue
            val verdict = runCatching {
                com.appcontrol.pro.v2.platform.TrustedAppsStore
                    .verdictFromPackageManager(context, name)
            }.getOrDefault(com.appcontrol.pro.v2.engine.TrustedVerdict.UNTRUSTED)
            if (verdict == com.appcontrol.pro.v2.engine.TrustedVerdict.TRUSTED) {
                verified += name
            }
        }
        val all = (userPackages + safePackages + verified)
            .filter { it in labels }
        return all.map { pkg ->
            com.appcontrol.pro.ui.v2.state.TrustedAppEntry(
                packageName = pkg,
                appLabel = labels[pkg] ?: pkg,
                source = when {
                    pkg in userPackages ->
                        com.appcontrol.pro.ui.v2.state.TrustedSource.USER
                    pkg in safePackages ->
                        com.appcontrol.pro.ui.v2.state.TrustedSource.SAFE_LIST
                    else -> com.appcontrol.pro.ui.v2.state.TrustedSource.VERIFIED
                },
                notes = notesByPackage[pkg].orEmpty(),
                isSystemApp = systemPackages.contains(pkg),
            )
        }.sortedWith(
            compareBy(
                { it.source.ordinal },
                { it.appLabel.lowercase() },
            ),
        )
    }

    /**
     * "Remove from trusted" (v2.1.7): user-trusted apps lose
     * their marks (the app is re-evaluated at once); Safe List
     * apps leave the Safe List. Verified apps have no remove
     * action — verification is a fact, shown by its tag.
     */
    fun onRemoveTrusted(packageName: String) {
        val entry = _state.value.trustedApps
            .firstOrNull { it.packageName == packageName } ?: return
        when (entry.source) {
            com.appcontrol.pro.ui.v2.state.TrustedSource.USER -> {
                _state.value.nonThreats
                    .filter { it.packageName == packageName }
                    .forEach { onUnmarkNonThreat(it) }
            }
            com.appcontrol.pro.ui.v2.state.TrustedSource.SAFE_LIST ->
                onSafeListRemove(packageName)
            com.appcontrol.pro.ui.v2.state.TrustedSource.VERIFIED -> Unit
        }
    }

    /**
     * Verified Disable availability for non-threat marks
     * (checker D-2): a mark's Disable button is offered only
     * when the app can actually be disabled (app UID, not
     * persistent, not a role holder / device owner — the same
     * public exclusions the battery availability uses; a
     * battery-only fixed exemption does not block disabling).
     */
    private fun refreshNonThreatDisableable() {
        val marks = _state.value.nonThreats
        if (marks.isEmpty()) {
            _state.update { it.copy(nonThreatDisableable = emptySet()) }
            return
        }
        viewModelScope.launch {
            val disableable = runCatching {
                val apps = AppGraph.inventory.listApps()
                    .filter { app -> marks.any { it.packageName == app.packageName } }
                val unavailable = AppGraph.tier0Reads.batteryAvailability(apps)
                apps.filter { app ->
                    com.appcontrol.pro.v2.engine.NonThreatLogic
                        .isDisableable(unavailable[app.packageName])
                }.map { it.packageName }.toSet()
            }.getOrDefault(emptySet())
            _state.update { it.copy(nonThreatDisableable = disableable) }
        }
    }

    /**
     * "Mark as non-threat" (v2.1.1): suppresses this exact detection
     * for this app as scanned (package + detection + APK hash). The
     * danger leaves the active list, its notification is cancelled,
     * and history records the NON_THREAT outcome.
     *
     * v2.1.4 instant path: the card disappears, the score restores
     * and the Non-threats list updates synchronously in this call
     * (same frame as the tap). The APK hash, store writes and the
     * report-merger removal run afterwards in the background
     * ([persistMark]); previously the UI waited for all of them —
     * including a full-APK SHA-256 and a ScanGate wait behind any
     * running scan — which is why marking felt slow. If the
     * background save fails, [reconcileMarkFailure] restores the
     * card and surfaces the error; nothing diverges silently.
     */
    fun onMarkNonThreat(finding: DangerFinding) {
        if (finding.packageName.isBlank()) return
        val nowMs = System.currentTimeMillis()
        // Prefer the real domain danger (report or live run) so
        // the persisted mark keeps its full AppRef + structured
        // permissionRisk; rebuilding from the UI finding drops
        // them. The rebuild remains only as a last resort.
        val danger = lastReport?.dangers?.firstOrNull { it.id == finding.id }
            ?: currentLiveDomainDangers().firstOrNull { it.id == finding.id }
            ?: dangerFromFinding(finding)
        // Display-only mark until persistence fills in the APK
        // hash; suppression reads the store, never this instance.
        val optimisticMark = com.appcontrol.pro.v2.engine.NonThreatLogic
            .markFrom(danger, null, nowMs) ?: return
        // v2.1.3: a live (mid-scan) box marked non-threat leaves
        // the live list at once and stays out of this run's
        // remaining mappings and final report.
        dismissedLiveIds += finding.id
        pendingMarkIds += finding.id
        val remainingReport = lastReport?.let { report ->
            val remaining = report.dangers.filterNot { it.id == finding.id }
            report.copy(
                dangers = remaining,
                score = com.appcontrol.pro.v2.engine.ScoreEngine.score(remaining),
            )
        }
        if (remainingReport != null) lastReport = remainingReport
        val remainingLive = currentLiveDomainDangers()
        _state.update { current ->
            current
                .withThreatsResolved(
                    resolvedIds = setOf(finding.id),
                    remainingReportDangers = remainingReport?.dangers,
                    remainingLiveDangers = remainingLive,
                    shizukuChangeable = current.shizukuConnected,
                )
                .withOptimisticMark(optimisticMark, nowMs)
        }
        refreshNonThreatDisableable()
        viewModelScope.launch {
            val persistedMark = persistMark(finding, danger, nowMs)
            if (persistedMark != null) {
                pendingMarkIds -= finding.id
                // Swap the display mark for the persisted one
                // (real APK hash) — unless the user already
                // unmarked meanwhile.
                if (_state.value.nonThreats.any {
                        it.detectionId == finding.id &&
                            it.packageName == finding.packageName
                    }
                ) {
                    _state.update { it.withPersistedMark(persistedMark) }
                }
            } else {
                reconcileMarkFailure(finding, danger, optimisticMark)
            }
        }
    }

    /**
     * Background persistence for a non-threat mark (v2.1.4):
     * hash → mark store → history → notification cancel →
     * report-merger removal, verified against the stored report.
     * Returns the persisted mark, or null when any step failed
     * (the caller reconciles the optimistic UI).
     */
    private suspend fun persistMark(
        finding: DangerFinding,
        danger: com.appcontrol.pro.v2.domain.Danger,
        nowMs: Long,
    ): com.appcontrol.pro.v2.engine.NonThreatMark? {
        val hash = if (finding.destinationHost != null ||
            finding.destinationIp != null
        ) {
            null // destination detection: signature pins the destination
        } else {
            runCatching {
                withContext(Dispatchers.IO) {
                    val sourceDir = AppGraph.appContext.packageManager
                        .getApplicationInfo(finding.packageName, 0).sourceDir
                    com.appcontrol.pro.v2.data.ApkHashing
                        .sha256Hex(java.io.File(sourceDir))
                }
            }.getOrNull()
        }
        val mark = com.appcontrol.pro.v2.engine.NonThreatLogic
            .markFrom(danger, hash, nowMs) ?: return null
        val stored = runCatching {
            persistenceMutex.withLock {
                withContext(Dispatchers.IO) {
                    com.appcontrol.pro.v2.platform.NonThreatStore(
                        AppGraph.appContext,
                    ).add(mark)
                    com.appcontrol.pro.v2.platform.DangerHistoryStore(
                        AppGraph.appContext,
                    ).markNonThreat(listOf(finding.id), nowMs)
                }
            }
        }.isSuccess
        if (!stored) return null
        runCatching {
            com.appcontrol.pro.v2.platform.DangerNotifier
                .cancelDanger(AppGraph.appContext, finding.id)
        }
        // Persist the removal from the stored report (merger
        // recomputes the stored score). The merger swallows its
        // own failures, so verify the id is really gone; retry
        // once before reporting failure.
        if (!removeIdsFromStoredReport(setOf(finding.id))) return null
        return mark
    }

    /**
     * Removes [ids] from the persisted report under [ScanGate]
     * and verifies they are gone (v2.1.4). True when the stored
     * report no longer lists them (or no report exists yet).
     */
    private suspend fun removeIdsFromStoredReport(ids: Set<String>): Boolean {
        repeat(2) {
            runCatching {
                com.appcontrol.pro.v2.engine.ScanGate.withLock {
                    com.appcontrol.pro.v2.engine.DangerReportMerger
                        .removeIds(AppGraph.db, ids)
                }
            }
            val stored = runCatching { AppGraph.db.latestScanReport() }.getOrNull()
            if (stored == null || stored.dangers.none { it.id in ids }) {
                return true
            }
        }
        return false
    }

    /**
     * Marks a finding (and its package's other mitigatable
     * findings) mitigated after a verified containment action
     * (v2.1.4, audit C): the cards stay visible as mitigated,
     * the score reflects the halved deduction, and the state
     * persists. A later scan re-derives mitigation from real
     * readback (netpolicy), so an undone containment un-mitigates.
     */
    private suspend fun markFindingMitigated(finding: DangerFinding) {
        val report = lastReport
        val updatedDangers = report?.dangers?.map { danger ->
            if (danger.app?.packageName == finding.packageName &&
                danger.kind in MITIGATABLE_UI_KINDS
            ) {
                danger.copy(mitigated = true)
            } else {
                danger
            }
        }.orEmpty()
        if (report != null && updatedDangers.isNotEmpty()) {
            lastReport = report.copy(
                dangers = updatedDangers,
                score = com.appcontrol.pro.v2.engine.ScoreEngine.score(updatedDangers),
            )
        }
        _state.update { current ->
            fun mark(findings: List<DangerFinding>): List<DangerFinding> =
                findings.map { item ->
                    if (item.packageName == finding.packageName &&
                        item.kind in MITIGATABLE_UI_KINDS
                    ) {
                        item.copy(mitigated = true)
                    } else {
                        item
                    }
                }
            current.copy(
                dangers = mark(current.dangers),
                liveDangers = mark(current.liveDangers),
                actingDangerId = null,
                selectedDanger = null,
                score = lastReport?.score ?: current.score,
            )
        }
        val toPersist = updatedDangers.filter { it.mitigated }
        if (toPersist.isNotEmpty()) {
            runCatching {
                com.appcontrol.pro.v2.engine.ScanGate.withLock {
                    com.appcontrol.pro.v2.engine.DangerReportMerger
                        .upsert(AppGraph.db, toPersist)
                }
            }
        }
        refreshDangersFromStore()
    }

    /**
     * A mark's background save failed (v2.1.4): restore the card,
     * roll back the optimistic mark/history outcome, and say so.
     * Dangers/score re-derive from persisted truth (store report
     * + coordinator live state), never from a stale snapshot.
     */
    private fun reconcileMarkFailure(
        finding: DangerFinding,
        danger: com.appcontrol.pro.v2.domain.Danger,
        optimisticMark: com.appcontrol.pro.v2.engine.NonThreatMark,
    ) {
        dismissedLiveIds -= finding.id
        pendingMarkIds -= finding.id
        val nowMs = System.currentTimeMillis()
        val error = localizedContext().getString(R.string.v214_mark_non_threat_failed)
        // The optimistic mark already removed this danger from
        // lastReport; put the domain danger back before the
        // restore so the score snapshot includes the restored
        // card in the same frame (the store resync below then
        // confirms it from persisted truth).
        val restoredReport = lastReport?.let { report ->
            if (report.dangers.any { it.id == finding.id }) {
                report
            } else {
                val dangers = report.dangers + danger
                report.copy(
                    dangers = dangers,
                    score = com.appcontrol.pro.v2.engine.ScoreEngine.score(dangers),
                )
            }
        }
        if (restoredReport != null) lastReport = restoredReport
        _state.update { current ->
            current
                .withMarkReconciled(optimisticMark, nowMs, error)
                .withFindingRestored(
                    finding = finding,
                    reportDangers = restoredReport?.dangers,
                    liveDangers = currentLiveDomainDangers(),
                    shizukuChangeable = current.shizukuConnected,
                )
        }
        // Resync from persisted truth: the stored report still
        // lists the danger (its removal is what failed), and a
        // running scan re-maps the live box now that the id is
        // no longer dismissed.
        liveMappedHash = Int.MIN_VALUE
        applyRunState(com.appcontrol.pro.v2.engine.ScanCoordinator.state.value)
        refreshDangersFromStore()
    }

    /** Domain danger rebuilt from a UI finding (mark persistence input). */
    private fun dangerFromFinding(
        finding: DangerFinding,
    ): com.appcontrol.pro.v2.domain.Danger =
        com.appcontrol.pro.v2.domain.Danger(
            id = finding.id,
            app = com.appcontrol.pro.v2.domain.AppRef(
                packageName = finding.packageName,
                label = finding.appName,
                uid = 0,
                isSystem = finding.isSystemApp,
                versionCode = 0L,
                installer = null,
                firstInstallMs = 0L,
                lastUpdateMs = 0L,
                hasLauncher = true,
            ),
            kind = finding.kind,
            severity = when (finding.severity) {
                Severity.CRITICAL ->
                    com.appcontrol.pro.v2.domain.DangerSeverity.CRITICAL
                Severity.HIGH ->
                    com.appcontrol.pro.v2.domain.DangerSeverity.HIGH
                Severity.MEDIUM ->
                    com.appcontrol.pro.v2.domain.DangerSeverity.MEDIUM
                Severity.LOW ->
                    com.appcontrol.pro.v2.domain.DangerSeverity.LOW
            },
            title = finding.title,
            reason = finding.reason,
            evidence = finding.evidence ?: "",
            action = null,
            destinationHost = finding.destinationHost,
            destinationIp = finding.destinationIp,
            systemClass = if (finding.isOemApp) {
                com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED
            } else if (finding.isSystemApp) {
                com.appcontrol.pro.v2.domain.SystemAppClass.UNKNOWN_SYSTEM
            } else {
                com.appcontrol.pro.v2.domain.SystemAppClass.USER
            },
            targetPermissions = finding.targetPermissions,
        )


    /**
     * Removes a non-threat mark: detection + notifications resume
     * (history reactivates; a rescan re-alerts if still present).
     */
    fun onUnmarkNonThreat(mark: com.appcontrol.pro.v2.engine.NonThreatMark) {
        // #11: unmarking a Safe List mark also leaves the Safe
        // List (one truth — the app returns to normal
        // evaluation; manual marks are untouched).
        if (mark.fromSafeList) {
            onSafeListRemove(mark.packageName)
            return
        }
        val nowMs = System.currentTimeMillis()
        // v2.1.4: the mark leaves the list in the tap frame; the
        // store writes follow in tap order behind any in-flight
        // mark persistence. A failed write restores the mark and
        // says so; the rescan runs only after the removal is
        // really stored (a scan must not read a stale mark).
        pendingMarkIds -= mark.detectionId
        _state.update { it.withOptimisticUnmark(mark, nowMs) }
        viewModelScope.launch {
            val stored = runCatching {
                persistenceMutex.withLock {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.NonThreatStore(
                            AppGraph.appContext,
                        ).remove(mark.packageName, mark.detectionId)
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).markReactivated(listOf(mark.detectionId), nowMs)
                    }
                }
            }.isSuccess
            if (stored) {
                // v2.1.7: unmarking re-derives only this app.
                recheckPackage(
                    mark.packageName,
                    com.appcontrol.pro.v2.engine.InstallKind.PERMISSION_CHANGE,
                )
            } else {
                _state.update {
                    it.withUnmarkReconciled(
                        mark,
                        System.currentTimeMillis(),
                        localizedContext().getString(R.string.v214_unmark_failed),
                    )
                }
            }
        }
    }

    /** Opens a non-threat mark's details (the suppressed detection). */
    fun onNonThreatTap(mark: com.appcontrol.pro.v2.engine.NonThreatMark) {
        viewModelScope.launch {
            // Recorded details (with the non-threat outcome line)
            // when history has the detection; the mark's own
            // payload otherwise — never a dead tap.
            val entry = runCatching {
                com.appcontrol.pro.v2.platform.DangerHistoryStore(
                    AppGraph.appContext,
                ).byId(mark.detectionId)
            }.getOrNull()
            if (entry != null) {
                _state.update { it.copy(highlightedDangerId = entry.id) }
                openRecorded(entry)
            } else {
                onDangerTap(mark.toDanger().toFinding(localizedContext()))
            }
        }
    }

    /**
     * Disables a non-threat-marked app directly (v2.1.3 Non-threats
     * actions): Shizuku one-tap when connected, else the App info
     * page where Disable lives. The mark stays (the detection is
     * still suppressed); detection state refreshes on return.
     */
    fun onNonThreatDisable(mark: com.appcontrol.pro.v2.engine.NonThreatMark) {
        // Verified-availability guard (checker D-2): never run
        // a disable that cannot take effect on this phone.
        if (mark.packageName !in _state.value.nonThreatDisableable) {
            _state.update {
                it.copy(
                    nonThreatActionError = localizedContext()
                        .getString(R.string.v214r3_disable_unavailable),
                )
            }
            return
        }
        onNonThreatAppAction(mark, DangerAction.DISABLE_APP)
    }

    /**
     * Uninstalls a non-threat-marked app directly (v2.1.3): Shizuku
     * uninstall when connected (verified), else the system
     * uninstall confirmation. A verified uninstall removes the
     * mark with the app.
     */
    fun onNonThreatUninstall(mark: com.appcontrol.pro.v2.engine.NonThreatMark) {
        onNonThreatAppAction(mark, DangerAction.UNINSTALL)
    }

    private fun onNonThreatAppAction(
        mark: com.appcontrol.pro.v2.engine.NonThreatMark,
        action: DangerAction,
    ) {
        if (_state.value.nonThreatActingPackage != null) return
        // v2.1.4: the row shows its in-flight state in the tap
        // frame instead of waiting for the gateway round trip.
        _state.update {
            it.copy(
                nonThreatActionError = null,
                nonThreatActingPackage = mark.packageName,
            )
        }
        if (!settledConnectedNow()) {
            val intent = when (action) {
                DangerAction.UNINSTALL ->
                    com.appcontrol.pro.v2.data.Tier0Actions
                        .uninstallIntent(mark.packageName)
                else ->
                    com.appcontrol.pro.v2.data.Tier0Actions
                        .disableSettingsIntent(mark.packageName)
            }
            val launched = runCatching {
                AppGraph.appContext.startActivity(intent)
            }.isSuccess
            _state.update { it.copy(nonThreatActingPackage = null) }
            if (launched) {
                pendingTier0Packages += mark.packageName
            } else {
                // v2.1.3: a failed settings trip is visible, never silent.
                _state.update {
                    it.copy(
                        nonThreatActionError = localizedContext()
                            .getString(R.string.v213_non_threat_action_failed),
                    )
                }
            }
            return
        }
        viewModelScope.launch {
            val result = runCatching {
                when (action) {
                    DangerAction.UNINSTALL ->
                        AppGraph.gateway.uninstallApp(mark.packageName)
                    else -> AppGraph.gateway.disableApp(mark.packageName)
                }
            }.getOrElse {
                // Cancellation must propagate (bulk Stop): a
                // swallowed CancellationException would keep the
                // run going after the user stopped it.
                if (it is kotlinx.coroutines.CancellationException) throw it
                OpResult.Failed(it.message ?: "Action failed")
            }
            if (result is OpResult.Success && action == DangerAction.UNINSTALL) {
                // The mark goes with the app — in memory at once,
                // in the store behind it (v2.1.4).
                _state.update { current ->
                    current.copy(
                        nonThreats = com.appcontrol.pro.v2.engine.NonThreatLogic
                            .removeForPackage(current.nonThreats, mark.packageName),
                    )
                }
                runCatching {
                    persistenceMutex.withLock {
                        withContext(Dispatchers.IO) {
                            com.appcontrol.pro.v2.platform.NonThreatStore(
                                AppGraph.appContext,
                            ).removeForPackage(mark.packageName)
                        }
                    }
                }
            }
            _state.update { current ->
                val withError = if (result !is OpResult.Success) {
                    // v2.1.3: Failed/Unverified results surface on the
                    // Non-threats screen instead of vanishing.
                    val reason = result.failureReason
                    val base = localizedContext()
                        .getString(R.string.v213_non_threat_action_failed)
                    current.copy(
                        nonThreatActionError =
                            if (reason.isNullOrBlank()) base else "$base ($reason)",
                    )
                } else {
                    current
                }
                withError.copy(nonThreatActingPackage = null)
            }
            requestCountsRefresh()
        }
    }

    fun onDismissNonThreatActionError() {
        _state.update { it.copy(nonThreatActionError = null) }
    }

    // -- Trusted apps screen actions (v2.1.7 unified list) ----

    /** Opens the recorded detection details for a trusted app. */
    fun onTrustedViewDetails(packageName: String) {
        val mark = _state.value.nonThreats
            .firstOrNull { it.packageName == packageName } ?: return
        onNonThreatTap(mark)
    }

    fun onTrustedDisable(packageName: String) {
        val mark = _state.value.nonThreats
            .firstOrNull { it.packageName == packageName } ?: return
        onNonThreatDisable(mark)
    }

    fun onTrustedUninstall(packageName: String) {
        val mark = _state.value.nonThreats
            .firstOrNull { it.packageName == packageName } ?: return
        onNonThreatUninstall(mark)
    }

    /** Dismisses the optimistic-action failure line (v2.1.4). */
    fun onDismissDashboardActionError() {
        _state.update { it.copy(dashboardActionError = null) }
    }

    fun onDangerTap(finding: DangerFinding) {
        // Direct live taps (dashboard boxes) own the sheet;
        // recorded-details tracking applies only via openRecorded.
        selectedHistoryEntry = null
        _state.update { it.copy(selectedDanger = finding, actionError = null) }
    }

    fun onDismissDangerDetail() {
        selectedHistoryEntry = null
        _state.update { it.copy(selectedDanger = null, actionError = null) }
    }

    /**
     * "Ignore this app": hides future behavior findings for the app
     * (offline-engine and network warnings still apply). Rescans so the score
     * and danger list update honestly.
     */
    fun onIgnoreDangerApp() {
        val pkg = _state.value.selectedDanger?.packageName ?: return
        val nowMs = System.currentTimeMillis()
        // v2.1.4: the sheet closes and the history outcome lands
        // in the tap frame; the writes + rescan follow. The card
        // itself clears when the rescan applies (ignore affects
        // behavior findings only — removing the card before the
        // rescan could hide a non-behavior danger).
        onDismissDangerDetail()
        _state.update { it.withHistoryIgnored(pkg, nowMs) }
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    com.appcontrol.pro.v2.behavior.BehaviorSettings(AppGraph.appContext)
                        .ignoreApp(pkg)
                }
            }
            runCatching {
                persistenceMutex.withLock {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).markIgnored(pkg, nowMs)
                    }
                }
            }
            // v2.1.7: ignore affects this app's behavior
            // findings only — recheck just this app.
            recheckPackage(
                pkg,
                com.appcontrol.pro.v2.engine.InstallKind.PERMISSION_CHANGE,
            )
        }
    }

    /**
     * Executes one danger action (primary or secondary button, v2.1).
     *
     * Honesty rules:
     *  - OPEN_SETTINGS only navigates to the exact settings screen; it
     *    never claims a fix and never removes the danger — the next scan
     *    re-evaluates whether the setting actually changed.
     *  - Tier-0 (no Shizuku) routes to the system page/confirmation that
     *    performs the action; the danger stays listed until a rescan.
     *  - Shizuku actions remove the danger only on [OpResult.Success]
     *    (verify-after-write). Failures and unverified results surface in
     *    [DashboardUiState.actionError] instead of being swallowed.
     */
    fun onDangerAction(finding: DangerFinding, action: DangerAction) {
        if (_state.value.actingDangerId != null) return
        if (_state.value.fixAllProgress != null) return
        if (action == DangerAction.NONE) return
        _state.update {
            it.copy(
                actionError = null,
                actionErrorDetail = null,
                actionEscalationFindingId = null,
            )
        }

        if (action == DangerAction.OPEN_SETTINGS) {
            openSettingsTarget(finding)
            // Returning from Settings re-checks the danger state
            // (v2.1.2: OEM cards refresh on return).
            pendingTier0Packages += finding.packageName
            _state.update { it.copy(selectedDanger = null) }
            return
        }

        // v2.1.4 network containment: the per-app Data network /
        // Wi-Fi toggles live on the Network management page in
        // both tiers — guided deep link, never Settings home.
        // Return re-reads the real state (audit C readback rule).
        if (action == DangerAction.TURN_OFF_DATA_NETWORK ||
            action == DangerAction.TURN_OFF_WIFI
        ) {
            val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                AppGraph.appContext,
                com.appcontrol.pro.v2.data.DeepLinkTarget.APP_BG_DATA,
                finding.packageName,
            )
            if (!outcome.launched) {
                _state.update {
                    it.copy(
                        actionError = localizedContext().getString(
                            R.string.v214_open_settings_failed,
                        ),
                    )
                }
            }
            pendingTier0Packages += finding.packageName
            _state.update { it.copy(selectedDanger = null) }
            return
        }

        // Tier-0: without Shizuku, route to the system page that does it.
        if (!settledConnectedNow()) {
            if (action == DangerAction.REMOVE_PERMISSION) {
                // v2.1.4: special access → its exact page;
                // runtime permission → Permissions page focused
                // on the target. Shared resolver, never home.
                val first = finding.targetPermissions.firstOrNull()
                val outcome = when (first) {
                    "android.permission.SYSTEM_ALERT_WINDOW" ->
                        com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                            AppGraph.appContext,
                            com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_OVERLAY,
                            finding.packageName,
                        )
                    "android.permission.REQUEST_INSTALL_PACKAGES" ->
                        com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                            AppGraph.appContext,
                            com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_INSTALL_UNKNOWN,
                            finding.packageName,
                        )
                    "android.permission.BIND_ACCESSIBILITY_SERVICE" ->
                        com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                            AppGraph.appContext,
                            com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_ACCESSIBILITY,
                            finding.packageName,
                        )
                    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" ->
                        com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                            AppGraph.appContext,
                            com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS,
                            finding.packageName,
                        )
                    "android.permission.BIND_DEVICE_ADMIN" ->
                        com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                            AppGraph.appContext,
                            com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_DEVICE_ADMIN,
                            finding.packageName,
                        )
                    else ->
                        com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                            AppGraph.appContext,
                            com.appcontrol.pro.v2.data.DeepLinkTarget.APP_PERMISSION_DETAIL,
                            finding.packageName,
                            permission = first,
                        )
                }
                if (!outcome.launched) {
                    _state.update {
                        it.copy(
                            actionError = localizedContext().getString(
                                R.string.v214_open_settings_failed,
                            ),
                        )
                    }
                }
                pendingTier0Packages += finding.packageName
                _state.update { it.copy(selectedDanger = null) }
                return
            }
            if (action == DangerAction.RESTRICT_DATA) {
                // Per-app Network management page (audit C):
                // Data network / Wi-Fi / Background data use.
                val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                    AppGraph.appContext,
                    com.appcontrol.pro.v2.data.DeepLinkTarget.APP_BG_DATA,
                    finding.packageName,
                )
                if (!outcome.launched) {
                    _state.update {
                        it.copy(
                            actionError = localizedContext().getString(
                                R.string.v214_open_settings_failed,
                            ),
                        )
                    }
                }
                pendingTier0Packages += finding.packageName
                _state.update { it.copy(selectedDanger = null) }
                return
            }
            if (action == DangerAction.RESTRICT_BACKGROUND) {
                // Shared battery deep-link resolver (v2.1.4):
                // closest exact battery page, never Settings home.
                val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                    AppGraph.appContext,
                    com.appcontrol.pro.v2.data.DeepLinkTarget.APP_BATTERY,
                    finding.packageName,
                )
                if (!outcome.launched) {
                    _state.update {
                        it.copy(
                            actionError = localizedContext().getString(
                                R.string.v214_open_settings_failed,
                            ),
                        )
                    }
                }
                pendingTier0Packages += finding.packageName
                _state.update { it.copy(selectedDanger = null) }
                return
            }
            val intent = when (action) {
                DangerAction.DISABLE_NOTIFICATIONS ->
                    com.appcontrol.pro.v2.data.Tier0Actions.notificationSettingsIntent(finding.packageName)
                DangerAction.RESTRICT_DATA ->
                    com.appcontrol.pro.v2.data.Tier0Actions.dataSettingsIntent(finding.packageName)
                DangerAction.RESTRICT_BACKGROUND ->
                    // Handled above via the battery deep-link resolver.
                    null
                DangerAction.DISABLE_APP ->
                    // App info holds Disable (system apps) / Force stop.
                    com.appcontrol.pro.v2.data.Tier0Actions
                        .disableSettingsIntent(finding.packageName)
                DangerAction.UNINSTALL ->
                    com.appcontrol.pro.v2.data.Tier0Actions.uninstallIntent(finding.packageName)
                // Handled above via the shared deep-link resolver.
                DangerAction.REMOVE_PERMISSION ->
                    com.appcontrol.pro.v2.data.Tier0Actions
                        .appPermissionsIntent(finding.packageName)
                // ALLOW_DESTINATION / BLOCK_DESTINATION /
                // RETRY_DB_UPDATE have no settings intent: they
                // execute directly below.
                DangerAction.OPEN_SETTINGS, DangerAction.NONE,
                DangerAction.ALLOW_DESTINATION, DangerAction.BLOCK_DESTINATION,
                DangerAction.ALLOW_ONCE_DESTINATION,
                DangerAction.RETRY_DB_UPDATE,
                // Guided network containment returns earlier.
                DangerAction.TURN_OFF_DATA_NETWORK,
                DangerAction.TURN_OFF_WIFI -> null
            }
            if (intent != null) {
                var started = runCatching {
                    AppGraph.appContext.startActivity(intent)
                }.isSuccess
                if (!started && action == DangerAction.REMOVE_PERMISSION) {
                    // Permissions screen missing on this build:
                    // App info (Permissions entry inside) instead.
                    started = runCatching {
                        AppGraph.appContext.startActivity(
                            com.appcontrol.pro.v2.data.Tier0Actions
                                .appDetailsIntent(finding.packageName),
                        )
                    }.isSuccess
                }
                if (!started && action == DangerAction.RESTRICT_DATA) {
                    // Data-usage action unsupported on this build:
                    // App info (Mobile data & Wi-Fi inside) instead.
                    started = runCatching {
                        AppGraph.appContext.startActivity(
                            com.appcontrol.pro.v2.data.Tier0Actions
                                .appDetailsIntent(finding.packageName),
                        )
                    }.isSuccess
                }
                if (!started) {
                    // Guided tap that opens nothing must say so in
                    // the tap frame, never read as a dead tap.
                    _state.update {
                        it.copy(
                            actionError = localizedContext().getString(
                                R.string.v214_open_settings_failed,
                            ),
                        )
                    }
                }
                // Returning from Settings re-checks the danger state.
                pendingTier0Packages += finding.packageName
                _state.update { it.copy(selectedDanger = null) }
                return
            }
        }

        // Tap-frame binding (v2.1.4 latency contract): the
        // acting state lands synchronously, before any async
        // gateway work is launched, so the tapped card shows
        // its in-flight state in the same frame as the tap.
        // executeAndResolve clears it on every outcome —
        // resolved/mitigated, or rolled back with a plain
        // error on failure/unverified.
        _state.update {
            it.copy(actingDangerId = finding.id, actionError = null)
        }
        viewModelScope.launch {
            executeAndResolve(finding, action, reportError = true)
        }
    }

    /** Outcome of one executed danger fix (single + bulk paths). */
    private enum class FixOutcome { RESOLVED, MITIGATED, FAILED, UNVERIFIED }

    /** One executed fix: outcome + plain failure reason (bulk results). */
    private data class FixResult(
        val outcome: FixOutcome,
        val reason: String = "",
    )

    /**
     * Executes one direct danger action and reflects its result
     * in state the moment it lands (v2.1.4): success resolves
     * the card + restores score points immediately (persistence
     * behind it), mitigation marks the card mitigated, failure
     * keeps the card. Shared by the single-action path and bulk
     * "Fix all" so both behave identically per item.
     */
    private suspend fun executeAndResolve(
        finding: DangerFinding,
        action: DangerAction,
        reportError: Boolean,
    ): FixResult {
        val result: OpResult = runCatching {
                when (action) {
                    DangerAction.DISABLE_NOTIFICATIONS ->
                        AppGraph.gateway.setNotifications(finding.packageName, enabled = false)
                    DangerAction.RESTRICT_DATA -> {
                        val uid = AppGraph.inventory.uidOf(finding.packageName)
                        if (uid == null) OpResult.Failed("App not found")
                        else AppGraph.gateway.setBgDataRestricted(uid, restricted = true)
                    }
                    DangerAction.RESTRICT_BACKGROUND ->
                        AppGraph.gateway.setBatteryMode(
                            finding.packageName,
                            com.appcontrol.pro.v2.domain.BatteryMode.DISABLE,
                        )
                    DangerAction.DISABLE_APP -> AppGraph.gateway.disableApp(finding.packageName)
                    DangerAction.UNINSTALL -> AppGraph.gateway.uninstallApp(finding.packageName)
                    // OEM "Remove permission" (v2.1.2): Shizuku
                    // one-tap revoke with readback verification.
                    // v2.1.3: findings without stamped targets
                    // (user-app permission combos) resolve their
                    // removable sensitive permissions live, so the
                    // one-tap revoke works for every permission box.
                    DangerAction.REMOVE_PERMISSION -> {
                        // v2.1.4: PackageManager IPC off the main
                        // thread (this ran inside a Main-dispatcher
                        // launch before). Runtime permissions go
                        // through pm revoke; appop special access
                        // through the appop writer — both with
                        // readback. Success only when every target
                        // verified changed.
                        val targets = finding.targetPermissions.ifEmpty {
                            withContext(Dispatchers.IO) {
                                resolveRemovableSensitivePermissions(finding.packageName)
                            }
                        }
                        val special = targets.filter {
                            com.appcontrol.pro.v2.engine.SpecialAccess.isSpecial(it)
                        }
                        val runtime = targets - special.toSet()
                        var failure: String? = null
                        if (runtime.isNotEmpty()) {
                            val revokeResult = AppGraph.gateway.revokePermissions(
                                finding.packageName, runtime,
                            )
                            if (revokeResult is OpResult.Failed) {
                                failure = revokeResult.reason
                            } else if (revokeResult is OpResult.Unverified) {
                                failure = "unverified"
                            }
                        }
                        for (permission in special) {
                            val specialResult = AppGraph.gateway.setSpecialAccess(
                                finding.packageName, permission, allowed = false,
                            )
                            if (specialResult is OpResult.Failed) {
                                failure = specialResult.reason
                            } else if (specialResult is OpResult.Unverified) {
                                failure = "unverified"
                            }
                        }
                        when {
                            targets.isEmpty() ->
                                OpResult.Failed("No removable permissions for this app")
                            failure == null -> OpResult.Success
                            failure == "unverified" -> OpResult.Unverified
                            else -> OpResult.Failed(failure)
                        }
                    }
                    // Malware containment (v2.1.3): block the
                    // recorded threat destination in the firewall.
                    // Success requires the verified block decision.
                    DangerAction.BLOCK_DESTINATION -> {
                        val ip = finding.destinationIp
                        if (ip.isNullOrBlank()) {
                            OpResult.Failed("Destination not recorded for this danger")
                        } else if (
                            AppGraph.egress.firewallPolicy.blockDestination(
                                finding.destinationHost, ip,
                            )
                        ) {
                            OpResult.Success
                        } else {
                            OpResult.Failed("The firewall did not accept the change")
                        }
                    }
                    // Firewall allow (audit G3): persist the user allow
                    // decision and push it to the engine; only a
                    // verified acceptance removes the danger.
                    DangerAction.ALLOW_DESTINATION -> {
                        val ip = finding.destinationIp
                        if (ip.isNullOrBlank()) {
                            OpResult.Failed("Destination not recorded for this danger")
                        } else if (
                            AppGraph.egress.firewallPolicy.allowDestination(
                                finding.destinationHost, ip,
                            )
                        ) {
                            OpResult.Success
                        } else {
                            OpResult.Failed("The firewall did not accept the change")
                        }
                    }
                    // Allow once (Jit, 9 Dec 2026): session-only
                    // allow for a flagged-country review; the
                    // next flagged connection blocks again.
                    DangerAction.ALLOW_ONCE_DESTINATION -> {
                        val ip = finding.destinationIp
                        if (ip.isNullOrBlank()) {
                            OpResult.Failed("Destination not recorded for this danger")
                        } else if (
                            AppGraph.egress.firewallPolicy.allowOnce(
                                finding.destinationHost, ip,
                            )
                        ) {
                            OpResult.Success
                        } else {
                            OpResult.Failed("The firewall did not accept the change")
                        }
                    }
                    // Protection-database retry (v2.1.2): re-download
                    // and verify the pack now. Success requires a
                    // verified database afterwards — the updater's
                    // surfacing clears the warning; anything else
                    // keeps it with an honest failure line.
                    DangerAction.RETRY_DB_UPDATE -> {
                        val outcome = AppGraph.offlineDbUpdater
                            .checkAndUpdate(force = true)
                        if (AppGraph.offlineDbManager.state.value.ready &&
                            outcome !is com.appcontrol.pro.v2.offline.OfflineUpdateOutcome.Failed
                        ) {
                            OpResult.Success
                        } else {
                            OpResult.Failed(
                                localizedContext().getString(
                                    R.string.db_warning_retry_failed,
                                ),
                            )
                        }
                    }
                    // Guided actions return before this block.
                    DangerAction.OPEN_SETTINGS, DangerAction.NONE,
                    DangerAction.TURN_OFF_DATA_NETWORK,
                    DangerAction.TURN_OFF_WIFI -> OpResult.Success
                }
            }.getOrElse { OpResult.Failed(it.message ?: "Action failed") }

            when (result) {
                is OpResult.Success -> {
                    // v2.1.4 mitigation honesty (audit C): a
                    // containment action (background data off,
                    // destination blocked) on a permission/network
                    // finding reduces exposure but does NOT remove
                    // the access. The finding stays listed as
                    // mitigated with its deduction halved — never
                    // presented as resolved. (For an excess-
                    // background-data finding itself, turning
                    // background data off is the resolution.)
                    val mitigating = (action == DangerAction.RESTRICT_DATA ||
                        action == DangerAction.BLOCK_DESTINATION) &&
                        finding.kind in MITIGATABLE_UI_KINDS
                    if (mitigating) {
                        availabilityProvider.invalidate(finding.packageName)
                        markFindingMitigated(finding)
                        return FixResult(FixOutcome.MITIGATED)
                    }
                    availabilityProvider.invalidate(finding.packageName)
                    // v2.1.3: the resolved box clears everywhere at
                    // once — report list, live list, persisted
                    // report — and its score points restore live.
                    // v2.1.4: the UI clears in this same frame; the
                    // persisted-report removal + history write run
                    // behind it (previously the card waited for a
                    // ScanGate lock behind any running scan, a
                    // full findings remap and two store reloads).
                    val resolvesPackage = action == DangerAction.DISABLE_APP ||
                        action == DangerAction.UNINSTALL
                    val resolvedIds = if (resolvesPackage) {
                        (_state.value.dangers + _state.value.liveDangers)
                            .filter { it.packageName == finding.packageName }
                            .map { it.id }.toSet() + finding.id
                    } else {
                        setOf(finding.id)
                    }
                    dismissedLiveIds += resolvedIds
                    val nowMs = System.currentTimeMillis()
                    val remainingReport = lastReport?.let { report ->
                        val remaining = report.dangers.filterNot { it.id in resolvedIds }
                        report.copy(
                            dangers = remaining,
                            score = com.appcontrol.pro.v2.engine.ScoreEngine
                                .score(remaining),
                        )
                    }
                    if (remainingReport != null) lastReport = remainingReport
                    val remainingLive = currentLiveDomainDangers()
                    // History ids the store write will solve —
                    // mirrored in memory at once (state mirrors
                    // the store, so the sets agree).
                    // v2.1.4: an allow-decision is recorded as
                    // ALLOWED, never SOLVED — History must say
                    // the user allowed the risky connection.
                    val isAllowDecision = action == DangerAction.ALLOW_DESTINATION
                    val solvedHistoryIds = if (resolvesPackage) {
                        _state.value.threatHistory
                            .filter { it.packageName == finding.packageName }
                            .map { it.id }
                    } else {
                        listOf(finding.id)
                    }
                    _state.update { current ->
                        val resolved = current.withThreatsResolved(
                            resolvedIds = resolvedIds,
                            remainingReportDangers = remainingReport?.dangers,
                            remainingLiveDangers = remainingLive,
                            shizukuChangeable = current.shizukuConnected,
                        )
                        val withHistory = if (isAllowDecision) {
                            resolved.withHistoryAllowed(solvedHistoryIds, nowMs)
                        } else {
                            resolved.withHistorySolved(solvedHistoryIds, nowMs)
                        }
                        withHistory
                            .copy(
                                actingDangerId = null,
                                selectedDanger = null,
                                nonThreats = if (action == DangerAction.UNINSTALL) {
                                    com.appcontrol.pro.v2.engine.NonThreatLogic
                                        .removeForPackage(
                                            current.nonThreats,
                                            finding.packageName,
                                        )
                                } else {
                                    current.nonThreats
                                },
                            )
                    }
                    viewModelScope.launch {
                        persistActionResolution(
                            action = action,
                            packageName = finding.packageName,
                            resolvedIds = resolvedIds,
                            solvedHistoryIds = solvedHistoryIds,
                            nowMs = nowMs,
                        )
                    }
                    requestCountsRefresh()
                    if (action == DangerAction.RETRY_DB_UPDATE) {
                        // The updater already cleared the warning in
                        // the persisted report; resync score + list.
                        refreshDangersFromStore()
                    }
                    return FixResult(FixOutcome.RESOLVED)
                }

                is OpResult.Failed -> {
                    // #14: a protected app-op write (phone maker
                    // reverts it) gets a plain sentence + the
                    // working escalation on the card; the raw
                    // op text stays in Technical details only.
                    val opProtected = action == DangerAction.REMOVE_PERMISSION &&
                        (result.reason.contains("Could not change android:") ||
                            result.reason.contains("after writing"))
                    _state.update {
                        it.copy(
                            actingDangerId = null,
                            actionError = when {
                                !reportError -> it.actionError
                                opProtected -> localizedContext().getString(
                                    R.string.v215_op_protected_error,
                                )
                                else -> localizedContext().getString(
                                    R.string.v21_action_failed,
                                    result.reason,
                                )
                            },
                            actionErrorDetail = if (opProtected) {
                                result.reason
                            } else {
                                it.actionErrorDetail
                            },
                            actionEscalationFindingId = if (opProtected) {
                                finding.id
                            } else {
                                it.actionEscalationFindingId
                            },
                        )
                    }
                    return FixResult(FixOutcome.FAILED, result.reason)
                }
                is OpResult.Unverified -> {
                    _state.update {
                        it.copy(
                            actingDangerId = null,
                            actionError = if (reportError) {
                                localizedContext().getString(R.string.v21_action_unverified)
                            } else {
                                it.actionError
                            },
                        )
                    }
                    return FixResult(
                        FixOutcome.UNVERIFIED,
                        localizedContext().getString(R.string.v21_action_unverified),
                    )
                }
            }
    }

    private var fixAllJob: kotlinx.coroutines.Job? = null

    /**
     * Bulk "Fix all" (v2.1.4, Jit 10:50): tap → confirmation
     * showing exactly what will happen (counts per action
     * type; malware excluded and stated; Settings-guided and
     * confirmation-bound items counted as skipped) → confirmed
     * run executes each executable item's suggested direct fix
     * in sequence. Every item resolves its card + score points
     * the moment its fix lands (same [executeAndResolve] path
     * as a single tap); per-item results (fixed / mitigated /
     * skipped with reason / failed with reason) accumulate in
     * [FixAllProgress.results] and stay as the summary until
     * dismissed. Safe-listed apps never appear (info notes,
     * not dangers).
     */
    fun onFixAll() {
        if (_state.value.fixAllProgress != null) return
        if (_state.value.actingDangerId != null) return
        val plan = com.appcontrol.pro.ui.v2.state.bulkFixPlan(
            _state.value.displayedDangers,
        )
        if (plan.executable.isEmpty()) return
        _state.update { it.copy(fixAllConfirmPlan = plan) }
    }

    /** Dismisses the bulk confirmation without running. */
    fun onFixAllDismissConfirm() {
        _state.update { it.copy(fixAllConfirmPlan = null) }
    }

    /** Confirmed: run the bulk plan with per-item results. */
    fun onFixAllConfirm() {
        val plan = _state.value.fixAllConfirmPlan ?: return
        if (_state.value.fixAllProgress != null) return
        val ctx = localizedContext()
        val skippedResults = buildList {
            plan.malwareExcluded.forEach { finding ->
                add(
                    com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                        appName = finding.appName,
                        outcome = com.appcontrol.pro.ui.v2.state
                            .FixAllItemOutcome.SKIPPED,
                        reason = ctx.getString(
                            R.string.v214_fix_all_skip_malware,
                        ),
                    ),
                )
            }
            plan.needsSettings.forEach { finding ->
                add(
                    com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                        appName = finding.appName,
                        outcome = com.appcontrol.pro.ui.v2.state
                            .FixAllItemOutcome.SKIPPED,
                        reason = ctx.getString(
                            R.string.v214_fix_all_skip_settings,
                        ),
                    ),
                )
            }
            plan.needsConfirmation.forEach { finding ->
                add(
                    com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                        appName = finding.appName,
                        outcome = com.appcontrol.pro.ui.v2.state
                            .FixAllItemOutcome.SKIPPED,
                        reason = ctx.getString(
                            R.string.v214_fix_all_skip_confirm,
                        ),
                    ),
                )
            }
            plan.noAction.forEach { finding ->
                add(
                    com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                        appName = finding.appName,
                        outcome = com.appcontrol.pro.ui.v2.state
                            .FixAllItemOutcome.SKIPPED,
                        reason = ctx.getString(
                            R.string.v214_fix_all_skip_no_action,
                        ),
                    ),
                )
            }
        }
        _state.update {
            it.copy(
                actionError = null,
                dashboardActionError = null,
                fixAllConfirmPlan = null,
                fixAllProgress = com.appcontrol.pro.ui.v2.state.FixAllProgress(
                    total = plan.executable.size,
                    done = 0,
                    currentAppName = plan.executable.first().first.appName,
                    failed = 0,
                    results = skippedResults,
                ),
            )
        }
        fixAllJob = viewModelScope.launch {
            var done = 0
            var failed = 0
            val results = skippedResults.toMutableList()
            fun markStoppedFrom(index: Int) {
                for (i in index until plan.executable.size) {
                    results += com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                        appName = plan.executable[i].first.appName,
                        outcome = com.appcontrol.pro.ui.v2.state
                            .FixAllItemOutcome.SKIPPED,
                        reason = ctx.getString(
                            R.string.v214_fix_all_skip_stopped,
                        ),
                    )
                }
            }
            for ((index, pair) in plan.executable.withIndex()) {
                val (finding, action) = pair
                if (!isActive) {
                    // Stopped by the user: everything not yet
                    // processed is recorded as skipped, honestly.
                    markStoppedFrom(index)
                    break
                }
                // Skip items a concurrent resolution already
                // cleared (e.g. a package-level fix earlier in
                // the run resolved this card too).
                val stillListed = _state.value.displayedDangers
                    .any { it.id == finding.id }
                if (!stillListed) {
                    done++
                    results += com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                        appName = finding.appName,
                        outcome = com.appcontrol.pro.ui.v2.state
                            .FixAllItemOutcome.SKIPPED,
                        reason = ctx.getString(
                            R.string.v214_fix_all_skip_already_resolved,
                        ),
                    )
                    continue
                }
                _state.update {
                    it.copy(
                        actingDangerId = finding.id,
                        fixAllProgress = it.fixAllProgress?.copy(
                            done = done,
                            currentAppName = finding.appName,
                            failed = failed,
                            results = results.toList(),
                        ),
                    )
                }
                val fixResult = try {
                    executeAndResolve(
                        finding, action, reportError = false,
                    )
                } catch (e: kotlinx.coroutines.CancellationException) {
                    markStoppedFrom(index)
                    break
                }
                done++
                when (fixResult.outcome) {
                    FixOutcome.RESOLVED -> results +=
                        com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                            appName = finding.appName,
                            outcome = com.appcontrol.pro.ui.v2.state
                                .FixAllItemOutcome.FIXED,
                        )
                    FixOutcome.MITIGATED -> results +=
                        com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                            appName = finding.appName,
                            outcome = com.appcontrol.pro.ui.v2.state
                                .FixAllItemOutcome.MITIGATED,
                        )
                    FixOutcome.FAILED, FixOutcome.UNVERIFIED -> {
                        failed++
                        results +=
                            com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                                appName = finding.appName,
                                outcome = com.appcontrol.pro.ui.v2.state
                                    .FixAllItemOutcome.FAILED,
                                // #15: plain language only in the
                                // panel — raw op strings never show.
                                reason = plainFixFailureReason(
                                    ctx, fixResult.reason,
                                ),
                            )
                    }
                }
                _state.update {
                    it.copy(
                        fixAllProgress = it.fixAllProgress?.copy(
                            done = done,
                            failed = failed,
                            results = results.toList(),
                        ),
                    )
                }
            }
            _state.update {
                it.copy(
                    actingDangerId = null,
                    fixAllProgress = it.fixAllProgress?.copy(
                        done = done,
                        failed = failed,
                        results = results.toList(),
                        finished = true,
                    ),
                )
            }
            fixAllJob = null
            // #15: now that the run ended, apply any scan
            // report that completed mid-run.
            pendingDoneReport?.let { report ->
                pendingDoneReport = null
                applyReport(report)
                resetLiveMapping()
            }
            requestCountsRefresh()
        }
    }

    /**
     * #15: bulk-panel failure reasons are plain language. Raw
     * technical text (app-op names, package ids, "after writing"
     * readbacks) maps to the protected-access sentence; anything
     * already plain passes through.
     */
    private fun plainFixFailureReason(
        ctx: android.content.Context,
        raw: String,
    ): String = when {
        raw.contains("Could not change android:") ||
            raw.contains("after writing") ->
            ctx.getString(R.string.v215_fix_failed_protected)
        raw.contains("android:") || raw.contains("android.permission") ->
            ctx.getString(R.string.v215_fix_failed_generic)
        else -> raw
    }

    /** Dismisses the finished bulk summary. */
    fun onDismissFixAllSummary() {
        if (_state.value.fixAllProgress?.finished == true) {
            _state.update { it.copy(fixAllProgress = null) }
        }
    }

    /**
     * Stops the bulk run: the in-flight item lands or unwinds,
     * unprocessed items are recorded as skipped (stopped), and
     * the partial results stay as the finished summary.
     */
    fun onCancelFixAll() {
        val job = fixAllJob ?: return
        job.cancel()
    }

    /**
     * Background persistence for a verified danger fix (v2.1.4):
     * persisted-report removal (verified), history outcome, and
     * the uninstall mark cleanup. The fix itself is already real
     * (gateway verify-after-write), so a save failure does not
     * resurrect the card — it surfaces honestly and resyncs from
     * the store; the next scan's report no longer contains the
     * fixed danger either way.
     */
    private suspend fun persistActionResolution(
        action: DangerAction,
        packageName: String,
        resolvedIds: Set<String>,
        solvedHistoryIds: List<String>,
        nowMs: Long,
    ) {
        val reportSaved = removeIdsFromStoredReport(resolvedIds)
        val historySaved = runCatching {
            persistenceMutex.withLock {
                withContext(Dispatchers.IO) {
                    val historyStore = com.appcontrol.pro.v2.platform.DangerHistoryStore(
                        AppGraph.appContext,
                    )
                    // Allow-decisions persist as ALLOWED, not
                    // SOLVED (v2.1.4 history lifecycle).
                    if (action == DangerAction.ALLOW_DESTINATION) {
                        historyStore.markAllowed(solvedHistoryIds, nowMs)
                    } else {
                        historyStore.markSolved(solvedHistoryIds, nowMs)
                    }
                    if (action == DangerAction.UNINSTALL) {
                        com.appcontrol.pro.v2.platform.NonThreatStore(
                            AppGraph.appContext,
                        ).removeForPackage(packageName)
                    }
                }
            }
        }.isSuccess
        if (!reportSaved || !historySaved) {
            _state.update {
                it.copy(
                    dashboardActionError = localizedContext()
                        .getString(R.string.v214_fix_save_failed),
                )
            }
            refreshDangersFromStore()
        }
    }

    /**
     * Opens the exact settings screen for an OPEN_SETTINGS action via
     * the shared deep-link resolver (v2.1.4): standard intents + OEM
     * fallback chains, closest exact page last, Settings home never.
     * Total failure surfaces as an action error instead of a dead tap.
     */
    private fun openSettingsTarget(finding: DangerFinding) {
        val pkg = finding.packageName
        val target = when (finding.settingsTarget) {
            DangerSettingsTarget.APP_DETAILS ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.APP_DETAILS
            DangerSettingsTarget.APP_PERMISSIONS ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.APP_PERMISSIONS
            DangerSettingsTarget.NOTIFICATION_SETTINGS ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.APP_NOTIFICATIONS
            DangerSettingsTarget.ACCESSIBILITY ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_ACCESSIBILITY
            DangerSettingsTarget.DEVICE_ADMIN ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_DEVICE_ADMIN
            DangerSettingsTarget.SECURITY ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.SECURITY
            DangerSettingsTarget.DEVELOPER_OPTIONS ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.DEVELOPER_OPTIONS
            DangerSettingsTarget.SYSTEM_UPDATE ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.SYSTEM_UPDATE
            DangerSettingsTarget.WIFI ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.WIFI
            DangerSettingsTarget.VPN ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.VPN
            DangerSettingsTarget.NETWORK ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.NETWORK
            DangerSettingsTarget.ABOUT_PHONE ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.ABOUT_PHONE
            DangerSettingsTarget.OVERLAY_ACCESS ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_OVERLAY
            DangerSettingsTarget.INSTALL_PACKAGES_ACCESS ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_INSTALL_UNKNOWN
            DangerSettingsTarget.NOTIFICATION_LISTENER_ACCESS ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS
            DangerSettingsTarget.APP_NETWORK_MANAGEMENT ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.APP_BG_DATA
            DangerSettingsTarget.APP_BATTERY ->
                com.appcontrol.pro.v2.data.DeepLinkTarget.APP_BATTERY
        }
        val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
            AppGraph.appContext,
            target,
            pkg,
        )
        if (!outcome.launched) {
            _state.update {
                it.copy(
                    actionError = localizedContext().getString(
                        R.string.v214_open_settings_failed,
                    ),
                )
            }
        }
    }

    /** Context carrying the in-app language choice (mirrors MainActivity). */
    private fun localizedContext(): Context {
        val base = AppGraph.appContext
        val locale = when (currentLanguage) {
            V2Language.SYSTEM -> return base
            V2Language.ENGLISH -> Locale.ENGLISH
            V2Language.BENGALI -> Locale("bn")
        }
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        return base.createConfigurationContext(config)
    }

    fun onDnsSelect(optionId: String) {
        val option = V2DnsOptions.ALL.firstOrNull { it.id == optionId } ?: return
        // Shizuku connected → automatic set + probe (one tap).
        // Absent → guided exact-settings path at once (Worker M):
        // copy the hostname and open the Private DNS entry
        // screen instead of a gateway dead-end.
        if (!settledConnectedNow()) {
            guidedDnsSelect(option, autoFailed = false)
            return
        }
        pendingGuidedDnsHostname = null
        pendingGuidedDnsAutomatic = false
        _state.update { it.copy(dns = it.dns.copy(applyingId = option.id, lastError = null)) }
        viewModelScope.launch {
            val domainOption = com.appcontrol.pro.v2.domain.DnsProviders.ALL
                .firstOrNull { it.id == option.id }
            val result = runCatching { AppGraph.dnsManager.applyOption(domainOption) }
                .getOrElse {
                    android.util.Log.w("DashboardVM", "DNS change failed", it)
                    OpResult.Failed(
                        localizedContext().getString(R.string.v214g_dns_failed_generic),
                    )
                }
            var guidedFallback = false
            when (result) {
                is OpResult.Success -> _state.update {
                    it.copy(dns = it.dns.copy(active = option, customHostname = null, applyingId = null))
                }
                is OpResult.Failed -> {
                    // A probe failure already restored the previous
                    // setting — guiding the user to set the same
                    // unreachable provider manually would break DNS.
                    // Gateway/read/write failures get the guided
                    // exact-settings path instead of a dead end.
                    if (result.reason.contains("did not answer")) {
                        _state.update {
                            it.copy(dns = it.dns.copy(applyingId = null, lastError = result.reason))
                        }
                    } else {
                        guidedFallback = true
                        guidedDnsSelect(option, autoFailed = true)
                    }
                }
                is OpResult.Unverified -> _state.update {
                    it.copy(
                        dns = it.dns.copy(
                            applyingId = null,
                            lastError = localizedContext().getString(
                                R.string.v214g_dns_applied_unverified,
                            ),
                        ),
                    )
                }
            }
            if (!guidedFallback) refreshDns()
        }
    }

    /**
     * Guided Private DNS selection: copies the hostname and
     * opens the exact Private DNS entry screen (Network &
     * internet only as the closest fallback). The guidance
     * sentence matches what actually opened; the pending
     * target lets [refreshDns] clear it only after the
     * readback proves the user saved it.
     */
    private fun guidedDnsSelect(
        option: com.appcontrol.pro.ui.v2.state.DnsOption,
        autoFailed: Boolean,
    ) {
        val hostname = option.hostname
        pendingGuidedDnsHostname = hostname
        pendingGuidedDnsAutomatic = hostname == null
        val guided = runCatching {
            AppGraph.dnsManager.openPrivateDnsSettings(hostname)
        }.getOrNull()
        val ctx = localizedContext()
        val message = when {
            guided?.exactPrivateDns == true -> if (hostname != null) {
                ctx.getString(
                    if (autoFailed) {
                        R.string.v214m_dns_auto_failed_guided_fmt
                    } else {
                        R.string.v214m_dns_guided_fmt
                    },
                    hostname,
                )
            } else {
                ctx.getString(
                    if (autoFailed) {
                        R.string.v214m_dns_auto_failed_guided_automatic
                    } else {
                        R.string.v214m_dns_guided_automatic
                    },
                )
            }
            guided?.launched == true -> if (hostname != null) {
                ctx.getString(
                    if (autoFailed) {
                        R.string.v214m_dns_auto_failed_network_fmt
                    } else {
                        R.string.v214m_dns_guided_network_fmt
                    },
                    hostname,
                )
            } else {
                ctx.getString(
                    if (autoFailed) {
                        R.string.v214m_dns_auto_failed_network_automatic
                    } else {
                        R.string.v214m_dns_guided_network_automatic
                    },
                )
            }
            else -> if (hostname != null) {
                ctx.getString(R.string.v214m_dns_open_failed_fmt, hostname)
            } else {
                ctx.getString(R.string.v214m_dns_open_failed_automatic)
            }
        }
        _state.update {
            it.copy(dns = it.dns.copy(applyingId = null, lastError = message))
        }
    }

    fun refreshShizuku() = AppGraph.shizukuManager.refreshStatus()

    fun requestShizukuPermission() = AppGraph.shizukuManager.requestPermission()

    private suspend fun refreshTrackingFlagged() {
        runCatching {
            val since = System.currentTimeMillis() - 7L * 24 * 3600 * 1000
            val flagged = AppGraph.flowStore.flaggedDestinations(setOf("CN", "RU", "KP", "IR"), since)
            _state.update { it.copy(trackingFlaggedCount = flagged.size) }
        }
    }

    /**
     * Reloads dangers from the persisted report after an out-of-scan
     * merge (background detections, the protection-database
     * warning). Keeps the last full-scan time/phase untouched — a
     * merged danger is not a new full scan.
     */
    /** Guards against a slow stale store reload overwriting a newer one. */
    private var storeReloadGeneration = 0

    private fun refreshDangersFromStore() {
        val generation = ++storeReloadGeneration
        viewModelScope.launch {
            val report = runCatching { AppGraph.db.latestScanReport() }.getOrNull()
                ?: return@launch
            if (generation != storeReloadGeneration) return@launch
            // v2.1.3: findings resolved during the current run stay
            // resolved even if the stored report still lists them
            // (the merger removal lands under ScanGate after the
            // running scan finishes).
            val effectiveReport = if (dismissedLiveIds.isEmpty()) {
                report
            } else {
                val remaining = report.dangers.filterNot { it.id in dismissedLiveIds }
                report.copy(
                    dangers = remaining,
                    score = com.appcontrol.pro.v2.engine.ScoreEngine.score(remaining),
                )
            }
            // v2.1.4: resume calls this on every return; when the
            // stored dangers are exactly what is already applied
            // (the common case), skip the remap + state copy —
            // only the selection sync below still matters.
            val unchanged = lastReport?.let { current ->
                current.dangers == effectiveReport.dangers &&
                    current.infoNotes == effectiveReport.infoNotes
            } == true && findingCachesValid()
            lastReport = effectiveReport
            recordSafeListInfoNotes(effectiveReport)
            if (unchanged) {
                preserveSelectionAfterReport(_state.value.dangers)
                refreshTrustedApps()
                return@launch
            }
            val findings = findingsFor(effectiveReport)
            val snapshot = com.appcontrol.pro.v2.engine.ScoreEngine.snapshot(
                effectiveReport.dangers,
                _state.value.shizukuConnected,
            )
            _state.update {
                it.copy(
                    dangers = findings,
                    infoNotes = effectiveReport.infoNotes,
                    score = snapshot.breakdown.score,
                    scoreBreakdown = snapshot.breakdown,
                    scorePath = snapshot.path,
                    // A detail sheet survives the reload (v2.1.3):
                    // live findings refresh it; a history-sourced
                    // sheet is kept and re-resolved below — never
                    // nulled out from under the user's tap.
                    selectedDanger = it.selectedDanger?.let { selected ->
                        (findings + it.liveDangers).firstOrNull { f -> f.id == selected.id }
                            ?: selected
                    },
                )
            }
            preserveSelectionAfterReport(findings)
            refreshTrustedApps()
        }
    }

    /**
     * After a report application, an open detail sheet whose
     * danger is no longer live re-resolves to its recorded
     * details (resolved state) instead of vanishing; a pending
     * deep link that the report did not satisfy resolves the
     * same way (recorded details or the history fallback).
     */
    private fun preserveSelectionAfterReport(findings: List<DangerFinding>) {
        val state = _state.value
        val selected = state.selectedDanger
        val pending = pendingDangerId
        pendingDangerId = null
        when {
            pending != null && selected?.id == pending ->
                selectedHistoryEntry = null
            pending != null ->
                resolveAndOpen(pending, rescanAlreadyTried = true)
            selected != null &&
                findings.none { it.id == selected.id } &&
                state.liveDangers.none { it.id == selected.id } ->
                resolveAndOpen(selected.id, rescanAlreadyTried = true)
        }
    }

    /**
     * Re-reads the stored report so dangers merged live
     * (flagged-country reviews from monitoring) surface in
     * Threats without an app restart (Jit, 9 Dec 2026).
     * No-op while a scan streams findings or when the stored
     * report matches what is already applied.
     */
    fun refreshFindingsFromStore() {
        val phase = _state.value.scanPhase
        if (phase == ScanPhase.SCANNING || phase == ScanPhase.PARTIAL) return
        viewModelScope.launch {
            val latest = runCatching {
                AppGraph.db.latestScanReport()
            }.getOrNull() ?: return@launch
            val applied = lastReport
            val changed = applied == null ||
                latest.scannedAtMs != applied.scannedAtMs ||
                latest.dangers.map { it.id }.toSet() !=
                applied.dangers.map { it.id }.toSet()
            if (changed) applyReport(latest)
        }
    }

    private fun applyReport(report: ScanReport) {
        // lastScanAppsChecked belongs to the recorded full scan
        // (Jit, 9 Dec 2026): only the report that IS that full
        // scan may set it — a partial background report applied
        // later must never zero the summary count.
        val store = runCatching {
            com.appcontrol.pro.v2.platform.ScanScheduleStore(AppGraph.appContext)
        }.getOrNull()
        if (store != null && report.scannedAtMs == store.lastFullScanMs &&
            report.appsScanned > 0
        ) {
            _state.update { it.copy(lastScanAppsChecked = report.appsScanned) }
        }
        refreshScanSchedule()
        // v2.1.3: findings resolved during the run that produced
        // this report (fix succeeded / marked non-threat mid-scan)
        // stay resolved — the engine detected them before the fix,
        // so the raw report still lists them. Score, breakdown and
        // path recompute over the remaining dangers so the points
        // restore at completion exactly as they did on the box.
        // #10 defense in depth: a marked app never re-enters
        // Threats through report application — version-bound
        // suppression filters here too, so even a report written
        // before the mark landed cannot resurrect the finding.
        val marks = _state.value.nonThreats
        val markFiltered = if (marks.isEmpty()) {
            report.dangers
        } else {
            report.dangers.filterNot { danger ->
                com.appcontrol.pro.v2.engine.NonThreatLogic
                    .isSuppressedByVersion(danger, marks)
            }
        }
        val effectiveReport = if (
            dismissedLiveIds.isEmpty() && markFiltered.size == report.dangers.size
        ) {
            report
        } else {
            val remaining = markFiltered.filterNot { it.id in dismissedLiveIds }
            report.copy(
                dangers = remaining,
                score = com.appcontrol.pro.v2.engine.ScoreEngine.score(remaining),
            )
        }
        lastReport = effectiveReport
        val findings = findingsFor(effectiveReport)
        // v2.1.4: one-pass snapshot instead of score + breakdown
        // + path each re-walking the danger set.
        val snapshot = com.appcontrol.pro.v2.engine.ScoreEngine.snapshot(
            effectiveReport.dangers,
            _state.value.shizukuConnected,
        )
        val coordinatorRunning =
            com.appcontrol.pro.v2.engine.ScanCoordinator.state.value is
                com.appcontrol.pro.v2.engine.ScanCoordinator.RunState.Running
        _state.update {
            // A report applied while a newer scan runs (init load,
            // language re-resolve) must not mask the live scan; a
            // stopped scan's partial results likewise survive a
            // report re-apply (v2.1.3).
            val keepLive = coordinatorRunning || it.scanPhase == ScanPhase.PARTIAL
            it.copy(
                score = snapshot.breakdown.score,
                scoreBreakdown = snapshot.breakdown,
                scorePath = snapshot.path,
                scanPhase = when {
                    coordinatorRunning -> ScanPhase.SCANNING
                    it.scanPhase == ScanPhase.PARTIAL -> ScanPhase.PARTIAL
                    else -> ScanPhase.DONE
                },
                scanProgressLabel = if (keepLive) it.scanProgressLabel else null,
                scanCheckedCount = if (keepLive) {
                    it.scanCheckedCount
                } else {
                    report.appsScanned
                },
                scanTotalCount = if (keepLive) it.scanTotalCount else 0,
                scanCurrentApp = if (coordinatorRunning) it.scanCurrentApp else null,
                liveDangers = if (keepLive) it.liveDangers else emptyList(),
                scanThreatsFound = if (keepLive) it.liveDangers.size else 0,
                lastScanTimeLabel = formatLastScanLabel(report.scannedAtMs),
                lastScanMs = report.scannedAtMs,
                scanDue = System.currentTimeMillis() - report.scannedAtMs >
                    SCAN_DUE_MS,
                dangers = findings,
                infoNotes = effectiveReport.infoNotes,
                // Keep an open detail sheet in sync (e.g. language
                // change re-resolves guidance). Live findings
                // refresh it; when its danger is gone the sheet is
                // kept here and re-resolved to recorded details
                // below — never nulled (v2.1.3 dead-tap fix).
                // A pending notification deep link resolves here
                // too (live hit, else recorded/fallback below).
                selectedDanger = it.selectedDanger?.let { selected ->
                    (findings + it.liveDangers).firstOrNull { f -> f.id == selected.id }
                        ?: selected
                } ?: pendingDangerId?.let { pending ->
                    (findings + it.liveDangers).firstOrNull { f -> f.id == pending }
                },
            )
        }
        recordSafeListInfoNotes(effectiveReport)
        preserveSelectionAfterReport(findings)
    }

    /**
     * Records safe-list info notes into threat history as
     * "Kept safe" info records (v2.1.4, Workers I+J): a
     * permission finding on a safe-listed app stays visible
     * in History as information — no danger status, no score
     * deduction, no alert. Idempotent per report (the logic
     * refreshes one record per finding), so re-applying a
     * stored report on resume never duplicates rows.
     */
    private fun recordSafeListInfoNotes(report: ScanReport) {
        val hasSafeNotes = report.infoNotes.any {
            it.id.startsWith(
                com.appcontrol.pro.v2.engine.SafeListPolicy.INFO_ID_PREFIX,
            )
        }
        if (!hasSafeNotes) return
        viewModelScope.launch {
            val saved = runCatching {
                persistenceMutex.withLock {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).recordInfoNotes(report.infoNotes, report.scannedAtMs)
                    }
                }
            }.isSuccess
            if (saved) refreshThreatHistory()
        }
    }

    /** Dual-path grant state for the guidance cards. */
    /**
     * App returned to the foreground (v2.1.1 stale-state fix): grants
     * given in system Settings (Usage Access, Notification Listener…)
     * must reflect immediately — banners
     * disappear, counts and labels refresh. Called on ON_RESUME.
     */
    /**
     * Packages whose Tier-0 settings trip started; consumed on
     * resume as targeted rechecks of exactly those apps
     * (v2.1.7 — a settings return must not start a full scan).
     */
    private val pendingTier0Packages: MutableSet<String> = mutableSetOf()

    fun onAppResumed() {
        // Re-attach to a running scan first (v2.1.2): returning to
        // the app mid-scan shows live progress, never idle.
        syncScanStateFromCoordinator()
        refreshNotificationPermission()
        // v2.1.4: ON_RESUME and the dashboard-route effect both
        // call this; a second call within a second (same return)
        // skips the expensive refreshes — the first call already
        // picked everything up. A pending Tier-0 recheck (return
        // from a settings trip) always runs in full, so grants
        // and fixes made in Settings reflect at once.
        val nowMs = System.currentTimeMillis()
        val duplicate = nowMs - lastResumeRefreshMs < RESUME_THROTTLE_MS &&
            pendingTier0Packages.isEmpty()
        if (duplicate) return
        lastResumeRefreshMs = nowMs
        refreshTier()
        refreshThreatHistory()
        refreshDangerModeSnapshot()
        refreshScanSchedule()
        // v2.1.2: re-derive monitoring from actual service state and
        // pick up dangers merged while away (background detections).
        AppGraph.tracking.refreshMonitoringState()
        refreshDangersFromStore()
        // v2.1.4 readback rule (audit C): returning from any
        // Settings trip re-reads real state — availability is
        // rebuilt from live signals and the rescan re-derives
        // findings (permissions/AppOps/netpolicy readback), so
        // a card changes only when reality changed.
        availabilityProvider.invalidate()
        if (pendingTier0Packages.isNotEmpty()) {
            val packages = pendingTier0Packages.toList()
            pendingTier0Packages.clear()
            packages.forEach { pkg ->
                recheckPackage(
                    pkg,
                    com.appcontrol.pro.v2.engine.InstallKind.PERMISSION_CHANGE,
                )
            }
        }
        requestCountsRefresh()
        // v2.1.3: pick up Private DNS changes made in system
        // Settings while away (the active pill must not go stale).
        viewModelScope.launch { refreshDns() }
        _state.update {
            it.copy(
                smartRunSummary = AppGraph.smartRunScheduler.summaryLabel(localizedContext()),
            )
        }
    }

    /**
     * Re-resolves POST_NOTIFICATIONS state (v2.1.2, Finding 1).
     * Synchronous local readings (permission, toggle, asked flag), so
     * a grant given in system Settings clears the guidance card on
     * the very next resume — the same refresh-on-resume pattern as
     * the tier banners.
     */
    fun refreshNotificationPermission() {
        runCatching {
            val context = AppGraph.appContext
            val granted = NotificationPermissionChecker.isPermissionGranted(context)
            val enabled = NotificationPermissionChecker.notificationsEnabled(context)
            val asked = NotificationPermissionPrefs.hasAsked(context)
            _state.update {
                it.copy(
                    notificationPermissionState = NotificationPermissionLogic.resolve(
                        sdkInt = Build.VERSION.SDK_INT,
                        permissionGranted = granted,
                        notificationsEnabled = enabled,
                        hasAsked = asked,
                    ),
                    notificationPermissionGranted = granted,
                    notificationPermissionAsked = asked,
                )
            }
        }
    }

    fun refreshTier() {
        viewModelScope.launch {
            runCatching {
                val tier = com.appcontrol.pro.v2.data.TierResolver.resolve(
                    AppGraph.appContext,
                    shizukuConnected = settledShizukuConnected,
                )
                _state.update {
                    it.copy(
                        tier = com.appcontrol.pro.ui.v2.state.TierUiState(
                            usageAccess = tier.usageAccess,
                            notificationAccess = tier.notificationAccess,
                            vpnConsented = tier.vpnConsented,
                        ),
                    )
                }
            }
        }
    }

    /**
     * Counts refresh coalescing (v2.1.4): many call sites ask
     * for a counts refresh (resume, actions, tier changes);
     * overlapping requests collapse into one in-flight refresh
     * plus at most one trailing rerun, instead of stacking
     * duplicate gateway/AppOps sweeps.
     */
    private var countsJob: kotlinx.coroutines.Job? = null
    private var countsDirty = false

    private fun requestCountsRefresh() {
        if (countsJob?.isActive == true) {
            countsDirty = true
            return
        }
        countsJob = viewModelScope.launch {
            do {
                countsDirty = false
                refreshCounts()
            } while (countsDirty)
        }
    }

    private suspend fun refreshCounts() {
        runCatching {
            // v2.1.3: counts cover exactly the apps the control
            // screens list by default (listable, obscure system
            // components hidden), so dashboard chips agree with the
            // screens they open.
            val apps = AppGraph.inventory.listApps()
                .filter { isListableApp(it) && !isHiddenByDefault(it) }
            val listablePkgs = apps.map { it.packageName }.toSet()
            val connected = settledShizukuConnected
            if (connected) {
                // The three reads are independent privileged
                // round trips — run them concurrently instead of
                // stacking their latencies (v2.1.4).
                val (notifOff, batteryDisabled, dataRestricted) =
                    kotlinx.coroutines.coroutineScope {
                        val notif = async {
                            AppGraph.gateway.notificationsOffPackages()
                                .count { it in listablePkgs }
                        }
                        val battery = async {
                            AppGraph.gateway.batteryDisabledPackages()
                                .count { it in listablePkgs }
                        }
                        val data = async {
                            val uids = AppGraph.gateway
                                .readBgDataRestrictedUids().orEmpty()
                            apps.count { it.uid in uids }
                        }
                        Triple(notif.await(), battery.await(), data.await())
                    }
                _state.update {
                    it.copy(
                        notificationsOffCount = notifOff,
                        batteryDisabledCount = batteryDisabled,
                        dataRestrictedCount = dataRestricted,
                    )
                }
            } else {
                // Tier 0: notification-off and battery-restricted
                // counts are genuinely readable via app-ops (v2.1.3);
                // background-data restriction is not exposed without
                // privilege (0 = chip hidden).
                val (notifOff, batteryRestricted) =
                    kotlinx.coroutines.coroutineScope {
                        val notif = async {
                            AppGraph.tier0Reads.notificationStates(apps)
                                .values.count {
                                    it.state == com.appcontrol.pro.v2.data.NotifState.OFF
                                }
                        }
                        val battery = async {
                            AppGraph.tier0Reads
                                .batteryRestrictedCount(apps.map { it.packageName })
                        }
                        notif.await() to battery.await()
                    }
                _state.update {
                    it.copy(
                        notificationsOffCount = notifOff,
                        batteryDisabledCount = batteryRestricted,
                        dataRestrictedCount = 0,
                    )
                }
            }
        }
    }

    private suspend fun refreshDns() {
        runCatching {
            // Settings.Global reads are Tier-0; DnsManager.currentState also
            // probes live encrypted-DNS status on the active network.
            val dnsState = AppGraph.dnsManager.currentState()
            val specifier = dnsState.specifier
            val mode = dnsState.mode
            val match = V2DnsOptions.ALL.firstOrNull { it.hostname == specifier }
            // Guided target satisfied only when the readback
            // proves the user saved it in Settings (Worker M).
            val guidedSatisfied =
                (pendingGuidedDnsAutomatic && mode != "hostname") ||
                    (pendingGuidedDnsHostname != null && mode == "hostname" &&
                        specifier.equals(pendingGuidedDnsHostname, ignoreCase = true))
            if (guidedSatisfied) {
                pendingGuidedDnsHostname = null
                pendingGuidedDnsAutomatic = false
            }
            _state.update {
                it.copy(
                    dns = it.dns.copy(
                        active = match ?: V2DnsOptions.AUTOMATIC,
                        customHostname = if (match == null && mode == "hostname") specifier else null,
                        // Preserve the result/guidance sentence
                        // across refreshes; clear it only when a
                        // guided target is proven saved.
                        lastError = if (guidedSatisfied) null else it.dns.lastError,
                    ),
                )
            }
        }
    }

    /**
     * Live per-app action availability (v2.1.4, Worker E): the
     * shared source threat cards/details render from. Invalidated
     * on resume (Settings returns), after actions, and whenever
     * Shizuku state flips, so offered actions always reflect
     * what can actually be taken right now.
     */
    private val availabilityProvider =
        com.appcontrol.pro.v2.platform.AndroidActionAvailabilityProvider(
            AppGraph.appContext,
            shizukuConnected = {
                settledShizukuConnected
            },
            vpnProtectionRunning = {
                com.appcontrol.pro.network.LocalVpnService.isRunning
            },
            hasRecordedDestination = { pkg ->
                lastReport?.dangers?.any {
                    it.app?.packageName == pkg &&
                        (!it.destinationIp.isNullOrBlank() ||
                            !it.destinationHost.isNullOrBlank())
                } ?: false
            },
        )

    /**
     * Domain → UI mapping (see [DangerFindingMapping] for the
     * guidance/action contract).
     */
    private fun Danger.toFinding(
        context: Context,
        corroborationSignals: List<String> = emptyList(),
    ): DangerFinding =
        DangerFindingMapping.toFinding(
            this, context,
            shizukuConnected = _state.value.shizukuConnected,
            availability = app?.let { availabilityProvider.availabilityFor(it) },
            corroborationSignals = corroborationSignals,
            networkBlocked = networkBlockedFor(this),
        )

    /**
     * v2.1.6 Threat/Review separation: network dangers are
     * Threat only when actually blocked — a user/threat block
     * decision on the destination, or a blocked-country
     * destination under enforce mode (packet-time block).
     * Otherwise Review. Scan dangers return null (unchanged).
     */
    private fun networkBlockedFor(danger: Danger): Boolean? {
        if (danger.kind != com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED &&
            danger.kind != com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY
        ) {
            return null
        }
        val policy = AppGraph.egress.firewallPolicy
        val decision = policy.decisionFor(danger.destinationHost, danger.destinationIp ?: "")
        if (decision == com.appcontrol.pro.v2.vpnmode.DestinationDecision.BLOCK) {
            return true
        }
        if (danger.kind == com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY) {
            // The scan producer only raises FLAGGED_COUNTRY for
            // blocked countries; enforce mode blocks at packet
            // time, monitor mode only flags (Review).
            return policy.enforce
        }
        return false
    }

    /**
     * Report dangers → findings with score points + fixability
     * (v2.1.2): each finding carries the points fixing it restores
     * right now (leave-one-out marginal) and whether the user can
     * fix it alone, so the row/detail labels and the path-to-100
     * copy stay honest. v2.1.4: unchanged dangers reuse their
     * finding instances via [mapDangers].
     */
    private fun findingsFor(report: ScanReport): List<DangerFinding> {
        val mapped = mapDangers(
            dangers = report.dangers,
            reusableFindings = _state.value.dangers,
            reusableDangers = reportMappedDangers,
        )
        reportMappedDangers = report.dangers.associateBy { it.id }
        mappedLanguage = currentLanguage
        mappedShizukuConnected = _state.value.shizukuConnected
        return mapped
    }

    /**
     * Granted, revocable sensitive permissions for [packageName],
     * resolved live (v2.1.3): user-app permission combos carry no
     * stamped targets, so the one-tap revoke derives them from
     * PackageManager — granted ∩ known-runtime ∩ sensitive, the
     * same fallback [com.appcontrol.pro.v2.engine.PermissionRemovability]
     * uses when signals carry no protection-level set.
     */
    private fun resolveRemovableSensitivePermissions(packageName: String): List<String> =
        runCatching {
            val pm = AppGraph.appContext.packageManager
            val info = pm.getPackageInfo(
                packageName,
                android.content.pm.PackageManager.GET_PERMISSIONS,
            )
            val requested = info.requestedPermissions ?: return@runCatching emptyList()
            val flags = info.requestedPermissionsFlags ?: return@runCatching emptyList()
            val granted = requested.filterIndexed { index, _ ->
                flags.getOrElse(index) { 0 } and
                    android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
            }.toSet()
            granted
                .intersect(
                    com.appcontrol.pro.v2.engine.PermissionRemovability
                        .KNOWN_RUNTIME_PERMISSIONS,
                )
                .intersect(com.appcontrol.pro.v2.engine.ScanThresholds.SENSITIVE_PERMISSIONS)
                .sorted()
        }.getOrDefault(emptyList())

    private companion object {
        const val WEEK_MS: Long = 7L * 24 * 60 * 60 * 1000
        const val SCAN_DUE_MS: Long = 14L * 24 * 60 * 60 * 1000
        /** Finding kinds containment mitigates rather than resolves (v2.1.4). */
        val MITIGATABLE_UI_KINDS: Set<com.appcontrol.pro.v2.domain.DangerKind> = setOf(
            com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO,
            com.appcontrol.pro.v2.domain.DangerKind.SIDELOADED_RISK,
            com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY,
            com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED,
            com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY,
            com.appcontrol.pro.v2.domain.DangerKind.ACCESSIBILITY_ACTIVE,
            com.appcontrol.pro.v2.domain.DangerKind.DEVICE_ADMIN_ACTIVE,
        )

        /** Progress-only scan updates apply at most this often (v2.1.4). */
        const val PROGRESS_THROTTLE_MS: Long = 100L

        /** Duplicate resume refreshes inside this window are skipped. */
        const val RESUME_THROTTLE_MS: Long = 1_000L
    }
}
