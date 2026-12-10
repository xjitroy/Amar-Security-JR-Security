package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.v2.engine.DangerModeAppPlan
import com.appcontrol.pro.v2.engine.DangerModeCategory
import com.appcontrol.pro.v2.engine.DangerModeItemResult
import com.appcontrol.pro.v2.engine.DangerModeItemStatus
import com.appcontrol.pro.v2.engine.DangerModeMalwareAction
import com.appcontrol.pro.v2.engine.DangerModeMalwareOutcome
import com.appcontrol.pro.v2.engine.DangerModeMalwareStatus
import com.appcontrol.pro.v2.engine.DangerModeProgress
import com.appcontrol.pro.v2.engine.DangerModeReport
import com.appcontrol.pro.v2.engine.DangerModeRestoreReport
import com.appcontrol.pro.v2.engine.DangerModeResume
import com.appcontrol.pro.v2.engine.ScanCoordinator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** One streamed per-app result line (Jit, 9 Dec 2026). */
data class DangerModeResultLine(
    val packageName: String,
    val label: String,
    val categoryName: String,
    val status: DangerModeItemStatus,
    val detail: String,
    val atMs: Long,
)

/** App-scoped Danger Mode run state (survives UI detach). */
data class DangerModeRunState(
    val preparing: Boolean = false,
    val running: Boolean = false,
    val restoring: Boolean = false,
    val progress: DangerModeProgress? = null,
    /** Pre-run scan progress (checked/total + current app). */
    val prepareChecked: Int = 0,
    val prepareTotal: Int = 0,
    val prepareCurrentApp: String? = null,
    val results: List<DangerModeResultLine> = emptyList(),
    val report: DangerModeReport? = null,
    val restoreReport: DangerModeRestoreReport? = null,
    val error: String? = null,
    /** Plan ready for the exact-count confirmation. */
    val preparedReady: Boolean = false,
    /** This run resumed after a process kill (Jit, 9 Dec 2026). */
    val resumed: Boolean = false,
) {
    val busy: Boolean get() = preparing || running || restoring

    /** 0..100 for the active phase (real counts only). */
    val percent: Int
        get() = when {
            running || restoring -> {
                val p = progress
                if (p != null && p.total > 0) {
                    (p.done * 100 / p.total).coerceIn(0, 100)
                } else {
                    0
                }
            }
            preparing && prepareTotal > 0 ->
                (prepareChecked * 100 / prepareTotal).coerceIn(0, 100)
            else -> 0
        }
}

/**
 * Danger Mode background execution (Jit, 9 Dec 2026): the run
 * lives here, not in a ViewModel — the sheet can be dismissed
 * and the app swiped away while work continues under a
 * foreground service. A checkpoint is persisted after every
 * app; if the process is killed, the sticky service restarts
 * and [resumeIfCheckpoint] continues from the checkpoint —
 * completed apps are not redone, results are preserved, and
 * the original snapshot stays the restore truth. Progress
 * streams to the sheet, the island, and the single
 * notification. Cancel stops safely between apps; snapshot /
 * Restore semantics are unchanged (DangerModeRunner).
 * Force-stop from system settings still stops the run
 * (Android rule) — the checkpoint then resumes on next open.
 */
object DangerModeRunController {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(DangerModeRunState())
    val state: StateFlow<DangerModeRunState> = _state.asStateFlow()

    @Volatile
    private var cancelRequested = false
    private var job: Job? = null
    private var prepared: DangerModeRunner.Prepared? = null
    private var checkpoint: DangerModeCheckpoint? = null

    fun preparedPlan(): DangerModeRunner.Prepared? = prepared

    fun startPrepare(context: Context) {
        if (_state.value.busy) return
        cancelRequested = false
        val appContext = context.applicationContext
        _state.value = DangerModeRunState(preparing = true)
        saveCheckpoint(
            appContext,
            DangerModeCheckpoint(
                runId = newRunId(),
                kind = KIND_PREPARE,
                snapshotId = null,
                counts = null,
                items = emptyList(),
                malware = emptyList(),
                startedMs = System.currentTimeMillis(),
                updatedMs = System.currentTimeMillis(),
            ),
        )
        DangerModeService.start(appContext)
        pushIslandProgress(appContext)
        job = scope.launch { runPrepare(appContext) }
    }

    private suspend fun runPrepare(appContext: Context) {
        val scanWatch = scope.launch {
            ScanCoordinator.state.collect { scan ->
                if (scan is ScanCoordinator.RunState.Running &&
                    _state.value.preparing
                ) {
                    _state.value = _state.value.copy(
                        prepareChecked = scan.checkedCount,
                        prepareTotal = scan.totalCount,
                        prepareCurrentApp = scan.currentAppLabel,
                    )
                    pushIslandProgress(appContext)
                }
            }
        }
        val result = DangerModeRunner(appContext).prepare()
        scanWatch.cancel()
        when (result) {
            is DangerModeRunner.PrepareResult.Ready -> {
                if (cancelRequested) {
                    _state.value = DangerModeRunState()
                    finish(appContext)
                } else {
                    prepared = result.prepared
                    _state.value = _state.value.copy(
                        preparing = false,
                        preparedReady = true,
                    )
                    // Checkpoint stays PREPARE until the user
                    // confirms: a kill now re-prepares and
                    // re-asks confirmation (never auto-runs).
                    LiveIsland.setDangerModeProgress(appContext, null)
                    DangerModeService.stop(appContext)
                }
            }
            is DangerModeRunner.PrepareResult.Failed -> {
                DiagnosticsLog.record(appContext, "danger_mode_prepare", result.reason)
                _state.value = DangerModeRunState(error = result.reason)
                finish(appContext)
            }
        }
    }

    fun startExecute(context: Context) {
        val ready = prepared ?: return
        if (_state.value.busy) return
        cancelRequested = false
        val appContext = context.applicationContext
        _state.value = DangerModeRunState(running = true)
        saveCheckpoint(
            appContext,
            DangerModeCheckpoint(
                runId = checkpoint?.runId ?: newRunId(),
                kind = KIND_EXECUTE,
                snapshotId = ready.snapshot.id,
                counts = ready.plan.counts,
                items = emptyList(),
                malware = emptyList(),
                startedMs = System.currentTimeMillis(),
                updatedMs = System.currentTimeMillis(),
            ),
        )
        DangerModeService.start(appContext)
        pushIslandProgress(appContext)
        job = scope.launch {
            runExecute(appContext, ready, resume = null, resumeSnapshot = null)
        }
    }

    fun startRestore(context: Context) {
        if (_state.value.busy) return
        cancelRequested = false
        val appContext = context.applicationContext
        _state.value = DangerModeRunState(restoring = true)
        saveCheckpoint(
            appContext,
            DangerModeCheckpoint(
                runId = newRunId(),
                kind = KIND_RESTORE,
                snapshotId = DangerModeStore(appContext).loadSnapshot()?.id,
                counts = null,
                items = emptyList(),
                malware = emptyList(),
                startedMs = System.currentTimeMillis(),
                updatedMs = System.currentTimeMillis(),
            ),
        )
        DangerModeService.start(appContext)
        pushIslandProgress(appContext)
        job = scope.launch { runRestore(appContext, resume = null) }
    }

    /**
     * Process restarted (sticky service / app reopen) with a
     * checkpoint on disk: continue the run automatically.
     * Returns true when a resume started.
     */
    fun resumeIfCheckpoint(context: Context): Boolean {
        if (_state.value.busy || job?.isActive == true) return false
        val appContext = context.applicationContext
        val saved = DangerModeStore(appContext).loadCheckpoint() ?: return false
        checkpoint = saved
        cancelRequested = false
        DangerModeService.start(appContext)
        job = scope.launch {
            when (saved.kind) {
                KIND_PREPARE -> {
                    _state.value = DangerModeRunState(
                        preparing = true, resumed = true,
                    )
                    pushIslandProgress(appContext)
                    runPrepare(appContext)
                }
                KIND_EXECUTE -> resumeExecute(appContext, saved)
                KIND_RESTORE -> {
                    _state.value = DangerModeRunState(
                        restoring = true,
                        resumed = true,
                        results = saved.items.map { it.toLine() },
                    )
                    pushIslandProgress(appContext)
                    runRestore(
                        appContext,
                        resume = DangerModeResume(priorItems = saved.items),
                    )
                }
                else -> finish(appContext)
            }
        }
        return true
    }

    private suspend fun resumeExecute(
        appContext: Context,
        saved: DangerModeCheckpoint,
    ) {
        _state.value = DangerModeRunState(
            preparing = true,
            resumed = true,
            results = saved.items.map { it.toLine() },
        )
        pushIslandProgress(appContext)
        // Rebuild the plan from current state (partially
        // locked): remaining work only. The ORIGINAL
        // snapshot stays the restore truth.
        val originalSnapshot = DangerModeStore(appContext).loadSnapshot()
        val result = DangerModeRunner(appContext).prepare()
        if (result !is DangerModeRunner.PrepareResult.Ready) {
            val reason = (result as? DangerModeRunner.PrepareResult.Failed)
                ?.reason ?: "Resume failed"
            _state.value = DangerModeRunState(error = reason, resumed = true)
            finish(appContext)
            return
        }
        val ready = result.prepared
        val completedKeys = completedAppKeys(ready.plan.affectedApps, saved.items)
        _state.value = _state.value.copy(preparing = false, running = true)
        pushIslandProgress(appContext)
        runExecute(
            appContext,
            ready,
            resume = DangerModeResume(
                priorItems = saved.items,
                priorMalware = saved.malware,
                completedAppKeys = completedKeys,
            ),
            resumeSnapshot = originalSnapshot,
            originalCounts = saved.counts,
        )
    }

    private suspend fun runExecute(
        appContext: Context,
        ready: DangerModeRunner.Prepared,
        resume: DangerModeResume?,
        resumeSnapshot: com.appcontrol.pro.v2.engine.DangerModeSnapshot?,
        originalCounts: com.appcontrol.pro.v2.engine.DangerModeCounts? = null,
    ) {
        val report = DangerModeRunner(appContext).execute(
            prepared = ready,
            onProgress = { progress ->
                _state.value = _state.value.copy(progress = progress)
                pushIslandProgress(appContext)
            },
            isCancelled = { cancelRequested },
            onItemResult = { item ->
                appendResult(appContext, item)
            },
            onMalwareOutcome = { outcome ->
                appendMalware(appContext, outcome)
            },
            resume = resume,
            resumeSnapshot = resumeSnapshot,
        )
        prepared = null
        val finalReport = if (originalCounts != null) {
            report.copy(counts = originalCounts)
        } else {
            report
        }
        _state.value = _state.value.copy(
            running = false,
            report = finalReport,
        )
        LiveIsland.setDangerModeDone(
            appContext,
            DangerModeIslandSummary(
                done = finalReport.items.count {
                    it.status == DangerModeItemStatus.DONE
                },
                skipped = finalReport.items.count {
                    it.status == DangerModeItemStatus.SKIPPED ||
                        it.status == DangerModeItemStatus.NOT_ATTEMPTED
                },
                deleted = finalReport.malware.count {
                    it.status == DangerModeMalwareStatus.DELETED
                },
                cancelled = finalReport.cancelled,
            ),
        )
        finish(appContext)
    }

    private suspend fun runRestore(
        appContext: Context,
        resume: DangerModeResume?,
    ) {
        val report = DangerModeRunner(appContext).restore(
            onProgress = { progress ->
                _state.value = _state.value.copy(progress = progress)
                pushIslandProgress(appContext)
            },
            isCancelled = { cancelRequested },
            onItemResult = { item -> appendResult(appContext, item) },
            resume = resume,
        )
        _state.value = _state.value.copy(
            restoring = false,
            restoreReport = report,
        )
        if (report != null) {
            LiveIsland.setDangerModeDone(
                appContext,
                DangerModeIslandSummary(
                    done = report.items.count {
                        it.status == DangerModeItemStatus.DONE
                    },
                    skipped = report.items.count {
                        it.status != DangerModeItemStatus.DONE
                    },
                    deleted = report.deletedApps.size,
                    cancelled = report.cancelled,
                    restoring = true,
                ),
            )
        } else {
            LiveIsland.setDangerModeProgress(appContext, null)
        }
        finish(appContext)
    }

    fun cancel() {
        cancelRequested = true
    }

    fun clearTerminal() {
        if (!_state.value.busy) {
            _state.value = DangerModeRunState()
            prepared = null
        }
    }

    /** (category|package) keys whose planned items all completed. */
    internal fun completedAppKeys(
        affectedApps: List<DangerModeAppPlan>,
        items: List<DangerModeItemResult>,
    ): Set<String> {
        val keys = mutableSetOf<String>()
        for (appPlan in affectedApps) {
            val pkg = appPlan.app.packageName
            for (category in DangerModeCategory.entries) {
                val planned = plannedCountFor(category, appPlan)
                if (planned <= 0) continue
                val doneCount = items.count {
                    it.category == category && it.packageName == pkg
                }
                if (doneCount >= planned) keys += "$category|$pkg"
            }
        }
        return keys
    }

    internal fun plannedCountFor(
        category: DangerModeCategory,
        appPlan: DangerModeAppPlan,
    ): Int = when (category) {
        DangerModeCategory.MALWARE_DELETE ->
            if (appPlan.malwareAction == DangerModeMalwareAction.DELETE) 1 else 0
        DangerModeCategory.MALWARE_CONTAIN ->
            if (appPlan.malwareAction == DangerModeMalwareAction.CONTAIN) 1 else 0
        DangerModeCategory.BACKGROUND_DATA ->
            (if (appPlan.bgDataOff) 1 else 0) +
                (if (appPlan.containBgBlock) 1 else 0)
        DangerModeCategory.OVERLAY -> if (appPlan.overlayOff) 1 else 0
        DangerModeCategory.WRITE_SETTINGS -> if (appPlan.writeSettingsOff) 1 else 0
        DangerModeCategory.INSTALL_PACKAGES ->
            if (appPlan.installPackagesOff) 1 else 0
        DangerModeCategory.DEVICE_ADMIN -> appPlan.adminComponentsToRemove.size
        DangerModeCategory.PERMISSIONS -> appPlan.permissionsToRevoke.size
        DangerModeCategory.APP_LINKS -> if (appPlan.appLinksOff) 1 else 0
        DangerModeCategory.ACCESSIBILITY ->
            if (appPlan.accessibilityComponentsToDisable.isNotEmpty()) 1 else 0
        DangerModeCategory.NOTIFICATION_LISTENER ->
            if (appPlan.notificationListenerComponentsToDisable.isNotEmpty()) 1 else 0
        else -> appPlan.appOpsOff.count { it.category == category }
    }

    private fun appendResult(context: Context, item: DangerModeItemResult) {
        val line = item.toLine()
        _state.value = _state.value.copy(
            results = (_state.value.results + line).takeLast(MAX_RESULTS),
        )
        checkpoint?.let { current ->
            saveCheckpoint(
                context,
                current.copy(
                    items = current.items + item,
                    updatedMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    private fun appendMalware(context: Context, outcome: DangerModeMalwareOutcome) {
        checkpoint?.let { current ->
            saveCheckpoint(
                context,
                current.copy(
                    malware = current.malware + outcome,
                    updatedMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    private fun DangerModeItemResult.toLine() = DangerModeResultLine(
        packageName = packageName,
        label = label,
        categoryName = category.name,
        status = status,
        detail = detail,
        atMs = System.currentTimeMillis(),
    )

    private fun saveCheckpoint(context: Context, value: DangerModeCheckpoint) {
        checkpoint = value
        DangerModeStore(context).saveCheckpoint(value)
    }

    private fun pushIslandProgress(context: Context) {
        val s = _state.value
        val progress = when {
            s.preparing -> DangerModeIslandProgress(
                percent = s.percent,
                currentAppLabel = s.prepareCurrentApp.orEmpty(),
                currentPackage = null,
                done = s.prepareChecked,
                total = s.prepareTotal,
                preparing = true,
            )
            s.running || s.restoring -> DangerModeIslandProgress(
                percent = s.percent,
                currentAppLabel = s.progress?.currentLabel.orEmpty(),
                currentPackage = s.results.lastOrNull()?.packageName,
                done = s.progress?.done ?: 0,
                total = s.progress?.total ?: 0,
                restoring = s.restoring,
            )
            else -> null
        }
        LiveIsland.setDangerModeProgress(context, progress)
    }

    private fun finish(context: Context) {
        checkpoint = null
        DangerModeStore(context).clearCheckpoint()
        DangerModeService.stop(context)
    }

    private fun newRunId(): String =
        "dm-${System.currentTimeMillis()}-${(0..9999).random()}"

    private const val MAX_RESULTS = 200
    const val KIND_PREPARE = "PREPARE"
    const val KIND_EXECUTE = "EXECUTE"
    const val KIND_RESTORE = "RESTORE"
}
