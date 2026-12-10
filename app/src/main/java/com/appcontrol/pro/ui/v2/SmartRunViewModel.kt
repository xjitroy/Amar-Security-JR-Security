package com.appcontrol.pro.ui.v2

import android.content.Context
import android.content.res.Configuration
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.state.SmartRunHistoryItem
import com.appcontrol.pro.ui.v2.state.SmartRunInterval
import com.appcontrol.pro.ui.v2.state.SmartRunUiState
import com.appcontrol.pro.ui.v2.state.V2Language
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.domain.RemovalRecord
import com.appcontrol.pro.v2.engine.FullScanExecution
import com.appcontrol.pro.v2.engine.InstallKind
import com.appcontrol.pro.v2.engine.RunHistoryEntry
import com.appcontrol.pro.v2.engine.RunHistoryLogic
import com.appcontrol.pro.v2.engine.RunOutcome
import com.appcontrol.pro.v2.engine.RunType
import com.appcontrol.pro.v2.engine.ScanCoordinator
import com.appcontrol.pro.v2.engine.SmartRunSettings
import com.appcontrol.pro.v2.platform.RunHistoryStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/**
 * Automatic protection ViewModel (v2.1.3 unified system).
 *
 * Run history is recorded at scan completion — this ViewModel
 * observes [ScanCoordinator] so manual dashboard scans, scheduled
 * scans and Run-now all land in history the moment they finish —
 * and backfilled from persisted reports/removals on load, so the
 * list is never empty after scans ran. Each load source fails
 * independently with a log line; one broken read can no longer
 * blank the whole screen (the old single runCatching did exactly
 * that).
 */
class SmartRunViewModel : ViewModel() {

    private val _state = MutableStateFlow(SmartRunUiState())
    val state: StateFlow<SmartRunUiState> = _state.asStateFlow()

    /** Last coordinator terminal run already recorded (replay guard). */
    private var lastHandledRunId: Long = 0L

    /** Trigger per in-flight run id (Running states carry it; Done does not). */
    private val triggerByRunId = mutableMapOf<Long, ScanCoordinator.Trigger>()

    /** Run ids this ViewModel requested manually (Run scan now). */
    private val manualRunIds = mutableSetOf<Long>()

    /** In-app-language context, refreshed on load (never blocks the UI thread). */
    @Volatile
    private var localized: Context? = null

    private fun strings(): Context = localized ?: AppGraph.appContext

    /**
     * v2.1.4 lazy load: settings + history reads run on first
     * visibility ([ensureLoaded]). The scan observer below stays
     * always-on — run-history recording must not depend on the
     * screen having been opened.
     */
    private var everLoaded = false

    /** Loads settings + history the first time the screen shows. */
    fun ensureLoaded() {
        if (everLoaded) return
        load()
    }

    /** Foreground return: refresh only after first visibility. */
    fun refreshOnResume() {
        if (everLoaded) load()
    }

    init {
        observeScanCoordinator()
    }

    fun load() {
        everLoaded = true
        viewModelScope.launch {
            val context = AppGraph.appContext
            localized = resolveLocalizedContext(context)
            val settings = runCatching { AppGraph.smartRunScheduler.settings() }
                .onFailure { Log.w(TAG, "Could not load protection settings", it) }
                .getOrNull()
            // v2.1.4: history merge (prefs decode + DB reads) off
            // the main thread.
            val history = kotlinx.coroutines.withContext(
                kotlinx.coroutines.Dispatchers.IO,
            ) { loadHistory(context) }
            _state.update {
                it.copy(
                    enabled = true,
                    // A finished/failed run reloads through here;
                    // only a live Running state keeps the flag on.
                    scanning = ScanCoordinator.state.value
                        is ScanCoordinator.RunState.Running,
                    notifyOnDanger = settings?.notifyOnDanger ?: it.notifyOnDanger,
                    autoRemoval = settings?.autoRemoval ?: it.autoRemoval,
                    scanOnNewApp = settings?.scanOnNewApp ?: it.scanOnNewApp,
                    nextRunLabel = runCatching {
                        AppGraph.smartRunScheduler.nextRunLabel(strings())
                    }.onFailure { e -> Log.w(TAG, "Could not build next-scan label", e) }
                        .getOrNull() ?: it.nextRunLabel,
                    history = history,
                )
            }
        }
    }

    /**
     * Recorded runs merged with backfill from persisted scan
     * reports + removal records. Backfilled entries are persisted
     * so they survive independently of report retention.
     */
    private suspend fun loadHistory(context: Context): List<SmartRunHistoryItem> {
        val store = RunHistoryStore(context)
        val explicit = runCatching { store.load() }
            .onFailure { Log.w(TAG, "Could not load run history", it) }
            .getOrDefault(emptyList())
        val reports = runCatching { AppGraph.db.recentScanReports(limit = 20) }
            .onFailure { Log.w(TAG, "Could not load scan reports for backfill", it) }
            .getOrDefault(emptyList())
        val removals = runCatching { AppGraph.db.removalStore.recentRemovals(limit = 50) }
            .onFailure { Log.w(TAG, "Could not load removals for backfill", it) }
            .getOrDefault(emptyList())
        val activeRemovals = runCatching { AppGraph.db.activeRemovals() }
            .getOrDefault(emptyList())
        val merged = RunHistoryLogic.mergeWithBackfill(explicit, reports, removals)
        val backfilled = merged.filter { entry -> explicit.none { it.id == entry.id } }
        if (backfilled.isNotEmpty()) {
            runCatching { store.recordAll(backfilled) }
                .onFailure { Log.w(TAG, "Could not persist backfilled runs", it) }
        }
        return merged.take(MAX_HISTORY_SHOWN).map { entry ->
            entry.toItem(strings(), activeRemovals)
        }
    }

    /**
     * Records every completed full scan the moment it finishes —
     * manual dashboard scans included — and refreshes the screen.
     * Workers record the same scans in the background;
     * [RunHistoryLogic] dedupes by report timestamp.
     */
    private fun observeScanCoordinator() {
        viewModelScope.launch {
            ScanCoordinator.state.collect { runState ->
                when (runState) {
                    is ScanCoordinator.RunState.Running -> {
                        triggerByRunId[runState.runId] = runState.trigger
                        _state.update {
                            it.copy(
                                scanning = true,
                                nextRunLabel = strings()
                                    .getString(R.string.v213_scanning_now),
                            )
                        }
                    }
                    is ScanCoordinator.RunState.Done -> {
                        if (runState.runId <= lastHandledRunId) return@collect
                        lastHandledRunId = runState.runId
                        val context = AppGraph.appContext
                        FullScanExecution.recordCompleted(
                            context, runState.report, manual = isManualTrigger(runState),
                        )
                        viewModelScope.launch {
                            FullScanExecution.runAutoRemovalIfEnabled(context, runState.report)
                            if (everLoaded) load()
                        }
                    }
                    is ScanCoordinator.RunState.Failed -> {
                        if (runState.runId <= lastHandledRunId) return@collect
                        lastHandledRunId = runState.runId
                        FullScanExecution.recordFailed(AppGraph.appContext, runState)
                        if (everLoaded) load()
                    }
                    ScanCoordinator.RunState.Idle -> Unit
                }
            }
        }
    }

    /**
     * Manual-ness of a finished run: the trigger captured from its
     * Running state (only MANUAL counts as manual — DANGER rescans
     * are system follow-ups), or a Run-now request from this
     * ViewModel.
     */
    private fun isManualTrigger(done: ScanCoordinator.RunState.Done): Boolean {
        val trigger = triggerByRunId.remove(done.runId)
        return trigger == ScanCoordinator.Trigger.MANUAL ||
            manualRunIds.contains(done.runId)
    }

    fun onRunNow() {
        // Unified manual path: the same coordinator pipeline as the
        // dashboard Smart Scan (single-flight, visible progress,
        // recorded on completion by the observer above).
        val runId = ScanCoordinator.requestScan(ScanCoordinator.Trigger.MANUAL)
        if (runId != ScanCoordinator.SUPPRESSED) {
            manualRunIds += runId
            _state.update {
                it.copy(
                    scanning = true,
                    nextRunLabel = strings()
                        .getString(R.string.v213_scanning_now),
                )
            }
        }
    }

    /** Stops the running scan (Jit, 19:06 IST): every scan is manually stoppable. */
    fun onStopScan() {
        ScanCoordinator.cancelCurrent()
    }

    fun onNotifyToggle(enabled: Boolean) {
        _state.update { it.copy(notifyOnDanger = enabled) }
        persist()
    }

    fun onAutoRemovalToggle(enabled: Boolean) {
        _state.update { it.copy(autoRemoval = enabled) }
        persist()
    }

    fun onScanOnNewAppToggle(enabled: Boolean) {
        _state.update { it.copy(scanOnNewApp = enabled) }
        persist()
    }

    fun onRestorePackage(packageName: String) {
        _state.update { it.copy(restoringPackage = packageName) }
        viewModelScope.launch {
            val result: OpResult = runCatching { AppGraph.gateway.enableApp(packageName) }
                .getOrElse { OpResult.Failed(it.message ?: "Restore failed") }
            if (result is OpResult.Success) {
                runCatching { AppGraph.db.markRemovalReversed(packageName) }
            }
            _state.update { it.copy(restoringPackage = null) }
            load()
        }
    }

    /**
     * Legacy Smart Run interval handlers, retained for MainActivity
     * wiring compatibility. The unified system has no interval
     * radios; the single schedule control is Settings → Automatic
     * full scan. The Automatic protection screen never calls these.
     */
    @Deprecated("Unified scheduling: use Settings automatic full-scan interval")
    fun onIntervalChange(interval: SmartRunInterval) = Unit

    @Deprecated("Unified scheduling: no per-schedule run time")
    fun onCustomTimeChange(hour: Int, minute: Int) = Unit

    @Deprecated("Automatic protection is always on in the unified system")
    fun onEnabledChange(enabled: Boolean) = Unit

    private fun persist() {
        val s = _state.value
        viewModelScope.launch {
            runCatching {
                AppGraph.smartRunScheduler.apply(
                    SmartRunSettings(
                        enabled = true,
                        notifyOnDanger = s.notifyOnDanger,
                        autoRemoval = s.autoRemoval,
                        scanOnNewApp = s.scanOnNewApp,
                    ),
                )
            }.onFailure { Log.w(TAG, "Could not persist protection settings", it) }
            _state.update {
                it.copy(
                    nextRunLabel = runCatching {
                        AppGraph.smartRunScheduler.nextRunLabel(strings())
                    }.getOrNull() ?: it.nextRunLabel,
                )
            }
        }
    }

    // -----------------------------------------------------------------------
    // History item composition (localized summary per run)
    // -----------------------------------------------------------------------

    private fun RunHistoryEntry.toItem(
        context: Context,
        activeRemovals: List<RemovalRecord>,
    ): SmartRunHistoryItem {
        val restorableNow = restorable && packageName != null && activeRemovals.any {
            it.packageName == packageName && it.kind == "DISABLED"
        }
        return SmartRunHistoryItem(
            id = id,
            timeLabel = DateFormat.getDateTimeInstance(
                DateFormat.MEDIUM, DateFormat.SHORT,
            ).format(Date(finishedMs)),
            score = score,
            dangerCount = threatsFound,
            summary = composeSummary(context),
            restorableApps = if (restorableNow) {
                listOf(
                    com.appcontrol.pro.ui.v2.state.RestorableAppUi(
                        packageName = packageName!!,
                        label = appLabel(context, packageName!!),
                    ),
                )
            } else {
                emptyList()
            },
        )
    }

    private fun RunHistoryEntry.composeSummary(context: Context): String {
        val typeLabel = context.getString(
            when (type) {
                RunType.MANUAL_FULL -> R.string.v213_run_manual_full
                RunType.AUTOMATIC_FULL -> R.string.v213_run_automatic_full
                RunType.FULL -> R.string.v213_run_full
                RunType.TARGETED -> when (installKind) {
                    InstallKind.FRESH_INSTALL -> R.string.v214m_run_new_app_check
                    InstallKind.UPDATE -> R.string.v214m_run_update_check
                    InstallKind.PERMISSION_CHANGE -> R.string.v214m_run_permission_check
                    InstallKind.UNKNOWN -> R.string.v213_run_targeted
                }
                RunType.AUTO_REMOVAL -> R.string.v213_run_auto_removal
                RunType.DANGER_MODE -> R.string.v214h_run_danger_mode
                RunType.DANGER_MODE_RESTORE -> R.string.v214h_run_danger_mode_restore
            },
        )
        val outcomeLabel = when (outcome) {
            RunOutcome.CLEAN -> context.getString(R.string.v213_run_clean)
            RunOutcome.THREATS_FOUND -> context.resources.getQuantityString(
                R.plurals.v2_danger_count, threatsFound, threatsFound,
            )
            RunOutcome.FAILED -> context.getString(R.string.v213_run_failed)
            RunOutcome.CANCELLED -> context.getString(R.string.v213_run_cancelled)
            RunOutcome.REMOVED -> context.getString(R.string.v213_run_removed)
            RunOutcome.CONTAINED -> context.getString(R.string.v213_run_contained)
            RunOutcome.NEEDS_CONFIRMATION ->
                context.getString(R.string.v213_run_needs_confirmation)
            RunOutcome.SKIPPED -> context.getString(R.string.v213_run_skipped)
            RunOutcome.REMOVAL_FAILED -> context.getString(R.string.v213_run_removal_failed)
            RunOutcome.LOCKDOWN_DONE -> context.getString(R.string.v214h_run_lockdown_done)
            RunOutcome.LOCKDOWN_PARTIAL -> context.getString(R.string.v214h_run_lockdown_partial)
            RunOutcome.RESTORED -> context.getString(R.string.v214h_run_restored)
            RunOutcome.RESTORE_PARTIAL -> context.getString(R.string.v214h_run_restore_partial)
        }
        // v2.1.4: when the card's danger-count row is shown
        // (threatsFound > 0), the "N dangers" outcome would repeat
        // the same count — drop it from the summary line.
        val showOutcome = !(outcome == RunOutcome.THREATS_FOUND && threatsFound > 0)
        return when (type) {
            RunType.TARGETED, RunType.AUTO_REMOVAL,
            RunType.DANGER_MODE, RunType.DANGER_MODE_RESTORE ->
                listOf(typeLabel, detail, if (showOutcome) outcomeLabel else "")
                    .filter { it.isNotBlank() }
                    .joinToString(" · ")
            else -> {
                val appsLabel = context.resources.getQuantityString(
                    R.plurals.v213_apps_checked, appsChecked, appsChecked,
                )
                when {
                    outcome == RunOutcome.FAILED || outcome == RunOutcome.CANCELLED ->
                        "$typeLabel · $outcomeLabel"
                    showOutcome -> "$typeLabel · $appsLabel · $outcomeLabel"
                    else -> "$typeLabel · $appsLabel"
                }
            }
        }
    }

    /** Display label for a package (v2.1.4: never show raw ids). */
    private fun appLabel(context: Context, packageName: String): String =
        runCatching {
            val pm = context.packageManager
            pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString()
        }.getOrDefault(packageName)

    /** In-app-language context (mirrors DashboardViewModel's pattern). */
    private suspend fun resolveLocalizedContext(base: Context): Context {
        val language = runCatching { base.v2Prefs.data.first()[V2PrefsKeys.LANGUAGE] }
            .getOrNull()
            ?.let { name -> runCatching { V2Language.valueOf(name) }.getOrNull() }
            ?: V2Language.SYSTEM
        val locale = when (language) {
            V2Language.SYSTEM -> return base
            V2Language.ENGLISH -> Locale.ENGLISH
            V2Language.BENGALI -> Locale("bn")
        }
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        return base.createConfigurationContext(config)
    }

    private companion object {
        const val TAG = "SmartRunViewModel"
        const val MAX_HISTORY_SHOWN = 30
    }
}
