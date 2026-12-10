package com.appcontrol.pro.v2.permanentdelete

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.appcontrol.pro.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Owns the Permanent Delete lifecycle (v2.1):
 *
 * - [start] launches [PermanentDeleteService] as a foreground service;
 *   the service runs the [WipeEngine] and streams progress back here.
 * - [cancel] asks the service to abort; the engine stops cooperatively
 *   and still cleans up its temp files.
 * - [cleanupLeftoversOnLaunch] removes temp files left behind if the
 *   process died mid-wipe (called once from AppGraph init).
 * - [storageSnapshot] / [batterySnapshot] feed the screen's live
 *   storage bar and the confirmation popup's battery warning.
 *
 * Tier 0 only: no Shizuku, no privileged calls — plain app storage APIs.
 */
class PermanentDeleteController(context: Context) {

    private val appContext: Context = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    sealed interface RunState {
        data object Idle : RunState
        data class Running(val progress: WipeProgress) : RunState
        data class Finished(val report: SanitizationReport) : RunState
        data class Failed(val message: String) : RunState
    }

    private val _state = MutableStateFlow<RunState>(RunState.Idle)
    val state: StateFlow<RunState> = _state.asStateFlow()

    val isRunning: Boolean get() = _state.value is RunState.Running

    /** Live storage measurement for the screen's storage bar. */
    fun storageSnapshot(): StorageSnapshot =
        StatFsFreeSpaceProbe(PermanentDeleteDirs.workDir(appContext)).snapshot()

    /** Battery level/charging for the confirmation popup warning. */
    fun batterySnapshot(): BatterySnapshot = readBatterySnapshot(appContext)

    /** Starts a wipe in [mode]. No-op while a wipe is already running. */
    fun start(mode: WipeMode) {
        if (isRunning) return
        _state.value = RunState.Running(
            WipeProgress(
                phase = WipePhase.STORAGE_ANALYSIS,
                mode = mode,
                pass = 1,
                totalPasses = mode.passes,
                recheckLoop = 0,
                bytesWrittenTotal = 0,
                bytesWrittenThisPass = 0,
                usableAtPassStart = 0,
                currentFreeBytes = 0,
                marginBytes = 0,
                startedAtMs = System.currentTimeMillis(),
            ),
        )
        val intent = Intent(appContext, PermanentDeleteService::class.java)
            .setAction(PermanentDeleteService.ACTION_START)
            .putExtra(PermanentDeleteService.EXTRA_MODE, mode.name)
        val started = runCatching {
            ContextCompat.startForegroundService(appContext, intent)
        }
        if (started.isFailure) {
            android.util.Log.w(
                "PermanentDelete", "Wipe service start failed",
                started.exceptionOrNull(),
            )
            _state.value = RunState.Failed(
                appContext.getString(R.string.v214g_pd_error_start_plain),
            )
        }
    }

    /** Requests a clean abort (engine stops, temp files are removed). */
    fun cancel() {
        if (!isRunning) return
        val intent = Intent(appContext, PermanentDeleteService::class.java)
            .setAction(PermanentDeleteService.ACTION_CANCEL)
        runCatching { appContext.startService(intent) }
            .onFailure { runCatching { appContext.stopService(intent) } }
    }

    /** Dismisses a finished/failed result back to idle. */
    fun clearResult() {
        if (!isRunning) _state.value = RunState.Idle
    }

    /**
     * Cleanup-on-next-launch: if a previous process died mid-wipe, its
     * temp files are still on disk. Remove them (prefix-guarded) unless
     * a wipe is somehow already running.
     */
    fun cleanupLeftoversOnLaunch() {
        scope.launch {
            if (isRunning) return@launch
            runCatching {
                WipeEngine.cleanupLeftovers(PermanentDeleteDirs.workDir(appContext))
            }
        }
    }

    // -- Callbacks from PermanentDeleteService ------------------------------

    internal fun onServiceProgress(progress: WipeProgress) {
        _state.value = RunState.Running(progress)
    }

    internal fun onServiceFinished(report: SanitizationReport) {
        _state.value = RunState.Finished(report)
    }

    internal fun onServiceFailed(message: String) {
        _state.value = RunState.Failed(message)
    }
}
