package com.appcontrol.pro.ui.v2

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.appcontrol.pro.ui.v2.state.PermanentDeleteUiState
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.permanentdelete.PermanentDeleteController
import com.appcontrol.pro.v2.permanentdelete.WipeMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Permanent Delete screen ViewModel (v2.1).
 *
 * Mirrors [PermanentDeleteController] run state, keeps the storage bar
 * live (StatFs refresh every 2 s while the screen's ViewModel lives),
 * and owns the confirmation-popup flow: Start → popup (with a fresh
 * low-battery check) → Accept & Start → controller.start(mode).
 */
class PermanentDeleteViewModel : ViewModel() {

    private val _state = MutableStateFlow(PermanentDeleteUiState())
    val state: StateFlow<PermanentDeleteUiState> = _state.asStateFlow()

    init {
        viewModelScope.launch {
            AppGraph.permanentDelete.state.collect { runState ->
                _state.update { current ->
                    when (runState) {
                        PermanentDeleteController.RunState.Idle -> current.copy(
                            running = false,
                            progress = null,
                        )
                        is PermanentDeleteController.RunState.Running -> current.copy(
                            running = true,
                            progress = runState.progress,
                            report = null,
                            error = null,
                            showConfirm = false,
                        )
                        is PermanentDeleteController.RunState.Finished -> current.copy(
                            running = false,
                            progress = null,
                            report = runState.report,
                        )
                        is PermanentDeleteController.RunState.Failed -> current.copy(
                            running = false,
                            progress = null,
                            error = runState.message,
                        )
                    }
                }
                if (runState is PermanentDeleteController.RunState.Finished) {
                    refreshStorage()
                }
            }
        }
        // Live storage bar: re-measure while this screen exists.
        viewModelScope.launch {
            while (isActive) {
                refreshStorage()
                delay(STORAGE_REFRESH_MS)
            }
        }
    }

    fun onModeSelect(mode: WipeMode) {
        if (_state.value.running) return
        _state.update { it.copy(selectedMode = mode) }
    }

    /** Start button: open the confirmation popup (fresh battery check). */
    fun onStartTap() {
        if (_state.value.running) return
        val battery = runCatching { AppGraph.permanentDelete.batterySnapshot() }.getOrNull()
        _state.update {
            it.copy(
                showConfirm = true,
                batteryLowWarning = battery?.lowBatteryWarning ?: false,
                error = null,
            )
        }
    }

    fun onDismissConfirm() {
        _state.update { it.copy(showConfirm = false) }
    }

    /** Popup's Accept & Start (enabled only after the checkbox). */
    fun onConfirmStart() {
        val mode = _state.value.selectedMode
        _state.update { it.copy(showConfirm = false) }
        AppGraph.permanentDelete.start(mode)
    }

    fun onCancelWipe() {
        AppGraph.permanentDelete.cancel()
    }

    fun onDismissReport() {
        AppGraph.permanentDelete.clearResult()
        _state.update { it.copy(report = null, error = null) }
        refreshStorage()
    }

    private fun refreshStorage() {
        viewModelScope.launch {
            val snapshot = withContext(Dispatchers.IO) {
                runCatching { AppGraph.permanentDelete.storageSnapshot() }.getOrNull()
            } ?: return@launch
            _state.update {
                it.copy(totalBytes = snapshot.totalBytes, freeBytes = snapshot.freeBytes)
            }
        }
    }

    companion object {
        const val STORAGE_REFRESH_MS: Long = 2_000L
    }
}
