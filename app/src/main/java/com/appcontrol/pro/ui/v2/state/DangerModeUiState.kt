package com.appcontrol.pro.ui.v2.state

import androidx.compose.runtime.Immutable
import com.appcontrol.pro.v2.engine.DangerModePlan
import com.appcontrol.pro.v2.engine.DangerModeProgress
import com.appcontrol.pro.v2.engine.DangerModeReport
import com.appcontrol.pro.v2.engine.DangerModeRestoreReport

/** Danger Mode sheet/flow phases on the dashboard (v2.1.4). */
enum class DangerModePhase {
    /** Section idle (may still offer Restore from a saved snapshot). */
    IDLE,

    /** Fresh scan + plan computation running. */
    PREPARING,

    /** Confirmation sheet with exact counts is showing. */
    CONFIRMING,

    /** Lockdown executing (progress sheet, cancellable). */
    RUNNING,

    /** Final lockdown report sheet is showing. */
    REPORT,

    /** Restore executing (progress sheet, cancellable). */
    RESTORING,

    /** Restore report sheet is showing. */
    RESTORE_REPORT,
}

/**
 * Danger Mode dashboard state. The section at the very bottom
 * of the dashboard renders from this; sheets (confirmation,
 * progress, report, restore, Shizuku guidance) key off
 * [phase] and [showShizukuGuidance].
 */
@Immutable
data class DangerModeUiState(
    val phase: DangerModePhase = DangerModePhase.IDLE,
    /** Exact plan awaiting confirmation (CONFIRMING). */
    val plan: DangerModePlan? = null,
    /** Malware list came from an older scan (fresh scan failed). */
    val malwareListStale: Boolean = false,
    val progress: DangerModeProgress? = null,
    /** Streamed per-app results (Jit, 9 Dec 2026). */
    val results: List<com.appcontrol.pro.v2.platform.DangerModeResultLine> = emptyList(),
    /** Pre-run check progress (scan counts + current app). */
    val prepareChecked: Int = 0,
    val prepareTotal: Int = 0,
    val prepareCurrentApp: String? = null,
    /** Progress sheet dismissed; run continues in background. */
    val sheetHidden: Boolean = false,
    /** Run resumed after a process kill (Jit, 9 Dec 2026). */
    val resumed: Boolean = false,
    val report: DangerModeReport? = null,
    val restoreReport: DangerModeRestoreReport? = null,
    /** A saved snapshot exists → Restore is offered. */
    val snapshotAvailable: Boolean = false,
    val snapshotCreatedMs: Long = 0L,
    /** Shizuku-not-connected guidance sheet is showing. */
    val showShizukuGuidance: Boolean = false,
    /** Visible failure line (prepare failed, snapshot failed…). */
    val error: String? = null,
    /** Safe List ("Keep these apps safe", Worker J). */
    val safeList: SafeListUiState = SafeListUiState(),
) {
    val busy: Boolean
        get() = phase == DangerModePhase.PREPARING ||
            phase == DangerModePhase.RUNNING ||
            phase == DangerModePhase.RESTORING

    /** 0..100 for the active phase (real counts only). */
    val percent: Int
        get() = when (phase) {
            DangerModePhase.RUNNING, DangerModePhase.RESTORING -> {
                val p = progress
                if (p != null && p.total > 0) {
                    (p.done * 100 / p.total).coerceIn(0, 100)
                } else {
                    0
                }
            }
            DangerModePhase.PREPARING ->
                if (prepareTotal > 0) {
                    (prepareChecked * 100 / prepareTotal).coerceIn(0, 100)
                } else {
                    0
                }
            else -> 0
        }
}

/** One safe-listed app as the section renders it. */
@Immutable
data class SafeListEntryUi(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    /** False → shown honestly as "no longer installed". */
    val installed: Boolean,
    /** Latest scan matched this app to the malware database. */
    val malwareMatched: Boolean,
)

/** One app row in the Safe List picker. */
@Immutable
data class SafeListPickerAppUi(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val hasLauncher: Boolean,
    val safeListed: Boolean,
    /** Latest scan matched this app to the malware database. */
    val malwareMatched: Boolean,
)

/**
 * Safe List dashboard state (v2.1.4, Worker J): the kept-safe
 * apps inside the Danger Mode section plus the searchable
 * picker sheet. Add/remove update this state synchronously on
 * tap (Worker F latency standard); persistence follows on IO.
 */
@Immutable
data class SafeListUiState(
    val entries: List<SafeListEntryUi> = emptyList(),
    val pickerOpen: Boolean = false,
    val pickerLoading: Boolean = false,
    val pickerQuery: String = "",
    val pickerApps: List<SafeListPickerAppUi> = emptyList(),
    val showSystemApps: Boolean = false,
    /** Visible failure line (load/persist failed). */
    val error: String? = null,
) {
    /** Installed apps currently kept safe (confirmation count). */
    val keptSafeCount: Int get() = entries.count { it.installed }

    val safeListedPackages: Set<String>
        get() = entries.mapTo(mutableSetOf()) { it.packageName }
}
