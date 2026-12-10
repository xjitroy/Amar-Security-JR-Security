package com.appcontrol.pro.ui.v2.screens

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.SignalCellularAlt
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.BulkDirection
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState

/**
 * Background Data Control: select apps → Confirm → restrict background data.
 *
 * Honest scope (feasibility §2): the netpolicy blacklist blocks background
 * traffic on metered networks (mobile data / metered Wi-Fi); unmetered
 * Wi-Fi background traffic is covered by Battery → Disable. The subtitle
 * and confirm copy say this plainly.
 */
@Composable
fun BackgroundDataScreen(
    state: BulkUiState,
    onBack: () -> Unit,
    onQueryChange: (String) -> Unit,
    onShowSystemChange: (Boolean) -> Unit,
    onToggleApp: (String) -> Unit,
    onSelectAllVisible: () -> Unit,
    onClearSelection: () -> Unit,
    onConfirmApply: () -> Unit,
    onRetry: () -> Unit,
    onDismissResults: () -> Unit,
    onRestoreOne: (String) -> Unit = {},
    onOpenAppSettings: (String) -> Unit = {},
    onToggleWalkthroughDone: (String) -> Unit = {},
    onDirectionChange: (BulkDirection) -> Unit = {},
    onUndoOne: (String) -> Unit = onRestoreOne,
    onDismissActionError: () -> Unit = {},
    onShizukuDownload: () -> Unit,
    onShizukuStart: () -> Unit,
    onShizukuAuthorize: () -> Unit,
    /** Connected-state bar action (opens Shizuku to manage). */
    onShizukuManage: () -> Unit = onShizukuStart,
    /** Active dashboard design (geometry comes from the theme). */
    design: com.appcontrol.pro.ui.v2.theme.DashboardDesign =
        com.appcontrol.pro.ui.v2.theme.DashboardDesign.HALO,
    modifier: Modifier = Modifier,
) {
    val allowedLabel = stringResource(R.string.v2_data_state_allowed)
    val restrictedLabel = stringResource(R.string.v2_data_state_restricted)
    val unknownLabel = stringResource(R.string.v2_state_unknown)
    val buttonTemplateOne = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_data_confirm_button, 1,
    )
    val buttonTemplateOther = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_data_confirm_button, 2,
    )
    val dialogTemplateOne = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_data_confirm_title, 1,
    )
    val dialogTemplateOther = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_data_confirm_title, 2,
    )
    val restoreButtonOne = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_data_restore_button, 1,
    )
    val restoreButtonOther = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_data_restore_button, 2,
    )
    val restoreTitleOne = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_data_restore_title, 1,
    )
    val restoreTitleOther = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_data_restore_title, 2,
    )

    BulkSelectScreen(
        title = stringResource(R.string.v2_data_title),
        subtitle = stringResource(R.string.v2_data_subtitle),
        helpText = stringResource(R.string.v213_data_help),
        state = state,
        stateLabel = { appState ->
            when (appState) {
                BulkAppState.ALLOWED, BulkAppState.ENABLED -> allowedLabel
                BulkAppState.RESTRICTED, BulkAppState.DISABLED -> restrictedLabel
                BulkAppState.UNKNOWN -> unknownLabel
            }
        },
        stateIsActive = { it == BulkAppState.RESTRICTED || it == BulkAppState.DISABLED },
        confirmButtonLabel = { count ->
            String.format(if (count == 1) buttonTemplateOne else buttonTemplateOther, count)
        },
        confirmDialogTitle = { count ->
            String.format(if (count == 1) dialogTemplateOne else dialogTemplateOther, count)
        },
        confirmDialogBody = stringResource(R.string.v2_data_confirm_body),
        onBack = onBack,
        onQueryChange = onQueryChange,
        onShowSystemChange = onShowSystemChange,
        onToggleApp = onToggleApp,
        onSelectAllVisible = onSelectAllVisible,
        onClearSelection = onClearSelection,
        onConfirmApply = onConfirmApply,
        onRetry = onRetry,
        onDismissResults = onDismissResults,
        onRestoreOne = onRestoreOne,
        onOpenAppSettings = onOpenAppSettings,
        onToggleWalkthroughDone = onToggleWalkthroughDone,
        walkthroughBody = stringResource(R.string.v214_walkthrough_data_body),
        restoreWalkthroughBody = stringResource(
            R.string.v214_walkthrough_data_restore_body,
        ),
        onDirectionChange = onDirectionChange,
        applyModeLabel = stringResource(R.string.v214_mode_restrict),
        restoreModeLabel = stringResource(R.string.v214_mode_allow),
        restoreConfirmButtonLabel = { count ->
            String.format(if (count == 1) restoreButtonOne else restoreButtonOther, count)
        },
        restoreConfirmDialogTitle = { count ->
            String.format(if (count == 1) restoreTitleOne else restoreTitleOther, count)
        },
        restoreConfirmDialogBody = stringResource(R.string.v214_data_restore_body),
        onUndoOne = onUndoOne,
        onDismissActionError = onDismissActionError,
        metricBadgeIcon = Icons.Rounded.SignalCellularAlt,
        offendersTitle = stringResource(R.string.v2_offenders_data_title),
        onShizukuDownload = onShizukuDownload,
        onShizukuStart = onShizukuStart,
        onShizukuAuthorize = onShizukuAuthorize,
        onShizukuManage = onShizukuManage,
        modifier = modifier,
    )
}
