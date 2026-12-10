package com.appcontrol.pro.ui.v2.screens

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.BulkDirection
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState

/**
 * Notification Control: select apps → Confirm → notifications OFF
 * (appop `POST_NOTIFICATION ignore` + permission revoke, verified per app).
 */
@Composable
fun NotificationControlScreen(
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
    val onLabel = stringResource(R.string.v2_state_on)
    val offLabel = stringResource(R.string.v2_state_off)
    val unknownLabel = stringResource(R.string.v2_state_unknown)
    val buttonTemplate = stringResource(R.string.v2_notif_confirm_button_fmt)
    val dialogTemplateOne = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_notif_confirm_title, 1,
    )
    val dialogTemplateOther = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_notif_confirm_title, 2,
    )
    val restoreButtonOne = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_notif_restore_button, 1,
    )
    val restoreButtonOther = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_notif_restore_button, 2,
    )
    val restoreTitleOne = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_notif_restore_title, 1,
    )
    val restoreTitleOther = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v214_notif_restore_title, 2,
    )

    BulkSelectScreen(
        title = stringResource(R.string.v2_notif_title),
        subtitle = stringResource(R.string.v2_notif_subtitle),
        helpText = stringResource(R.string.v213_notif_help),
        state = state,
        stateLabel = { appState ->
            when (appState) {
                BulkAppState.ENABLED, BulkAppState.ALLOWED -> onLabel
                BulkAppState.DISABLED, BulkAppState.RESTRICTED -> offLabel
                BulkAppState.UNKNOWN -> unknownLabel
            }
        },
        stateIsActive = { it == BulkAppState.ENABLED || it == BulkAppState.ALLOWED },
        confirmButtonLabel = { count -> String.format(buttonTemplate, count) },
        confirmDialogTitle = { count ->
            String.format(if (count == 1) dialogTemplateOne else dialogTemplateOther, count)
        },
        confirmDialogBody = stringResource(R.string.v2_notif_confirm_body),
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
        walkthroughBody = stringResource(R.string.v214_walkthrough_notif_body),
        restoreWalkthroughBody = stringResource(
            R.string.v214_walkthrough_notif_restore_body,
        ),
        onDirectionChange = onDirectionChange,
        applyModeLabel = stringResource(R.string.v214_mode_turn_off),
        restoreModeLabel = stringResource(R.string.v214_mode_turn_on),
        restoreConfirmButtonLabel = { count ->
            String.format(if (count == 1) restoreButtonOne else restoreButtonOther, count)
        },
        restoreConfirmDialogTitle = { count ->
            String.format(if (count == 1) restoreTitleOne else restoreTitleOther, count)
        },
        restoreConfirmDialogBody = stringResource(R.string.v214_notif_restore_body),
        onUndoOne = onUndoOne,
        onDismissActionError = onDismissActionError,
        metricBadgeIcon = Icons.Rounded.Notifications,
        offendersTitle = stringResource(R.string.v2_offenders_notif_title),
        onShizukuDownload = onShizukuDownload,
        onShizukuStart = onShizukuStart,
        onShizukuAuthorize = onShizukuAuthorize,
        onShizukuManage = onShizukuManage,
        modifier = modifier,
    )
}
