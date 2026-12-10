package com.appcontrol.pro.ui.v2.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.state.DangerModePhase
import com.appcontrol.pro.ui.v2.state.DangerModeUiState
import com.appcontrol.pro.v2.engine.DangerModeCategory
import com.appcontrol.pro.v2.engine.DangerModeExemption
import com.appcontrol.pro.v2.engine.DangerModeItemStatus
import com.appcontrol.pro.v2.engine.DangerModeMalwareStatus
import com.appcontrol.pro.v2.engine.DangerModePlan
import com.appcontrol.pro.v2.engine.DangerModeReport
import com.appcontrol.pro.v2.engine.DangerModeRestoreReport
import com.appcontrol.pro.v2.engine.DangerModeSkipReason
import com.appcontrol.pro.v2.engine.DangerModeSkipSummary
import java.text.DateFormat
import java.util.Date

// ---------------------------------------------------------------------------
// Danger Mode UI (v2.1.4, Worker H): the emergency-lockdown section at
// the very bottom of the dashboard (all three designs × light/dark),
// plus its sheets — Shizuku guidance, exact-count confirmation, live
// progress, final report, restore report.
//
// Stable test tags (Worker C render-verifies these surfaces):
//   danger_mode_section, danger_mode_start_button,
//   danger_mode_restore_button, danger_mode_snapshot_line,
//   danger_mode_last_run_line, danger_mode_error,
//   danger_mode_guidance_sheet, danger_mode_guidance_connect_button,
//   danger_mode_confirm_sheet, danger_mode_confirm_counts,
//   danger_mode_confirm_malware_list, danger_mode_confirm_exemptions,
//   danger_mode_confirm_button, danger_mode_confirm_cancel_button,
//   danger_mode_progress_sheet, danger_mode_progress_bar,
//   danger_mode_progress_cancel_button,
//   danger_mode_report_sheet, danger_mode_report_counts,
//   danger_mode_report_malware_deleted, danger_mode_report_malware_contained,
//   danger_mode_report_restore_button, danger_mode_report_close_button,
//   danger_mode_restore_report_sheet, danger_mode_restore_report_close_button
//   Safe List (Worker J): safe_list_section, safe_list_summary,
//   safe_list_empty, safe_list_choose_button, safe_list_picker_sheet,
//   safe_list_search_field, safe_list_add_<package>,
//   safe_list_remove_<package>, danger_mode_confirm_safe_list,
//   danger_mode_confirm_safe_override_<package>,
//   danger_mode_report_safe_list (full list in SafeListUi.kt)
// ---------------------------------------------------------------------------

/**
 * Friendly app name for Danger Mode / Safe List surfaces
 * (v2.1.4 polish H-10): some system components report their
 * package name as their label (e.g.
 * com.google.android.federatedcompute) — never show a raw
 * package id to the user. Package-like labels collapse to
 * their last segment, camel-split and capitalized (mirrors
 * SmartScanEngine.displayLabel).
 */
internal fun friendlyAppLabel(label: String, packageName: String): String {
    val trimmed = label.trim()
    val packageLike = trimmed == packageName ||
        (trimmed.contains('.') && !trimmed.contains(' ') &&
            trimmed.all { it.isLowerCase() || it.isDigit() || it == '.' || it == '_' })
    if (!packageLike) return trimmed
    val last = packageName.substringAfterLast('.')
    val spaced = buildString {
        last.forEachIndexed { i, c ->
            if (i > 0 && c.isUpperCase()) append(' ')
            append(c)
        }
    }
    return spaced.replaceFirstChar { it.uppercase() }
}

/** Label-only form (progress line, restored-deleted list). */
internal fun friendlyAppLabel(label: String): String =
    friendlyAppLabel(label, label.trim())

// Worker L: the connecting treatment at Danger Mode entry is
// the shared ShizukuConnectionBar (real stage + percentage,
// fixed-height slot) — see the connection slot inside
// DangerModeSection. H's local timer-creep block was replaced
// so the percentage always reflects the real connection
// stage and never claims connection early.

/**
 * The bottom-of-dashboard Danger Mode section. Visually distinct
 * as an emergency action (error tint + lock icon) inside each
 * design's geometry; never a dead button — without Shizuku the
 * tap opens connect guidance.
 */
@Composable
internal fun DangerModeSection(
    state: DangerModeUiState,
    shizukuConnected: Boolean,
    onStart: () -> Unit,
    /**
     * Raw connection status (Worker L): drives the shared
     * connecting progress bar (real stage + percentage).
     * [shizukuConnected] stays the settled capability flag.
     */
    shizukuStatus: com.appcontrol.pro.privileged.ShizukuStatus =
        com.appcontrol.pro.privileged.ShizukuStatus.NotRunning,
    onRestore: () -> Unit,
    onViewReport: () -> Unit,
    onDismissError: () -> Unit,
    modifier: Modifier = Modifier,
    onSafeListChoose: () -> Unit = {},
    onSafeListRemove: (String) -> Unit = {},
    onSafeListDismissError: () -> Unit = {},
    onViewProgress: () -> Unit = {},
) {
    val shizukuConnecting =
        shizukuStatus is com.appcontrol.pro.privileged.ShizukuStatus.Connecting
    GlassCard(
        modifier = modifier
            .fillMaxWidth()
            .testTag("danger_mode_section"),
        strong = true,
        tint = MaterialTheme.colorScheme.errorContainer,
    ) {
        // v2.1.8 (Jit, 22:21 IST): moderately compact — the
        // card stays prominent (red tint, bold action) but no
        // longer oversized: padding 18→14dp, icon box 48→40dp,
        // connection slot 56→44dp, buttons 52→48dp.
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                        .background(MaterialTheme.colorScheme.error),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Lock,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onError,
                        modifier = Modifier.size(22.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.v214h_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = stringResource(R.string.v214h_subtitle),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.v214h_body),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            // Connection slot (Worker L): fixed height in
            // every state so the section never jumps as
            // Shizuku connects. Connecting/Connected show the
            // shared progress bar (real stage + percentage,
            // 100% only on a true Connected); settled
            // not-connected states show the needs-Shizuku
            // line centered in the same slot. No Danger Mode
            // run may start until Connected arrives.
            Spacer(Modifier.height(6.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
                    .then(
                        if (shizukuConnecting) {
                            Modifier.testTag("danger_mode_connecting")
                        } else {
                            Modifier
                        },
                    ),
                contentAlignment = Alignment.CenterStart,
            ) {
                if (shizukuConnecting ||
                    shizukuStatus is
                    com.appcontrol.pro.privileged.ShizukuStatus.Connected
                ) {
                    com.appcontrol.pro.ui.v2.components.ShizukuConnectionBar(
                        status = shizukuStatus,
                        onDownload = {},
                        onStart = {},
                        onAuthorize = {},
                        onManage = {},
                        height = 44.dp,
                    )
                } else if (!shizukuConnected) {
                    Text(
                        text = stringResource(R.string.v214h_needs_shizuku_line),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        // onErrorContainer on the errorContainer
                        // card tint: the designed AA pair (H-5).
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }
            if (state.snapshotAvailable) {
                Spacer(Modifier.height(10.dp))
                val snapshotDate = remember(state.snapshotCreatedMs) {
                    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                        .format(Date(state.snapshotCreatedMs))
                }
                Text(
                    text = stringResource(R.string.v214h_snapshot_saved_fmt, snapshotDate),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("danger_mode_snapshot_line"),
                )
            }
            val lastReport = state.report
            if (lastReport != null && !lastReport.blockedNoShizuku && !lastReport.snapshotFailed) {
                Spacer(Modifier.height(6.dp))
                val runDate = remember(lastReport.finishedMs) {
                    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                        .format(Date(lastReport.finishedMs))
                }
                Text(
                    text = stringResource(
                        R.string.v214h_last_run_fmt,
                        runDate,
                        lastReport.deletedMalware.size,
                        lastReport.doneCount(DangerModeCategory.PERMISSIONS),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("danger_mode_last_run_line"),
                )
            }
            if (state.error != null) {
                Spacer(Modifier.height(10.dp))
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("danger_mode_error"),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text(
                            text = state.error,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.weight(1f),
                        )
                        IconButton(onClick = onDismissError, modifier = Modifier.size(48.dp)) {
                            Icon(
                                Icons.Rounded.Close,
                                contentDescription = stringResource(R.string.v211_close),
                                tint = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                }
            }
            if (state.busy && state.sheetHidden) {
                // Background run card (Jit, 9 Dec 2026):
                // live % here; tap reopens the progress sheet.
                Spacer(Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.testTag("danger_mode_running_card"),
                ) {
                    Text(
                        text = stringResource(
                            R.string.v216_dm_running_card_fmt, state.percent,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        onClick = onViewProgress,
                        modifier = Modifier.testTag("danger_mode_view_progress_button"),
                    ) {
                        Text(text = stringResource(R.string.v216_dm_view_progress))
                    }
                }
                LinearProgressIndicator(
                    progress = { state.percent / 100f },
                    modifier = Modifier.fillMaxWidth().height(6.dp),
                )
                Spacer(Modifier.height(8.dp))
            }
            SafeListBlock(
                state = state.safeList,
                enabled = state.phase == DangerModePhase.IDLE,
                onChoose = onSafeListChoose,
                onRemove = onSafeListRemove,
                onDismissError = onSafeListDismissError,
            )
            Spacer(Modifier.height(10.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Button(
                    onClick = onStart,
                    enabled = !state.busy && !shizukuConnecting,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                    modifier = Modifier
                        .weight(1f)
                        // heightIn + wrapping text: at 320dp /
                        // font 1.3 the label wraps to two lines
                        // instead of ellipsizing (H-6).
                        .heightIn(min = 48.dp)
                        .testTag("danger_mode_start_button"),
                ) {
                    Icon(
                        Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.v214h_start_button),
                        fontWeight = FontWeight.Bold,
                        maxLines = 2,
                    )
                }
                if (state.snapshotAvailable) {
                    OutlinedButton(
                        onClick = onRestore,
                        enabled = !state.busy && !shizukuConnecting,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("danger_mode_restore_button"),
                    ) {
                        Icon(
                            Icons.Rounded.Restore,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.v214h_restore_button),
                            maxLines = 2,
                        )
                    }
                }
            }
            if (lastReport != null) {
                TextButton(
                    onClick = onViewReport,
                    modifier = Modifier
                        .align(Alignment.End)
                        .testTag("danger_mode_view_report_button"),
                ) {
                    Icon(
                        Icons.Rounded.History,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(text = stringResource(R.string.v214h_view_report))
                }
            }
        }
    }
}

/** All Danger Mode sheets, keyed off [DangerModeUiState.phase]. */
@Composable
internal fun DangerModeSheets(
    state: DangerModeUiState,
    onConfirm: () -> Unit,
    onCancelConfirmation: () -> Unit,
    onCancelRun: () -> Unit,
    onDismissReport: () -> Unit,
    onRestore: () -> Unit,
    onDismissRestoreReport: () -> Unit,
    onDismissGuidance: () -> Unit,
    onShizukuConnect: () -> Unit,
    onSafeListQueryChange: (String) -> Unit = {},
    onSafeListToggleSystemApps: () -> Unit = {},
    onSafeListAdd: (String) -> Unit = {},
    onSafeListRemove: (String) -> Unit = {},
    onSafeListDismissPicker: () -> Unit = {},
    onSafeListDismissError: () -> Unit = {},
    onSafeListRetryLoad: () -> Unit = {},
    onRunInBackground: () -> Unit = {},
) {
    if (state.safeList.pickerOpen) {
        SafeListPickerSheet(
            state = state.safeList,
            onQueryChange = onSafeListQueryChange,
            onToggleSystemApps = onSafeListToggleSystemApps,
            onAdd = onSafeListAdd,
            onRemove = onSafeListRemove,
            onDismiss = onSafeListDismissPicker,
            onDismissError = onSafeListDismissError,
            onRetryLoad = onSafeListRetryLoad,
        )
    }
    if (state.showShizukuGuidance) {
        DangerModeGuidanceSheet(
            onConnect = onShizukuConnect,
            onDismiss = onDismissGuidance,
        )
    }
    when (state.phase) {
        DangerModePhase.PREPARING -> if (!state.sheetHidden) {
            DangerModeProgressSheet(
                state = state,
                preparing = true,
                onCancel = onCancelRun,
                onRunInBackground = onRunInBackground,
            )
        }
        DangerModePhase.CONFIRMING -> state.plan?.let { plan ->
            DangerModeConfirmationSheet(
                plan = plan,
                malwareListStale = state.malwareListStale,
                onConfirm = onConfirm,
                onCancel = onCancelConfirmation,
            )
        }
        DangerModePhase.RUNNING, DangerModePhase.RESTORING -> if (!state.sheetHidden) {
            DangerModeProgressSheet(
                state = state,
                preparing = false,
                onCancel = onCancelRun,
                onRunInBackground = onRunInBackground,
            )
        }
        DangerModePhase.REPORT -> state.report?.let { report ->
            DangerModeReportSheet(
                report = report,
                snapshotAvailable = state.snapshotAvailable,
                onRestore = onRestore,
                onDismiss = onDismissReport,
            )
        }
        DangerModePhase.RESTORE_REPORT -> state.restoreReport?.let { report ->
            DangerModeRestoreReportSheet(
                report = report,
                onRestoreAgain = onRestore,
                onDismiss = onDismissRestoreReport,
            )
        }
        DangerModePhase.IDLE -> Unit
    }
}

@Composable
private fun DangerModeGuidanceSheet(
    onConnect: () -> Unit,
    onDismiss: () -> Unit,
) {
    DangerModeSheet(onDismiss = onDismiss, testTag = "danger_mode_guidance_sheet") {
        SheetHeader(
            icon = Icons.Rounded.Lock,
            title = stringResource(R.string.v214h_guidance_title),
            onDismiss = onDismiss,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = stringResource(R.string.v214h_guidance_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Spacer(Modifier.height(16.dp))
        Button(
            onClick = onConnect,
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp)
                .testTag("danger_mode_guidance_connect_button"),
        ) {
            Text(
                text = stringResource(R.string.v214h_guidance_connect),
                fontWeight = FontWeight.Bold,
            )
        }
        Spacer(Modifier.height(8.dp))
        TextButton(
            onClick = onDismiss,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = stringResource(R.string.v211_close))
        }
    }
}

@Composable
private fun DangerModeConfirmationSheet(
    plan: DangerModePlan,
    malwareListStale: Boolean,
    onConfirm: () -> Unit,
    onCancel: () -> Unit,
) {
    val counts = plan.counts
    DangerModeSheet(onDismiss = onCancel, testTag = "danger_mode_confirm_sheet") {
        SheetHeader(
            icon = Icons.Rounded.WarningAmber,
            title = stringResource(R.string.v214h_confirm_title),
            onDismiss = onCancel,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = stringResource(R.string.v214h_confirm_warning),
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.error,
        )
        if (malwareListStale) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.v214h_confirm_stale_malware),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(14.dp))
        Column(
            verticalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.testTag("danger_mode_confirm_counts"),
        ) {
            CountRow(
                stringResource(R.string.v214h_count_bg_data),
                counts.bgDataApps,
            )
            CountRow(
                stringResource(R.string.v214h_count_overlay),
                counts.overlayApps,
            )
            CountRow(
                stringResource(R.string.v214h_count_write_settings),
                counts.writeSettingsApps,
            )
            if (counts.installPackagesApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_install_packages),
                    counts.installPackagesApps,
                )
            }
            if (counts.deviceAdminApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_device_admin),
                    counts.deviceAdminApps,
                )
            }
            CountRow(
                stringResource(
                    R.string.v214h_count_permissions_fmt,
                    counts.permissionApps,
                ),
                counts.permissionRevocations,
            )
            CountRow(
                stringResource(R.string.v214h_count_app_links),
                counts.appLinksApps,
            )
            if (counts.usageAccessApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_usage_access),
                    counts.usageAccessApps,
                )
            }
            if (counts.notificationListenerApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_listener),
                    counts.notificationListenerApps,
                )
            }
            if (counts.accessibilityApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_accessibility),
                    counts.accessibilityApps,
                )
            }
            if (counts.vpnConsentApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_vpn),
                    counts.vpnConsentApps,
                )
            }
            if (counts.pipApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_pip),
                    counts.pipApps,
                )
            }
            if (counts.exactAlarmApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_exact_alarm),
                    counts.exactAlarmApps,
                )
            }
            if (counts.allFilesApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_all_files),
                    counts.allFilesApps,
                )
            }
            if (counts.mediaManagementApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_media),
                    counts.mediaManagementApps,
                )
            }
            if (counts.wifiControlApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_wifi),
                    counts.wifiControlApps,
                )
            }
            if (counts.appOpsTotal > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_appops),
                    counts.appOpsTotal,
                )
            }
            if (counts.premiumSmsApps > 0) {
                CountRow(
                    stringResource(R.string.v214h_count_premium_sms),
                    counts.premiumSmsApps,
                )
            }
            CountRow(
                stringResource(R.string.v214h_count_malware_delete),
                counts.malwareDeleteApps,
                danger = counts.malwareDeleteApps > 0,
            )
            CountRow(
                stringResource(R.string.v214h_count_malware_contain),
                counts.malwareContainApps,
                danger = counts.malwareContainApps > 0,
            )
        }
        val malwareApps = plan.apps.filter { it.malwareAction != null }
        if (malwareApps.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_confirm_malware_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            Column(
                verticalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.testTag("danger_mode_confirm_malware_list"),
            ) {
                malwareApps.forEach { appPlan ->
                    Text(
                        text = stringResource(
                            when (appPlan.malwareAction) {
                                com.appcontrol.pro.v2.engine.DangerModeMalwareAction.DELETE ->
                                    R.string.v214h_malware_will_delete_fmt
                                com.appcontrol.pro.v2.engine.DangerModeMalwareAction.CONTAIN ->
                                    R.string.v214h_malware_will_contain_fmt
                                else -> R.string.v214h_malware_notice_fmt
                            },
                            friendlyAppLabel(
                                appPlan.app.label,
                                appPlan.app.packageName,
                            ),
                            appPlan.malwareTitle ?: "",
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    if (appPlan.overriddenExemption ==
                        DangerModeExemption.USER_SAFE_LIST
                    ) {
                        Text(
                            text = stringResource(
                                if (appPlan.malwareAction ==
                                    com.appcontrol.pro.v2.engine
                                        .DangerModeMalwareAction.CONTAIN
                                ) {
                                    R.string.v214j_malware_override_contain_fmt
                                } else {
                                    R.string.v214j_malware_override_delete_fmt
                                },
                                friendlyAppLabel(
                                    appPlan.app.label,
                                    appPlan.app.packageName,
                                ),
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.error,
                            modifier = Modifier.testTag(
                                "danger_mode_confirm_safe_override_" +
                                    appPlan.app.packageName,
                            ),
                        )
                    }
                }
            }
        }
        if (plan.warnings.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Column(modifier = Modifier.testTag("danger_mode_confirm_warnings")) {
                Text(
                    text = stringResource(R.string.v214h_confirm_warnings_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.error,
                )
                Spacer(Modifier.height(6.dp))
                plan.warnings.forEach { warning ->
                    Text(
                        text = stringResource(
                            when (warning.kind) {
                                com.appcontrol.pro.v2.engine
                                    .DangerModeWarningKind.DEFAULT_SMS ->
                                    R.string.v214h_warn_default_sms_fmt
                                com.appcontrol.pro.v2.engine
                                    .DangerModeWarningKind.DEFAULT_DIALER ->
                                    R.string.v214h_warn_default_dialer_fmt
                                com.appcontrol.pro.v2.engine
                                    .DangerModeWarningKind.DEFAULT_LAUNCHER ->
                                    R.string.v214h_warn_default_launcher_fmt
                                com.appcontrol.pro.v2.engine
                                    .DangerModeWarningKind.KEYBOARD_IME ->
                                    R.string.v214h_warn_keyboard_fmt
                                com.appcontrol.pro.v2.engine
                                    .DangerModeWarningKind.ACCESSIBILITY_SERVICE ->
                                    R.string.v214h_warn_accessibility_fmt
                            },
                            friendlyAppLabel(warning.label, warning.packageName),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        Column(modifier = Modifier.testTag("danger_mode_confirm_exemptions")) {
            Text(
                text = stringResource(R.string.v214h_confirm_exempt_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            val googleCount = plan.exemptions.count {
                it.reason == DangerModeExemption.GOOGLE_PLAY_STORE
            }
            Text(
                text = stringResource(R.string.v214h_exempt_google_fmt, googleCount),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = stringResource(R.string.v214h_exempt_functional),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            val safeList = plan.safeListExemptions
            if (safeList.isNotEmpty()) {
                Column(modifier = Modifier.testTag("danger_mode_confirm_safe_list")) {
                    Text(
                        text = androidx.compose.ui.res.pluralStringResource(
                            R.plurals.v214j_confirm_safe,
                            safeList.size,
                            safeList.size,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    safeList.forEach { record ->
                        Text(
                            text = friendlyAppLabel(record.label, record.packageName),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
            Text(
                text = stringResource(
                    R.string.v214h_confirm_affected_fmt,
                    counts.affectedApps,
                    counts.totalApps,
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (plan.skipSummaries.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_confirm_skips_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            plan.skipSummaries.forEach { skip ->
                Text(
                    text = skipSummaryText(skip),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (counts.fixedPermissionsSkipped > 0) {
                Text(
                    text = stringResource(
                        R.string.v214h_fixed_permissions_fmt,
                        counts.fixedPermissionsSkipped,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        Text(
            text = stringResource(R.string.v214h_confirm_snapshot_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(18.dp))
        Button(
            onClick = onConfirm,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.error,
                contentColor = MaterialTheme.colorScheme.onError,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp)
                .testTag("danger_mode_confirm_button"),
        ) {
            Icon(
                Icons.Rounded.Lock,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = stringResource(R.string.v214h_confirm_button),
                fontWeight = FontWeight.Bold,
            )
        }
        Spacer(Modifier.height(8.dp))
        TextButton(
            onClick = onCancel,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("danger_mode_confirm_cancel_button"),
        ) {
            Text(text = stringResource(R.string.v214h_cancel_button))
        }
    }
}

@Composable
private fun DangerModeProgressSheet(
    state: DangerModeUiState,
    preparing: Boolean,
    onCancel: () -> Unit,
    onRunInBackground: () -> Unit = {},
) {
    // Dismissing the sheet never cancels (Jit, 9 Dec 2026):
    // the run continues in the background; only the explicit
    // Cancel button stops it.
    DangerModeSheet(
        onDismiss = onRunInBackground,
        testTag = "danger_mode_progress_sheet",
        dismissible = true,
    ) {
        SheetHeader(
            icon = Icons.Rounded.Lock,
            title = stringResource(
                if (state.phase == DangerModePhase.RESTORING) {
                    R.string.v214h_restoring_title
                } else {
                    R.string.v214h_running_title
                },
            ),
            onDismiss = onRunInBackground,
            showClose = true,
        )
        Spacer(Modifier.height(14.dp))
        if (preparing) {
            // Real pre-run progress: the fresh scan's counts
            // and current app (Jit, 9 Dec 2026) — never a
            // bare spinner when counts exist.
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "${state.percent}%",
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.testTag("danger_mode_percent"),
                )
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.v214h_preparing),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    if (state.prepareTotal > 0) {
                        Text(
                            text = stringResource(
                                R.string.v216_dm_prepare_fmt,
                                state.prepareChecked,
                                state.prepareTotal,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    state.prepareCurrentApp?.let { app ->
                        Text(
                            text = app,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            if (state.prepareTotal > 0) {
                LinearProgressIndicator(
                    progress = { state.percent / 100f },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .testTag("danger_mode_progress_bar"),
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .testTag("danger_mode_progress_bar"),
                )
            }
        } else {
            val progress = state.progress
            val fraction = if (progress != null && progress.total > 0) {
                progress.done.toFloat() / progress.total.toFloat()
            } else {
                0f
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "${state.percent}%",
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.testTag("danger_mode_percent"),
                )
                Spacer(Modifier.width(12.dp))
                LinearProgressIndicator(
                    progress = { fraction.coerceIn(0f, 1f) },
                    modifier = Modifier
                        .weight(1f)
                        .height(8.dp)
                        .testTag("danger_mode_progress_bar"),
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                text = if (progress != null) {
                    stringResource(
                        R.string.v214h_progress_fmt,
                        categoryLabel(progress.category),
                        progress.done,
                        progress.total,
                    )
                } else {
                    stringResource(R.string.v214h_preparing)
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            if (progress != null && progress.currentLabel.isNotBlank()) {
                Spacer(Modifier.height(6.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.testTag("danger_mode_current_app"),
                ) {
                    val currentPkg = state.results.lastOrNull()?.packageName
                    if (currentPkg != null) {
                        com.appcontrol.pro.ui.v2.components.AppIcon(
                            packageName = currentPkg,
                            appName = progress.currentLabel,
                            size = 20.dp,
                        )
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(
                        text = friendlyAppLabel(progress.currentLabel),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                    )
                }
            }
            // Streaming per-app results (Jit, 9 Dec 2026):
            // newest at the bottom, auto-scrolling.
            if (state.results.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                val listState = androidx.compose.foundation.lazy.rememberLazyListState()
                LaunchedEffect(state.results.size) {
                    listState.animateScrollToItem(state.results.lastIndex)
                }
                androidx.compose.foundation.lazy.LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 220.dp)
                        .testTag("danger_mode_results"),
                ) {
                    items(
                        state.results,
                        key = { "${it.packageName}|${it.categoryName}|${it.atMs}" },
                    ) { line ->
                        DangerModeResultRow(line)
                    }
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        if (state.resumed) {
            Text(
                text = stringResource(R.string.v216_dm_resumed_note),
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.testTag("danger_mode_resumed_note"),
            )
            Spacer(Modifier.height(6.dp))
        }
        Text(
            text = stringResource(R.string.v216_dm_background_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = stringResource(R.string.v216_dm_battery_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(12.dp))
        Button(
            onClick = onRunInBackground,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 50.dp)
                .testTag("danger_mode_background_button"),
        ) {
            Text(text = stringResource(R.string.v216_dm_run_background))
        }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(
            onClick = onCancel,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 50.dp)
                .testTag("danger_mode_progress_cancel_button"),
        ) {
            Text(
                text = stringResource(
                    if (state.phase == DangerModePhase.RESTORING) {
                        R.string.v214h_cancel_restore
                    } else {
                        R.string.v214h_cancel_lockdown
                    },
                ),
            )
        }
    }
}

@Composable
private fun DangerModeResultRow(
    line: com.appcontrol.pro.v2.platform.DangerModeResultLine,
) {
    val statusText = when (line.status) {
        com.appcontrol.pro.v2.engine.DangerModeItemStatus.DONE ->
            stringResource(R.string.v216_dm_result_done)
        com.appcontrol.pro.v2.engine.DangerModeItemStatus.SKIPPED ->
            stringResource(R.string.v216_dm_result_skipped)
        com.appcontrol.pro.v2.engine.DangerModeItemStatus.FAILED ->
            stringResource(R.string.v216_dm_result_failed)
        com.appcontrol.pro.v2.engine.DangerModeItemStatus.UNVERIFIED ->
            stringResource(R.string.v216_dm_result_unverified)
        com.appcontrol.pro.v2.engine.DangerModeItemStatus.NOT_ATTEMPTED ->
            stringResource(R.string.v216_dm_result_not_attempted)
    }
    val statusColor = when (line.status) {
        com.appcontrol.pro.v2.engine.DangerModeItemStatus.DONE ->
            MaterialTheme.colorScheme.primary
        com.appcontrol.pro.v2.engine.DangerModeItemStatus.FAILED ->
            MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp)
            .testTag("danger_mode_result_${line.packageName}_${line.categoryName}"),
    ) {
        com.appcontrol.pro.ui.v2.components.AppIcon(
            packageName = line.packageName,
            appName = line.label,
            size = 18.dp,
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = line.label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = statusText,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = statusColor,
        )
    }
}

@Composable
private fun DangerModeReportSheet(
    report: DangerModeReport,
    snapshotAvailable: Boolean,
    onRestore: () -> Unit,
    onDismiss: () -> Unit,
) {
    DangerModeSheet(onDismiss = onDismiss, testTag = "danger_mode_report_sheet") {
        SheetHeader(
            icon = Icons.Rounded.Shield,
            title = stringResource(R.string.v214h_report_title),
            onDismiss = onDismiss,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = stringResource(
                when {
                    report.snapshotFailed -> R.string.v214h_report_snapshot_failed
                    report.blockedNoShizuku -> R.string.v214h_report_blocked
                    report.cancelled -> R.string.v214h_report_cancelled
                    report.interrupted -> R.string.v214h_report_interrupted
                    report.isPartial -> R.string.v214h_report_partial
                    else -> R.string.v214h_report_done
                },
            ),
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Spacer(Modifier.height(14.dp))
        Column(
            verticalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.testTag("danger_mode_report_counts"),
        ) {
            ReportCountRow(
                stringResource(R.string.v214h_count_bg_data),
                report.doneCount(DangerModeCategory.BACKGROUND_DATA),
                report.counts.bgDataApps,
            )
            ReportCountRow(
                stringResource(R.string.v214h_count_overlay),
                report.doneCount(DangerModeCategory.OVERLAY),
                report.counts.overlayApps,
            )
            ReportCountRow(
                stringResource(R.string.v214h_count_write_settings),
                report.doneCount(DangerModeCategory.WRITE_SETTINGS),
                report.counts.writeSettingsApps,
            )
            ReportCountRow(
                stringResource(
                    R.string.v214h_count_permissions_fmt,
                    report.counts.permissionApps,
                ),
                report.doneCount(DangerModeCategory.PERMISSIONS),
                report.counts.permissionRevocations,
            )
            ReportCountRow(
                stringResource(R.string.v214h_count_app_links),
                report.doneCount(DangerModeCategory.APP_LINKS),
                report.counts.appLinksApps,
            )
            if (report.counts.usageAccessApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_usage_access),
                    report.doneCount(DangerModeCategory.USAGE_ACCESS),
                    report.counts.usageAccessApps,
                )
            }
            if (report.counts.notificationListenerApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_listener),
                    report.doneCount(DangerModeCategory.NOTIFICATION_LISTENER),
                    report.counts.notificationListenerApps,
                )
            }
            if (report.counts.accessibilityApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_accessibility),
                    report.doneCount(DangerModeCategory.ACCESSIBILITY),
                    report.counts.accessibilityApps,
                )
            }
            if (report.counts.vpnConsentApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_vpn),
                    report.doneCount(DangerModeCategory.VPN_CONSENT),
                    report.counts.vpnConsentApps,
                )
            }
            if (report.counts.pipApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_pip),
                    report.doneCount(DangerModeCategory.PICTURE_IN_PICTURE),
                    report.counts.pipApps,
                )
            }
            if (report.counts.exactAlarmApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_exact_alarm),
                    report.doneCount(DangerModeCategory.EXACT_ALARM),
                    report.counts.exactAlarmApps,
                )
            }
            if (report.counts.allFilesApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_all_files),
                    report.doneCount(DangerModeCategory.ALL_FILES_ACCESS),
                    report.counts.allFilesApps,
                )
            }
            if (report.counts.mediaManagementApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_media),
                    report.doneCount(DangerModeCategory.MEDIA_MANAGEMENT),
                    report.counts.mediaManagementApps,
                )
            }
            if (report.counts.wifiControlApps > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_wifi),
                    report.doneCount(DangerModeCategory.WIFI_CONTROL),
                    report.counts.wifiControlApps,
                )
            }
            if (report.counts.appOpsTotal > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_appops),
                    report.items.count {
                        it.status == DangerModeItemStatus.DONE &&
                            it.category in APP_OP_CATEGORIES
                    },
                    report.counts.appOpsTotal,
                )
            }
            ReportCountRow(
                stringResource(R.string.v214h_count_malware_delete),
                report.doneCount(DangerModeCategory.MALWARE_DELETE),
                report.counts.malwareDeleteApps,
            )
            ReportCountRow(
                stringResource(R.string.v214h_count_malware_contain),
                report.doneCount(DangerModeCategory.MALWARE_CONTAIN),
                report.counts.malwareContainApps,
            )
        }
        if (report.deletedMalware.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_report_deleted_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.error,
            )
            Spacer(Modifier.height(6.dp))
            Column(
                verticalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.testTag("danger_mode_report_malware_deleted"),
            ) {
                report.deletedMalware.forEach { outcome ->
                    val whenLabel = remember(outcome.atMs) {
                        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                            .format(Date(outcome.atMs))
                    }
                    Text(
                        text = stringResource(
                            R.string.v214h_report_deleted_fmt,
                            friendlyAppLabel(outcome.label, outcome.packageName),
                            outcome.detectionTitle ?: "",
                            whenLabel,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
        }
        if (report.containedMalware.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_report_contained_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            Column(
                verticalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.testTag("danger_mode_report_malware_contained"),
            ) {
                report.containedMalware.forEach { outcome ->
                    Text(
                        text = stringResource(
                            R.string.v214h_report_contained_fmt,
                            friendlyAppLabel(outcome.label, outcome.packageName),
                            outcome.detectionTitle ?: "",
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
        }
        val notices = report.malware.filter {
            it.status == DangerModeMalwareStatus.NOTICE_ONLY ||
                it.status == DangerModeMalwareStatus.FAILED
        }
        if (notices.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            notices.forEach { outcome ->
                Text(
                    text = stringResource(
                        R.string.v214h_report_notice_fmt,
                        friendlyAppLabel(outcome.label, outcome.packageName),
                        outcome.detail,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
        val failures = report.items.filter {
            it.status == DangerModeItemStatus.FAILED ||
                it.status == DangerModeItemStatus.UNVERIFIED
        }
        if (failures.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_report_failures_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            failures.take(30).forEach { item ->
                FailureLine(item)
            }
            if (failures.size > 30) {
                Text(
                    text = stringResource(R.string.v214h_report_more_fmt, failures.size - 30),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        Column(modifier = Modifier.testTag("danger_mode_report_skipped")) {
            Text(
                text = stringResource(R.string.v214h_confirm_skips_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            if (report.skipSummaries.isEmpty()) {
                Text(
                    text = stringResource(R.string.v214h_report_no_skips),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                report.skipSummaries.forEach { skip ->
                    Text(
                        text = skipSummaryText(skip),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        Text(
            text = stringResource(
                R.string.v214h_report_exempt_fmt,
                report.exemptions.count {
                    it.reason == DangerModeExemption.GOOGLE_PLAY_STORE
                },
            ),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.testTag("danger_mode_report_exemptions"),
        )
        val safeList = report.safeListExemptions
        if (safeList.isNotEmpty() || report.malware.any { it.wasSafeListed }) {
            Spacer(Modifier.height(6.dp))
            Column(modifier = Modifier.testTag("danger_mode_report_safe_list")) {
                if (safeList.isNotEmpty()) {
                    Text(
                        text = androidx.compose.ui.res.pluralStringResource(
                            R.plurals.v214j_report_safe,
                            safeList.size,
                            safeList.size,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    safeList.forEach { record ->
                        Text(
                            text = friendlyAppLabel(record.label, record.packageName),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                report.malware.filter { it.wasSafeListed }.forEach { outcome ->
                    Text(
                        text = stringResource(
                            R.string.v214j_report_safe_deleted_fmt,
                            friendlyAppLabel(outcome.label, outcome.packageName),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
        Text(
            text = stringResource(R.string.v214h_report_history_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(18.dp))
        if (snapshotAvailable && !report.blockedNoShizuku && !report.snapshotFailed) {
            Button(
                onClick = onRestore,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
                    .testTag("danger_mode_report_restore_button"),
            ) {
                Icon(
                    Icons.Rounded.Restore,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = stringResource(R.string.v214h_restore_button),
                    fontWeight = FontWeight.Bold,
                )
            }
            Spacer(Modifier.height(8.dp))
        }
        TextButton(
            onClick = onDismiss,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("danger_mode_report_close_button"),
        ) {
            Text(text = stringResource(R.string.v211_close))
        }
    }
}

@Composable
private fun DangerModeRestoreReportSheet(
    report: DangerModeRestoreReport,
    onRestoreAgain: () -> Unit,
    onDismiss: () -> Unit,
) {
    DangerModeSheet(onDismiss = onDismiss, testTag = "danger_mode_restore_report_sheet") {
        SheetHeader(
            icon = Icons.Rounded.Restore,
            title = stringResource(R.string.v214h_restore_report_title),
            onDismiss = onDismiss,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = stringResource(
                when {
                    report.blockedNoShizuku -> R.string.v214h_report_blocked
                    report.cancelled -> R.string.v214h_restore_cancelled
                    report.fullyRestored -> R.string.v214h_restore_done
                    else -> R.string.v214h_restore_partial
                },
            ),
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Spacer(Modifier.height(14.dp))
        // H-13: every restore count carries its denominator
        // (done / recorded for that category), exactly like
        // the lockdown report. A category whose items all
        // failed still shows (0 / N) instead of vanishing.
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            fun total(category: DangerModeCategory): Int =
                report.items.count { it.category == category }
            if (total(DangerModeCategory.PERMISSIONS) > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_restore_permissions),
                    report.doneCount(DangerModeCategory.PERMISSIONS),
                    total(DangerModeCategory.PERMISSIONS),
                )
            }
            if (total(DangerModeCategory.BACKGROUND_DATA) > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_bg_data),
                    report.doneCount(DangerModeCategory.BACKGROUND_DATA),
                    total(DangerModeCategory.BACKGROUND_DATA),
                )
            }
            if (total(DangerModeCategory.OVERLAY) > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_overlay),
                    report.doneCount(DangerModeCategory.OVERLAY),
                    total(DangerModeCategory.OVERLAY),
                )
            }
            if (total(DangerModeCategory.WRITE_SETTINGS) > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_write_settings),
                    report.doneCount(DangerModeCategory.WRITE_SETTINGS),
                    total(DangerModeCategory.WRITE_SETTINGS),
                )
            }
            if (total(DangerModeCategory.APP_LINKS) > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_app_links),
                    report.doneCount(DangerModeCategory.APP_LINKS),
                    total(DangerModeCategory.APP_LINKS),
                )
            }
            val appOpsTotal = report.items.count {
                it.category in APP_OP_CATEGORIES
            }
            if (appOpsTotal > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_appops),
                    report.items.count {
                        it.status == DangerModeItemStatus.DONE &&
                            it.category in APP_OP_CATEGORIES
                    },
                    appOpsTotal,
                )
            }
            if (total(DangerModeCategory.ACCESSIBILITY) > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_accessibility),
                    report.doneCount(DangerModeCategory.ACCESSIBILITY),
                    total(DangerModeCategory.ACCESSIBILITY),
                )
            }
            if (total(DangerModeCategory.NOTIFICATION_LISTENER) > 0) {
                ReportCountRow(
                    stringResource(R.string.v214h_count_listener),
                    report.doneCount(DangerModeCategory.NOTIFICATION_LISTENER),
                    total(DangerModeCategory.NOTIFICATION_LISTENER),
                )
            }
        }
        if (report.deletedApps.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_restore_deleted_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            report.deletedApps.forEach { label ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.DeleteForever,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = friendlyAppLabel(label),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
        }
        if (report.manualSteps.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_restore_manual_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            report.manualSteps.forEach { step ->
                Text(
                    text = stringResource(
                        R.string.v214h_restore_manual_fmt,
                        friendlyAppLabel(step.label, step.packageName),
                        skipReasonLabel(step.reason),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        val failures = report.items.filter {
            it.status == DangerModeItemStatus.FAILED ||
                it.status == DangerModeItemStatus.UNVERIFIED
        }
        if (failures.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.v214h_report_failures_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(6.dp))
            failures.take(30).forEach { item ->
                FailureLine(item)
            }
        }
        Spacer(Modifier.height(18.dp))
        if (!report.fullyRestored && !report.blockedNoShizuku) {
            Button(
                onClick = onRestoreAgain,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
                    .testTag("danger_mode_restore_again_button"),
            ) {
                Text(
                    text = stringResource(R.string.v214h_restore_again),
                    fontWeight = FontWeight.Bold,
                )
            }
            Spacer(Modifier.height(8.dp))
        }
        TextButton(
            onClick = onDismiss,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("danger_mode_restore_report_close_button"),
        ) {
            Text(text = stringResource(R.string.v211_close))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared sheet pieces + labels
// ---------------------------------------------------------------------------

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
private fun DangerModeSheet(
    onDismiss: () -> Unit,
    testTag: String,
    // H-3: a running lockdown/restore must not be cancellable
    // by an ambiguous X/scrim/back gesture that reads as
    // "close". Non-dismissible sheets ignore those gestures;
    // the explicit Cancel button is the only way to stop.
    dismissible: Boolean = true,
    content: @Composable () -> Unit,
) {
    val sheetState = androidx.compose.material3.rememberModalBottomSheetState(
        skipPartiallyExpanded = true,
    )
    androidx.compose.material3.ModalBottomSheet(
        onDismissRequest = if (dismissible) onDismiss else ({}),
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        scrimColor = MaterialTheme.colorScheme.scrim.copy(alpha = 0.36f),
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().sheetShape(),
        modifier = Modifier.testTag(testTag),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            content()
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun SheetHeader(
    icon: ImageVector,
    title: String,
    onDismiss: () -> Unit,
    showClose: Boolean = true,
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(48.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.errorContainer),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                // onErrorContainer on errorContainer: AA pair (H-5).
                tint = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.size(22.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
        if (showClose) IconButton(
            onClick = onDismiss,
            modifier = Modifier
                .size(48.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)),
        ) {
            Icon(
                imageVector = Icons.Rounded.Close,
                contentDescription = stringResource(R.string.v211_close),
                tint = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}

/**
 * One "could not be changed" line (H-10/H-12): friendly app
 * name, plain category, and the plain detail only when there
 * is one — never a trailing separator with empty detail.
 */
@Composable
private fun FailureLine(item: com.appcontrol.pro.v2.engine.DangerModeItemResult) {
    val name = friendlyAppLabel(item.label, item.packageName)
    val category = categoryLabel(item.category)
    Text(
        text = if (item.detail.isBlank()) {
            stringResource(R.string.v214h_report_failure_short_fmt, name, category)
        } else {
            stringResource(
                R.string.v214h_report_failure_fmt,
                name,
                category,
                item.detail,
            )
        },
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun CountRow(label: String, count: Int, danger: Boolean = false) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = count.toString(),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = if (danger) {
                MaterialTheme.colorScheme.error
            } else {
                MaterialTheme.colorScheme.onSurface
            },
        )
    }
}

@Composable
private fun ReportCountRow(label: String, done: Int, planned: Int) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = stringResource(R.string.v214h_report_count_fmt, done, planned),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = if (done < planned) {
                MaterialTheme.colorScheme.error
            } else {
                MaterialTheme.colorScheme.onSurface
            },
        )
    }
}

/** Categories executed through app-op writes (report aggregation). */
private val APP_OP_CATEGORIES: Set<DangerModeCategory> = setOf(
    DangerModeCategory.USAGE_ACCESS,
    DangerModeCategory.VPN_CONSENT,
    DangerModeCategory.PICTURE_IN_PICTURE,
    DangerModeCategory.EXACT_ALARM,
    DangerModeCategory.ALL_FILES_ACCESS,
    DangerModeCategory.MEDIA_MANAGEMENT,
    DangerModeCategory.WIFI_CONTROL,
    DangerModeCategory.APP_OPS,
)

@Composable
private fun categoryLabel(category: DangerModeCategory): String = stringResource(
    when (category) {
        DangerModeCategory.MALWARE_DELETE -> R.string.v214h_cat_malware_delete
        DangerModeCategory.MALWARE_CONTAIN -> R.string.v214h_cat_malware_contain
        DangerModeCategory.BACKGROUND_DATA -> R.string.v214h_count_bg_data
        DangerModeCategory.OVERLAY -> R.string.v214h_count_overlay
        DangerModeCategory.WRITE_SETTINGS -> R.string.v214h_count_write_settings
        DangerModeCategory.INSTALL_PACKAGES -> R.string.v214h_count_install_packages
        DangerModeCategory.DEVICE_ADMIN -> R.string.v214h_count_device_admin
        DangerModeCategory.PERMISSIONS -> R.string.v214h_cat_permissions
        DangerModeCategory.APP_LINKS -> R.string.v214h_count_app_links
        DangerModeCategory.USAGE_ACCESS -> R.string.v214h_count_usage_access
        DangerModeCategory.NOTIFICATION_LISTENER -> R.string.v214h_cat_listener
        DangerModeCategory.ACCESSIBILITY -> R.string.v214h_cat_accessibility
        DangerModeCategory.VPN_CONSENT -> R.string.v214h_count_vpn
        DangerModeCategory.PICTURE_IN_PICTURE -> R.string.v214h_count_pip
        DangerModeCategory.EXACT_ALARM -> R.string.v214h_count_exact_alarm
        DangerModeCategory.ALL_FILES_ACCESS -> R.string.v214h_count_all_files
        DangerModeCategory.MEDIA_MANAGEMENT -> R.string.v214h_count_media
        DangerModeCategory.WIFI_CONTROL -> R.string.v214h_count_wifi
        DangerModeCategory.APP_OPS -> R.string.v214h_count_appops
        DangerModeCategory.PREMIUM_SMS -> R.string.v214h_count_premium_sms
    },
)

@Composable
private fun skipReasonLabel(reason: DangerModeSkipReason): String = stringResource(
    when (reason) {
        DangerModeSkipReason.ALREADY_OFF -> R.string.v214h_skip_already_off
        DangerModeSkipReason.NOT_CHANGEABLE -> R.string.v214h_skip_not_changeable
        DangerModeSkipReason.NO_INTERNET -> R.string.v214h_skip_no_internet
        DangerModeSkipReason.PERSISTENT_APP -> R.string.v214h_skip_persistent
        DangerModeSkipReason.SYSTEM_UID -> R.string.v214h_skip_system_uid
        DangerModeSkipReason.MANUAL_TOGGLE_REQUIRED -> R.string.v214h_skip_manual
        DangerModeSkipReason.PROTECTED_CORE -> R.string.v214h_skip_protected_core
        DangerModeSkipReason.SIGNALS_UNAVAILABLE -> R.string.v214h_skip_signals
        DangerModeSkipReason.REQUIRED_TO_RUN -> R.string.v214h_skip_required
        DangerModeSkipReason.APP_DELETED -> R.string.v214h_skip_deleted
        DangerModeSkipReason.APP_NOT_INSTALLED -> R.string.v214h_skip_not_installed
        DangerModeSkipReason.MANUAL_REACTIVATION_REQUIRED ->
            R.string.v214h_skip_reactivation
        DangerModeSkipReason.VERSION_UNSUPPORTED ->
            R.string.v214h_skip_version_unsupported
    },
)

@Composable
private fun skipSummaryText(skip: DangerModeSkipSummary): String = stringResource(
    R.string.v214h_skip_summary_fmt,
    categoryLabel(skip.category),
    skip.appCount,
    skipReasonLabel(skip.reason),
)
