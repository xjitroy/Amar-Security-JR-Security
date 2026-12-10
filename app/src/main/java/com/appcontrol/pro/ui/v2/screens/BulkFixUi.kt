package com.appcontrol.pro.ui.v2.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.ThreatActionOptions
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.state.BulkFixPlan
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.FixAllItemOutcome
import com.appcontrol.pro.ui.v2.state.bulkFixPlan
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.v2.domain.DangerKind

/**
 * Bulk "Fix all" UI (v2.1.4, Jit 10:50): the Fix-all row,
 * the pre-run confirmation (exactly what will happen, counts
 * per action type, malware exclusion stated), live progress
 * with per-item results, and the finished summary. Shared by
 * the dashboard threats section and the full threats screen
 * so both speak identically.
 */

/** #15: fixed results-box height — the panel never grows. */
internal val FIX_ALL_RESULTS_HEIGHT = 176.dp

@Composable
internal fun FixAllRow(
    state: DashboardUiState,
    onFixAll: () -> Unit,
    onCancelFixAll: () -> Unit,
) {
    val progress = state.fixAllProgress
    val plan = remember(state.displayedDangers) {
        bulkFixPlan(state.displayedDangers)
    }
    if (progress == null) {
        if (plan.executable.size < 2) return
        Button(
            onClick = onFixAll,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .testTag("fix_all_button"),
        ) {
            Text(
                stringResource(
                    R.string.v214_fix_all_button_fmt,
                    plan.executable.size,
                ),
            )
        }
        return
    }
    if (progress.finished) return // summary dialog carries it
    GlassCard(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("fix_all_progress"),
    ) {
        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(
                        R.string.v214_fix_all_progress_fmt,
                        minOf(progress.done + 1, progress.total),
                        progress.total,
                        progress.currentAppName,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                TextButton(onClick = onCancelFixAll) {
                    Text(stringResource(R.string.v214_fix_all_stop))
                }
            }
            Spacer(Modifier.height(6.dp))
            LinearProgressIndicator(
                progress = {
                    if (progress.total == 0) {
                        0f
                    } else {
                        progress.done.toFloat() / progress.total.toFloat()
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )
            FixAllResultLines(
                results = progress.results,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
    }
}

/**
 * Per-item result lines (fixed / mitigated / skipped / failed).
 * #15: fixed-height box with internal scrolling — the panel
 * never grows or pushes the UI below it; the latest result
 * auto-scrolls into view and the Stop button stays put.
 */
@Composable
internal fun FixAllResultLines(
    results: List<com.appcontrol.pro.ui.v2.state.FixAllItemResult>,
    modifier: Modifier = Modifier,
) {
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    val listState = androidx.compose.foundation.lazy.rememberLazyListState()
    androidx.compose.runtime.LaunchedEffect(results.size) {
        if (results.isNotEmpty()) {
            listState.animateScrollToItem(results.lastIndex)
        }
    }
    androidx.compose.foundation.lazy.LazyColumn(
        state = listState,
        modifier = modifier
            .fillMaxWidth()
            .height(FIX_ALL_RESULTS_HEIGHT)
            .testTag("fix_all_results"),
    ) {
        items(results.size) { index ->
            val result = results[index]
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(vertical = 2.dp),
            ) {
                val (icon, tint) = when (result.outcome) {
                    FixAllItemOutcome.FIXED ->
                        Icons.Rounded.CheckCircle to ScoreColors.goodText(isDark)
                    FixAllItemOutcome.MITIGATED ->
                        Icons.Rounded.CheckCircle to ScoreColors.warningText(isDark)
                    FixAllItemOutcome.SKIPPED ->
                        Icons.Rounded.Info to
                            MaterialTheme.colorScheme.onSurfaceVariant
                    FixAllItemOutcome.FAILED ->
                        Icons.Rounded.ErrorOutline to
                            MaterialTheme.colorScheme.error
                }
                Icon(
                    icon,
                    contentDescription = null,
                    tint = tint,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = buildString {
                        append(result.appName)
                        append(" — ")
                        append(
                            when (result.outcome) {
                                FixAllItemOutcome.FIXED ->
                                    stringResource(R.string.v214_fix_all_fixed)
                                FixAllItemOutcome.MITIGATED ->
                                    stringResource(R.string.v214_fix_all_mitigated)
                                FixAllItemOutcome.SKIPPED ->
                                    stringResource(R.string.v214_fix_all_skipped)
                                FixAllItemOutcome.FAILED ->
                                    stringResource(R.string.v214_fix_all_failed)
                            },
                        )
                        if (result.reason.isNotBlank()) {
                            append(": ")
                            append(result.reason)
                        }
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

/**
 * Pre-run confirmation: exactly what will happen — counts
 * per action type for the executable fixes, and every
 * skipped group with its reason (malware excluded, stated).
 */
@Composable
internal fun FixAllConfirmDialog(
    plan: BulkFixPlan,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.v214_fix_all_confirm_title)) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    stringResource(
                        R.string.v214_fix_all_confirm_body_fmt,
                        plan.executable.size,
                        plan.totalListed,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(8.dp))
                for ((action, count) in plan.executableCounts.entries
                    .sortedByDescending { it.value }
                ) {
                    Text(
                        text = stringResource(
                            R.string.v214_fix_all_confirm_action_fmt,
                            bulkActionLabel(action),
                            count,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier
                            .padding(vertical = 2.dp)
                            .testTag("fix_all_confirm_action_${action.name}"),
                    )
                }
                if (plan.malwareExcluded.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(
                            R.string.v214_fix_all_confirm_malware_fmt,
                            plan.malwareExcluded.size,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.testTag("fix_all_confirm_malware"),
                    )
                }
                if (plan.needsSettings.isNotEmpty()) {
                    Text(
                        text = stringResource(
                            R.string.v214_fix_all_confirm_settings_fmt,
                            plan.needsSettings.size,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
                if (plan.needsConfirmation.isNotEmpty()) {
                    Text(
                        text = stringResource(
                            R.string.v214_fix_all_confirm_confirm_fmt,
                            plan.needsConfirmation.size,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
                if (plan.noAction.isNotEmpty()) {
                    Text(
                        text = stringResource(
                            R.string.v214_fix_all_confirm_noaction_fmt,
                            plan.noAction.size,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.v214_fix_all_safelist_note),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("fix_all_confirm_safelist"),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                modifier = Modifier.testTag("fix_all_confirm_run"),
            ) {
                Text(
                    stringResource(
                        R.string.v214_fix_all_confirm_run_fmt,
                        plan.executable.size,
                    ),
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.v2_cancel))
            }
        },
    )
}

/** Finished bulk summary: counts + every per-item result. */
@Composable
internal fun FixAllSummaryDialog(
    state: DashboardUiState,
    onDismiss: () -> Unit,
) {
    val progress = state.fixAllProgress ?: return
    if (!progress.finished) return
    val fixed = progress.results.count {
        it.outcome == FixAllItemOutcome.FIXED ||
            it.outcome == FixAllItemOutcome.MITIGATED
    }
    val skipped = progress.results.count {
        it.outcome == FixAllItemOutcome.SKIPPED
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.v214_fix_all_summary_title)) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    stringResource(
                        R.string.v214_fix_all_summary_fmt,
                        fixed,
                        skipped,
                        progress.failed,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(8.dp))
                FixAllResultLines(results = progress.results)
            }
        },
        confirmButton = {
            Button(
                onClick = onDismiss,
                modifier = Modifier.testTag("fix_all_summary_done"),
            ) {
                Text(stringResource(R.string.v214_fix_all_done))
            }
        },
    )
}

/** Generic direct-action label for confirmation counts. */
@Composable
private fun bulkActionLabel(action: DangerAction): String {
    val key = ThreatActionOptions.labelKeyFor(
        action = action,
        path = com.appcontrol.pro.ui.v2.ActionPath.DIRECT,
        kind = DangerKind.SENSITIVE_COMBO,
        settingsTarget = DangerSettingsTarget.APP_DETAILS,
    )
    val context = LocalContext.current
    val resId = remember(key) {
        context.resources.getIdentifier(key, "string", context.packageName)
    }
    return if (resId != 0) stringResource(resId) else action.name
}

/**
 * Dashboard cap footer (v2.1.4, Jit 10:50): truthful showing
 * count + the route to the full threats list. Column layout
 * so 320dp / font-scale 1.3 never squeezes the button label.
 */
@Composable
internal fun ViewAllThreatsRow(
    shown: Int,
    total: Int,
    onOpenAllThreats: () -> Unit,
) {
    GlassCard(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("threats_view_all"),
    ) {
        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            Text(
                text = stringResource(
                    R.string.v214_showing_count_fmt,
                    shown,
                    total,
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("threats_showing_count"),
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = onOpenAllThreats,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .testTag("threats_view_all_button"),
            ) {
                Text(
                    stringResource(
                        R.string.v214_view_all_threats_fmt,
                        total,
                    ),
                )
            }
        }
    }
}
