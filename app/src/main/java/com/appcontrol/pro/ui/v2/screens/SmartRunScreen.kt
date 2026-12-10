package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.EmptyState
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.MintButton
import com.appcontrol.pro.ui.v2.components.SectionHeader
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.V2SecondaryButton
import com.appcontrol.pro.ui.v2.components.V2SwitchRow
import com.appcontrol.pro.ui.v2.components.rememberAnimatedInt
import com.appcontrol.pro.ui.v2.state.SmartRunHistoryItem
import com.appcontrol.pro.ui.v2.state.SmartRunInterval
import com.appcontrol.pro.ui.v2.state.SmartRunUiState
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.pressScale

/**
 * Automatic protection (v2.1.3 unified system).
 *
 * One schedule: automatic full scans every 7/14/30 days (default
 * 14; the interval lives in Settings → Automatic full scan),
 * targeted checks for installs, updates, downloads and permission
 * changes, and manual Smart Scan any time. This screen shows the
 * protection status + next full scan, the three protection
 * toggles (danger notifications, new-app checks, automatic
 * malware removal with its honest-detail text), Run scan now, and
 * the complete run history (manual, automatic, targeted and
 * auto-removal runs).
 */
@Suppress("UNUSED_PARAMETER") // legacy interval callbacks: unified scheduling removed them
@Composable
fun SmartRunScreen(
    state: SmartRunUiState,
    onBack: () -> Unit,
    onIntervalChange: (SmartRunInterval) -> Unit,
    onCustomTimeChange: (hour: Int, minute: Int) -> Unit,
    onNotifyOnDangerChange: (Boolean) -> Unit,
    onAutoRemovalChange: (Boolean) -> Unit,
    onScanOnNewAppChange: (Boolean) -> Unit,
    onRestorePackage: (String) -> Unit,
    onRunNow: () -> Unit,
    onStopScan: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    V2ScreenScaffold(
        modifier = modifier,
        title = stringResource(R.string.v2_smartrun_title),
        subtitle = stringResource(R.string.v2_smartrun_subtitle),
        onBack = onBack,
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = padding,
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
        ) {
            item(key = "status", contentType = "statusCard") {
                EntranceItem(index = 1) {
                    ProtectionStatusCard(
                        nextRunLabel = state.nextRunLabel,
                        scanning = state.scanning,
                        onRunNow = onRunNow,
                        onStopScan = onStopScan,
                    )
                }
            }

            item(key = "toggles", contentType = "togglesCard") {
                EntranceItem(index = 2) {
                    ProtectionTogglesCard(
                        state = state,
                        onNotifyOnDangerChange = onNotifyOnDangerChange,
                        onAutoRemovalChange = onAutoRemovalChange,
                        onScanOnNewAppChange = onScanOnNewAppChange,
                    )
                }
            }

            item(key = "how", contentType = "howCard") {
                EntranceItem(index = 3) {
                    HowProtectionWorksCard()
                }
            }

            item(key = "history-header", contentType = "historyHeader") {
                EntranceItem(index = 4, modifier = Modifier.animateItem()) {
                    SectionHeader(title = stringResource(R.string.v2_smartrun_history_title))
                }
            }

            if (state.history.isEmpty()) {
                item(key = "history-empty", contentType = "historyEmpty") {
                    EntranceItem(index = 5, modifier = Modifier.animateItem()) {
                        GlassCard(modifier = Modifier.fillMaxWidth()) {
                            EmptyState(
                                icon = Icons.Rounded.History,
                                title = stringResource(R.string.v2_smartrun_history_empty_title),
                                message = stringResource(R.string.v2_smartrun_history_empty_sub),
                            )
                        }
                    }
                }
            } else {
                items(state.history, key = { it.id }, contentType = { "historyCard" }) { item ->
                    HistoryCard(
                        item = item,
                        restoringPackage = state.restoringPackage,
                        onRestorePackage = onRestorePackage,
                        modifier = Modifier.animateItem(),
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Status: protection on + next full scan + Run scan now
// ---------------------------------------------------------------------------

@Composable
private fun ProtectionStatusCard(
    nextRunLabel: String?,
    scanning: Boolean,
    onRunNow: () -> Unit,
    onStopScan: () -> Unit = {},
) {
    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        tint = CardTints.smartRun().container,
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(CardTints.smartRun().icon.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = CardTints.smartRun().icon,
                        modifier = Modifier.size(22.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.v213_protection_on_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    nextRunLabel?.let { label ->
                        Text(
                            text = label,
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            // One primary action: Scan now, becoming Stop while
            // a scan runs (Jit, 19:06 IST).
            MintButton(
                text = stringResource(
                    if (scanning) {
                        R.string.v217_stop_scan
                    } else {
                        R.string.v2_smartrun_run_now
                    },
                ),
                onClick = if (scanning) onStopScan else onRunNow,
                icon = Icons.Rounded.PlayArrow,
                loading = false,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("smartrun_scan_button"),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Toggles: notify / scan new apps / automatic malware removal
// ---------------------------------------------------------------------------

@Composable
private fun ProtectionTogglesCard(
    state: SmartRunUiState,
    onNotifyOnDangerChange: (Boolean) -> Unit,
    onAutoRemovalChange: (Boolean) -> Unit,
    onScanOnNewAppChange: (Boolean) -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
            V2SwitchRow(
                title = stringResource(R.string.v2_smartrun_notify_title),
                subtitle = stringResource(R.string.v2_smartrun_notify_body),
                icon = Icons.Rounded.Notifications,
                checked = state.notifyOnDanger,
                onCheckedChange = onNotifyOnDangerChange,
            )
            V2SwitchRow(
                title = stringResource(R.string.v2_smartrun_newapp_title),
                subtitle = stringResource(R.string.v2_smartrun_newapp_body),
                icon = Icons.Rounded.Download,
                checked = state.scanOnNewApp,
                onCheckedChange = onScanOnNewAppChange,
            )
            HorizontalDivider(
                color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f),
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            )
            V2SwitchRow(
                title = stringResource(R.string.v2_autoremoval_title),
                subtitle = stringResource(R.string.v2_autoremoval_sub),
                icon = Icons.Rounded.WarningAmber,
                checked = state.autoRemoval,
                onCheckedChange = onAutoRemovalChange,
            )
            Text(
                text = stringResource(R.string.v2_autoremoval_honest),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 60.dp, end = 8.dp, bottom = 8.dp),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// How automatic protection works (unified schedule explanation)
// ---------------------------------------------------------------------------

@Composable
private fun HowProtectionWorksCard() {
    // Collapsed by default (v2.1.3 simplicity): the explanation is
    // one tap away, never a wall of text on open.
    var expanded by remember { mutableStateOf(false) }
    val interaction = remember { MutableInteractionSource() }
    val expandStateDescription = stringResource(
        if (expanded) R.string.v2_collapse else R.string.v2_expand,
    )
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    // 48 dp minimum touch target (v2.1.4): the bare
                    // text+icon row measured ~22 dp tall.
                    .heightIn(min = 48.dp)
                    .semantics { stateDescription = expandStateDescription }
                    .pressScale(scale = 0.99f, interactionSource = interaction)
                    .clickable(
                        interactionSource = interaction,
                        indication = null,
                        role = Role.Button,
                    ) { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.v213_protection_how_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    imageVector = if (expanded) {
                        Icons.Rounded.ExpandLess
                    } else {
                        Icons.Rounded.ExpandMore
                    },
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(22.dp),
                )
            }
            AnimatedVisibility(
                visible = expanded,
                enter = fadeIn() + expandVertically(),
                exit = fadeOut() + shrinkVertically(),
            ) {
                Column {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.v213_protection_how_body),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Run history
// ---------------------------------------------------------------------------

/** Run-type icon from the entry id prefix (full-/tgt-/rem-/fail-). */
private fun runIcon(id: String): ImageVector = when {
    id.startsWith("rem-") -> Icons.Rounded.WarningAmber
    id.startsWith("tgt-") -> Icons.Rounded.Search
    id.startsWith("fail-") -> Icons.Rounded.ErrorOutline
    else -> Icons.Rounded.Schedule
}

@Composable
private fun HistoryCard(
    item: SmartRunHistoryItem,
    restoringPackage: String?,
    onRestorePackage: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val isDark = LocalGlassTokens.current.isDark
    GlassCard(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = runIcon(item.id),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = item.timeLabel,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = item.summary,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                item.score?.let { score ->
                    Spacer(Modifier.width(12.dp))
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .background(ScoreColors.forScore(score).copy(alpha = 0.16f))
                            .padding(horizontal = 10.dp, vertical = 4.dp),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v214g_score_chip_fmt,
                                rememberAnimatedInt(score),
                            ),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                            color = ScoreColors.forScoreText(score, isDark),
                        )
                    }
                }
            }
            if (item.dangerCount > 0) {
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = ScoreColors.warningText(isDark),
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = pluralStringResource(
                            R.plurals.v2_danger_count,
                            item.dangerCount,
                            rememberAnimatedInt(item.dangerCount),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = ScoreColors.warningText(isDark),
                    )
                }
            }
            item.restorableApps.forEach { app ->
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = stringResource(
                            R.string.v2_autoremoval_disabled_fmt, app.label,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    if (restoringPackage == app.packageName) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                        )
                    } else {
                        V2SecondaryButton(
                            text = stringResource(R.string.v2_restore),
                            onClick = { onRestorePackage(app.packageName) },
                        )
                    }
                }
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210, heightDp = 1400)
@Composable
private fun SmartRunPreview() {
    AmarV2Theme {
        SmartRunScreen(
            state = SmartRunUiState(
                nextRunLabel = "Full scan every 14 days · Next: 22 Dec 2026",
                history = listOf(
                    SmartRunHistoryItem(
                        id = "full-1",
                        timeLabel = "8 Dec 2026, 09:00",
                        score = 88,
                        dangerCount = 1,
                        summary = "Manual full scan · 132 apps checked · 1 danger",
                    ),
                    SmartRunHistoryItem(
                        id = "rem-1-com.example.bad",
                        timeLabel = "8 Dec 2026, 09:01",
                        score = null,
                        dangerCount = 1,
                        summary = "Auto-Removal · Bad App · App disabled",
                        restorableApps = listOf(
                            com.appcontrol.pro.ui.v2.state.RestorableAppUi(
                                "com.example.bad", "Bad App",
                            ),
                        ),
                    ),
                ),
            ),
            onBack = {},
            onIntervalChange = {},
            onCustomTimeChange = { _, _ -> },
            onNotifyOnDangerChange = {},
            onAutoRemovalChange = {},
            onScanOnNewAppChange = {},
            onRestorePackage = {},
            onRunNow = {},
        )
    }
}
