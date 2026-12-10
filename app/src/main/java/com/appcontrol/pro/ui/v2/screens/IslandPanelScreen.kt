package com.appcontrol.pro.ui.v2.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.v2.platform.IslandPanelUiState
import com.appcontrol.pro.v2.platform.LiveIsland
import com.appcontrol.pro.v2.platform.LiveIslandAction
import com.appcontrol.pro.v2.platform.PanelClassification
import com.appcontrol.pro.v2.vpnmode.countryFlagEmoji
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Live Monitoring Island expanded panel (v2.1.4 Worker K).
 *
 * [IslandPanelContent] is shared verbatim by the custom overlay
 * island and the in-app [IslandPanelScreen] (native/notification
 * tap target), so every surface offers identical information and
 * actions with identical confirmation rules (spec §6, §8).
 */

@Composable
fun IslandPanelScreen(
    onBack: () -> Unit,
    onViewDetails: (dangerId: String) -> Unit,
    onOpenMonitoring: () -> Unit,
) {
    val context = LocalContext.current
    val panel by LiveIsland.panel.collectAsState()
    V2ScreenScaffold(
        title = stringResource(R.string.v214_live_island_panel_title),
        onBack = onBack,
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .padding(horizontal = 16.dp)
                .verticalScroll(rememberScrollState()),
        ) {
            val current = panel
            if (current == null) {
                Text(
                    text = stringResource(R.string.v214_live_island_panel_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 24.dp),
                )
                OutlinedButton(onClick = onOpenMonitoring) {
                    Text(stringResource(R.string.v214_live_island_action_open_monitoring))
                }
            } else {
                IslandPanelContent(
                    panel = current,
                    showHeader = false,
                    onClose = onBack,
                    onAction = { LiveIsland.requestAction(context, it) },
                    onConfirm = { LiveIsland.confirmPendingAction(context) },
                    onCancelConfirm = { LiveIsland.cancelPendingAction() },
                    onViewDetails = {
                        current.data.dangerId?.let(onViewDetails) ?: onOpenMonitoring()
                    },
                    onOpenMonitoring = onOpenMonitoring,
                )
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
fun IslandPanelContent(
    panel: IslandPanelUiState,
    showHeader: Boolean,
    onClose: () -> Unit,
    onAction: (LiveIslandAction) -> Unit,
    onConfirm: () -> Unit,
    onCancelConfirm: () -> Unit,
    onViewDetails: () -> Unit,
    onOpenMonitoring: () -> Unit,
    modifier: Modifier = Modifier,
    /**
     * True on the custom island surface: confirmed-malicious
     * items offer no Allow there (extreme alarm; release
     * needs the explicit in-app confirmation — Jit,
     * 9 Dec 2026). The in-app panel keeps the full set.
     */
    islandSurface: Boolean = false,
) {
    val data = panel.data
    val danger = data.classification in setOf(
        PanelClassification.RISKY_BLOCKED,
        PanelClassification.RISKY_UNBLOCKED,
        PanelClassification.MALICIOUS,
        PanelClassification.BANKING_SUSPICIOUS,
        PanelClassification.INSTALL_DANGER,
        PanelClassification.INSTALL_MALICIOUS,
    )
    Column(modifier = modifier.testTag("live_island_panel")) {
        // Decision list position: more connections waiting.
        if (panel.remainingCount > 1) {
            Text(
                text = stringResource(
                    R.string.v215_panel_remaining_fmt, panel.remainingCount,
                ),
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier
                    .padding(bottom = 6.dp)
                    .testTag("island_panel_remaining"),
            )
        }
        if (showHeader) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(R.string.v214_live_island_panel_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = onClose, modifier = Modifier.testTag("island_panel_close")) {
                    Text(stringResource(R.string.v214_live_island_panel_close))
                }
            }
            Spacer(Modifier.height(4.dp))
        }

        // App + destination
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (data.packageName != null) {
                AppIcon(
                    packageName = data.packageName,
                    appName = data.appLabel ?: data.packageName,
                    size = 40.dp,
                )
                Spacer(Modifier.width(12.dp))
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = data.appLabel ?: stringResource(R.string.v214_live_island_unknown_app),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = if (data.installCheck) {
                        data.packageName.orEmpty()
                    } else {
                        data.host ?: data.ip
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        Spacer(Modifier.height(12.dp))

        // Country + classification pill (install checks have
        // no destination country — pill only).
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (!data.installCheck) {
                Text(
                    text = countryFlagEmoji(data.countryCode ?: ""),
                    style = MaterialTheme.typography.titleMedium,
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = countryName(data.countryCode),
                    style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.weight(1f),
                )
            } else {
                Spacer(Modifier.weight(1f))
            }
            ClassificationPill(data.classification)
        }
        Spacer(Modifier.height(12.dp))

        // Reason box
        val reasonBg = if (danger) {
            MaterialTheme.colorScheme.errorContainer
        } else {
            MaterialTheme.colorScheme.primaryContainer
        }
        val reasonFg = if (danger) {
            MaterialTheme.colorScheme.onErrorContainer
        } else {
            MaterialTheme.colorScheme.onPrimaryContainer
        }
        Surface(
            color = reasonBg,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                Text(
                    text = reasonText(data.classification),
                    style = MaterialTheme.typography.bodyMedium,
                    color = reasonFg,
                )
                if (panel.evidence.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(R.string.v214_live_island_panel_evidence_title),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = reasonFg,
                    )
                    panel.evidence.forEach { line ->
                        Text(
                            text = "• $line",
                            style = MaterialTheme.typography.bodySmall,
                            color = reasonFg,
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(12.dp))

        // Connection details (install checks: findings +
        // checked time instead of network rows).
        DetailRow(
            stringResource(R.string.v214_live_island_detail_status),
            statusText(data),
        )
        DetailRow(
            stringResource(R.string.v214_live_island_detail_action_taken),
            actionTakenText(data),
        )
        if (data.installCheck) {
            DetailRow(
                stringResource(R.string.v214_live_island_detail_findings),
                stringResource(
                    R.string.v214_live_island_detail_findings_fmt,
                    data.threatsFound.coerceAtLeast(1),
                ),
            )
            data.detectionTimeMs?.let { atMs ->
                DetailRow(
                    stringResource(R.string.v214_live_island_detail_checked),
                    formatTime(atMs),
                )
            }
        } else {
            DetailRow(stringResource(R.string.v214_live_island_detail_ip), data.ip)
            if (data.host != null) {
                DetailRow(stringResource(R.string.v214_live_island_detail_domain), data.host)
            }
            DetailRow(stringResource(R.string.v214_live_island_detail_protocol), data.protocol)
            DetailRow(
                stringResource(R.string.v214_live_island_detail_data),
                stringResource(
                    R.string.v214_live_island_detail_data_fmt,
                    formatBytes(data.txBytes),
                    formatBytes(data.rxBytes),
                ),
            )
            data.detectionTimeMs?.let { atMs ->
                DetailRow(
                    stringResource(R.string.v214_live_island_detail_detected),
                    formatTime(atMs),
                )
            }
            if (data.firstSeenMs > 0L) {
                DetailRow(
                    stringResource(R.string.v214_live_island_detail_first_seen),
                    formatTime(data.firstSeenMs),
                )
            }
            if (data.lastSeenMs > 0L) {
                DetailRow(
                    stringResource(R.string.v214_live_island_detail_last_seen),
                    formatTime(data.lastSeenMs),
                )
            }
        }

        Spacer(Modifier.height(16.dp))
        HorizontalDivider()
        Spacer(Modifier.height(12.dp))

        // Actions / confirmation
        val pending = panel.pendingConfirm
        if (pending != null) {
            ConfirmationBox(
                action = pending,
                malicious = data.actions.firstOrNull { it.action == pending }
                    ?.maliciousConfirmation == true,
                busy = panel.busy,
                onConfirm = onConfirm,
                onCancel = onCancelConfirm,
            )
        } else {
            ActionButtons(
                panel = panel,
                islandSurface = islandSurface,
                onAction = onAction,
                onViewDetails = onViewDetails,
                onOpenMonitoring = onOpenMonitoring,
            )
        }
    }
}

@Composable
private fun ClassificationPill(classification: PanelClassification) {
    val danger = classification in setOf(
        PanelClassification.RISKY_BLOCKED,
        PanelClassification.RISKY_UNBLOCKED,
        PanelClassification.MALICIOUS,
        PanelClassification.BANKING_SUSPICIOUS,
        PanelClassification.INSTALL_DANGER,
        PanelClassification.INSTALL_MALICIOUS,
    )
    val bg = when {
        danger -> MaterialTheme.colorScheme.error
        classification == PanelClassification.FLAGGED_COUNTRY ->
            MaterialTheme.colorScheme.tertiary
        else -> Color(0xFF2E7D32)
    }
    Surface(color = bg, shape = RoundedCornerShape(50)) {
        Text(
            text = classificationLabel(classification),
            style = MaterialTheme.typography.labelMedium,
            color = Color.White,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

@Composable
private fun ActionButtons(
    panel: IslandPanelUiState,
    islandSurface: Boolean,
    onAction: (LiveIslandAction) -> Unit,
    onViewDetails: () -> Unit,
    onOpenMonitoring: () -> Unit,
) {
    // Island surface: confirmed-malicious never offers Allow
    // (release needs the in-app explicit confirmation).
    val actions = if (islandSurface &&
        panel.data.classification == PanelClassification.MALICIOUS
    ) {
        panel.data.actions.filter {
            it.action != LiveIslandAction.ALLOW_ONCE &&
                it.action != LiveIslandAction.ALLOW_ALWAYS &&
                it.action != LiveIslandAction.ALLOW_ADDRESS
        }
    } else {
        panel.data.actions
    }
    val primary = actions.filter {
        it.action in setOf(
            LiveIslandAction.ALLOW_ONCE,
            LiveIslandAction.ALLOW_ALWAYS,
            LiveIslandAction.KEEP_BLOCKED,
            LiveIslandAction.BLOCK,
            LiveIslandAction.ALLOW_ADDRESS,
        )
    }
    if (panel.busy) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            modifier = Modifier.fillMaxWidth(),
        ) {
            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
            Spacer(Modifier.width(8.dp))
            Text(
                text = stringResource(R.string.v214_live_island_panel_working),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        Spacer(Modifier.height(8.dp))
    }
    // Light haptic on decisions (Jit, 9 Dec 2026); the
    // platform haptic respects system settings.
    val haptics = androidx.compose.ui.platform.LocalHapticFeedback.current
    primary.chunked(3).forEach { rowActions ->
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            rowActions.forEach { spec ->
                val isBlock = spec.action == LiveIslandAction.BLOCK ||
                    spec.action == LiveIslandAction.KEEP_BLOCKED
                if (isBlock) {
                    Button(
                        onClick = {
                            haptics.performHapticFeedback(
                                androidx.compose.ui.hapticfeedback.HapticFeedbackType.LongPress,
                            )
                            onAction(spec.action)
                        },
                        enabled = !panel.busy,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("island_panel_action_${spec.action.name.lowercase()}"),
                    ) { Text(actionLabel(spec.action), maxLines = 1) }
                } else {
                    OutlinedButton(
                        onClick = {
                            haptics.performHapticFeedback(
                                androidx.compose.ui.hapticfeedback.HapticFeedbackType.LongPress,
                            )
                            onAction(spec.action)
                        },
                        enabled = !panel.busy,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("island_panel_action_${spec.action.name.lowercase()}"),
                    ) { Text(actionLabel(spec.action), maxLines = 1) }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        if (actions.any { it.action == LiveIslandAction.VIEW_DETAILS }) {
            TextButton(
                onClick = onViewDetails,
                modifier = Modifier.testTag("island_panel_action_view_details"),
            ) { Text(stringResource(R.string.v214_live_island_action_view_details)) }
        }
        TextButton(
            onClick = onOpenMonitoring,
            modifier = Modifier.testTag("island_panel_action_open_monitoring"),
        ) { Text(stringResource(R.string.v214_live_island_action_open_monitoring)) }
    }
}

@Composable
private fun ConfirmationBox(
    action: LiveIslandAction,
    malicious: Boolean,
    busy: Boolean,
    onConfirm: () -> Unit,
    onCancel: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.errorContainer,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("island_panel_confirm_box"),
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = stringResource(
                    when {
                        malicious -> R.string.v214_live_island_confirm_malicious_title
                        action == LiveIslandAction.ALLOW_ALWAYS ->
                            R.string.v214_live_island_confirm_always_title
                        else -> R.string.v214_live_island_confirm_allow_title
                    },
                ),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = stringResource(
                    when {
                        malicious -> R.string.v214_live_island_confirm_malicious_body
                        action == LiveIslandAction.ALLOW_ALWAYS ->
                            R.string.v214_live_island_confirm_always_body
                        else -> R.string.v214_live_island_confirm_allow_body
                    },
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onConfirm,
                    enabled = !busy,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("island_panel_confirm"),
                ) { Text(stringResource(R.string.v214_live_island_confirm_yes)) }
                OutlinedButton(
                    onClick = onCancel,
                    enabled = !busy,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("island_panel_cancel"),
                ) { Text(stringResource(R.string.v214_live_island_confirm_no)) }
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(120.dp),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun classificationLabel(classification: PanelClassification): String =
    stringResource(
        when (classification) {
            PanelClassification.SAFE -> R.string.v214_live_island_class_safe
            PanelClassification.ALLOWED_BY_YOU -> R.string.v214_live_island_class_allowed_by_you
            PanelClassification.BLOCKED_BY_YOU -> R.string.v214_live_island_class_blocked_by_you
            PanelClassification.RISKY_BLOCKED -> R.string.v214_live_island_class_risky_blocked
            PanelClassification.RISKY_UNBLOCKED -> R.string.v214_live_island_class_risky_unblocked
            PanelClassification.MALICIOUS -> R.string.v214_live_island_class_malicious
            PanelClassification.FLAGGED_COUNTRY -> R.string.v214_live_island_class_flagged
            PanelClassification.BANKING_SUSPICIOUS -> R.string.v214_live_island_class_banking
            PanelClassification.INSTALL_DANGER -> R.string.v214_live_island_class_install_danger
            PanelClassification.INSTALL_MALICIOUS -> R.string.v214_live_island_class_install_malicious
        },
    )

@Composable
private fun reasonText(classification: PanelClassification): String =
    stringResource(
        when (classification) {
            PanelClassification.SAFE -> R.string.v214_live_island_reason_safe
            PanelClassification.ALLOWED_BY_YOU -> R.string.v214_live_island_reason_allowed_by_you
            PanelClassification.BLOCKED_BY_YOU -> R.string.v214_live_island_reason_blocked_by_you
            PanelClassification.RISKY_BLOCKED -> R.string.v214_live_island_reason_risky_blocked
            PanelClassification.RISKY_UNBLOCKED -> R.string.v214_live_island_reason_risky_unblocked
            PanelClassification.MALICIOUS -> R.string.v214_live_island_reason_malicious
            PanelClassification.FLAGGED_COUNTRY -> R.string.v214_live_island_reason_flagged
            PanelClassification.BANKING_SUSPICIOUS -> R.string.v214_live_island_reason_banking
            PanelClassification.INSTALL_DANGER -> R.string.v214_live_island_reason_install_danger
            PanelClassification.INSTALL_MALICIOUS -> R.string.v214_live_island_reason_install_malicious
        },
    )

@Composable
private fun statusText(data: com.appcontrol.pro.v2.platform.IslandPanelData): String =
    stringResource(
        when {
            data.classification == PanelClassification.INSTALL_MALICIOUS ->
                R.string.v214_live_island_status_malicious
            data.classification == PanelClassification.INSTALL_DANGER ->
                R.string.v214_live_island_danger_title
            data.blocked -> R.string.v214_live_island_detail_status_blocked
            data.classification == PanelClassification.ALLOWED_BY_YOU ->
                R.string.v214_live_island_detail_status_allowed
            else -> R.string.v214_live_island_detail_status_monitoring
        },
    )

@Composable
private fun actionTakenText(data: com.appcontrol.pro.v2.platform.IslandPanelData): String =
    stringResource(
        when (data.classification) {
            PanelClassification.INSTALL_DANGER,
            PanelClassification.INSTALL_MALICIOUS,
            -> R.string.v214_live_island_detail_action_install_alerted
            PanelClassification.RISKY_BLOCKED, PanelClassification.MALICIOUS ->
                R.string.v214_live_island_detail_action_blocked_amar
            PanelClassification.BLOCKED_BY_YOU ->
                R.string.v214_live_island_detail_action_blocked_you
            PanelClassification.ALLOWED_BY_YOU ->
                R.string.v214_live_island_detail_action_allowed_you
            else -> R.string.v214_live_island_detail_action_none
        },
    )

@Composable
private fun actionLabel(action: LiveIslandAction): String = stringResource(
    when (action) {
        LiveIslandAction.ALLOW_ONCE -> R.string.v214_live_island_action_allow_once
        LiveIslandAction.ALLOW_ALWAYS -> R.string.v214_live_island_action_always_allow
        LiveIslandAction.KEEP_BLOCKED -> R.string.v214_live_island_action_keep_blocked
        LiveIslandAction.BLOCK -> R.string.v214_live_island_action_block
        LiveIslandAction.ALLOW_ADDRESS -> R.string.v214_live_island_action_allow_address
        LiveIslandAction.VIEW_DETAILS -> R.string.v214_live_island_action_view_details
        LiveIslandAction.VIEW_THREATS -> R.string.v215_action_view_threats
    },
)

private fun countryName(code: String?): String {
    val cc = code?.uppercase()?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }
        ?: return "—"
    return Locale("", cc).getDisplayCountry(Locale.getDefault()).ifBlank { cc }
}

private fun formatTime(atMs: Long): String =
    SimpleDateFormat("dd MMM, HH:mm", Locale.getDefault()).format(Date(atMs))

private fun formatBytes(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L ->
        String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
    else -> String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
}
