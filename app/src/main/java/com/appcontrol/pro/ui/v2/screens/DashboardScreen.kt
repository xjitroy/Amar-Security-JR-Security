package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.DocumentScanner
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.SwapVert
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ripple
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import com.appcontrol.pro.v2.domain.DangerKind
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.components.DesignToolOrb
import com.appcontrol.pro.ui.v2.components.AnimatedSuccessCheck
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassBackdrop
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.MintButton
import com.appcontrol.pro.ui.v2.components.V2SecondaryButton
import com.appcontrol.pro.ui.v2.components.V2ConfirmDialog
import com.appcontrol.pro.ui.v2.components.applyingPulse
import com.appcontrol.pro.ui.v2.components.rememberAnimatedInt
import com.appcontrol.pro.ui.v2.components.DesignAdvancedCard
import com.appcontrol.pro.ui.v2.components.DesignDbLine
import com.appcontrol.pro.ui.v2.components.DesignIconButton
import com.appcontrol.pro.ui.v2.components.DesignScoreRing
import com.appcontrol.pro.ui.v2.components.DesignSectionHeader
import com.appcontrol.pro.ui.v2.components.DesignSummaryCard
import com.appcontrol.pro.ui.v2.components.DesignToolCell
import com.appcontrol.pro.ui.v2.components.NotificationAccessBanner
import com.appcontrol.pro.ui.v2.components.NotificationPermissionCard
import com.appcontrol.pro.ui.v2.components.ScoreRing
import com.appcontrol.pro.ui.v2.components.SeverityChip
import com.appcontrol.pro.ui.v2.components.ShizukuButton
import com.appcontrol.pro.ui.v2.components.StateChip
import com.appcontrol.pro.ui.v2.components.V2AppRow
import com.appcontrol.pro.ui.v2.components.UsageAccessBanner
import com.appcontrol.pro.ui.v2.components.dnsDisplayName
import com.appcontrol.pro.ui.v2.PlainThreatLanguage
import com.appcontrol.pro.ui.v2.ThreatActionOption
import com.appcontrol.pro.ui.v2.ThreatActionOptions
import com.appcontrol.pro.ui.v2.ThreatCardState
import com.appcontrol.pro.ui.v2.ThreatPriority
import com.appcontrol.pro.ui.v2.threatCardState
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.ScanPhase
import com.appcontrol.pro.ui.v2.state.Severity
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.LocalDesignTokens
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.TileTint
import com.appcontrol.pro.ui.v2.theme.motionSpringOffset
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.innerGeometry
import com.appcontrol.pro.v2.engine.ThreatCategory
import kotlinx.coroutines.launch

/**
 * The v2 dashboard — the whole app in one scroll, styled after Jit's
 * 7 Dec 2026 mockups.
 *
 * Brand header (emblem + Amar Security + round Shizuku button), "SMART
 * SECURITY" caption, the mint score ring with last-scan/progress line and a
 * full-width Smart Scan pill, then the 2-column tinted control grid
 * (Notification Control, Background Apps, Mobile Data, Network Tracking,
 * Private DNS, Smart Run). Smart Scan danger results render below the grid,
 * grouped by severity (dangers only). DNS now opens its own screen via
 * [onOpenDns]; Shizuku and usage-access banners appear above the ring.
 */
/**
 * The Amar Security dashboard (Halo design; v2.1.7 single
 * design per Jit, 9 Dec 2026): status header with score ring
 * and one Scan/Stop button, actionable threats, simple
 * protection rows, trusted-apps summary, Danger Mode at the
 * bottom. Advanced detail lives on inner screens.
 */
@Composable
fun DashboardScreen(
    state: DashboardUiState,
    /** Re-read live-merged dangers into Threats (Jit, 9 Dec 2026). */
    onRefreshFindings: () -> Unit = {},
    onSmartScan: () -> Unit,
    onCancelScan: () -> Unit = {},
    /** v2.1.7: stop a running single-app/file check. */
    onStopTargetedCheck: () -> Unit = {},
    onDangerAction: (DangerFinding, DangerAction) -> Unit,
    onDangerTap: (DangerFinding) -> Unit,
    onIgnoreDangerApp: () -> Unit,
    onDismissDangerDetail: () -> Unit,
    onOpenNotifications: () -> Unit,
    onOpenBattery: () -> Unit,
    onOpenData: () -> Unit,
    onOpenTracking: () -> Unit,
    onOpenDns: () -> Unit,
    onOpenSmartRun: () -> Unit,
    onOpenPermanentDelete: () -> Unit,
    onOpenThreatHistory: () -> Unit,
    onMarkNonThreat: (DangerFinding) -> Unit,
    /** v2.1.4: dismisses the optimistic-action failure line. */
    onDismissDashboardActionError: () -> Unit = {},
    /** v2.1.4 bulk "Fix all": run / stop the bulk fix runner. */
    onFixAll: () -> Unit = {},
    onCancelFixAll: () -> Unit = {},
    onFixAllConfirm: () -> Unit = {},
    onFixAllDismissConfirm: () -> Unit = {},
    onDismissFixAllSummary: () -> Unit = {},
    onOpenAllThreats: () -> Unit = {},
    /** v2.1.7: opens the dedicated Trusted Apps list. */
    onOpenTrustedApps: () -> Unit = {},
    onOpenGlobalVpn: () -> Unit,
    onOpenSettings: () -> Unit,
    onGrantUsageAccess: () -> Unit,
    onGrantNotificationAccess: () -> Unit,
    onEnableNotifications: () -> Unit = {},
    onOpenNotificationSettings: () -> Unit = {},
    notificationCanRequest: Boolean = false,
    onShizukuDownload: () -> Unit,
    onShizukuStart: () -> Unit,
    onShizukuAuthorize: () -> Unit,
    onShizukuManage: () -> Unit,
    /** v2.1.4 Danger Mode (bottom section + sheets). */
    onDangerModeStart: () -> Unit = {},
    onDangerModeConfirm: () -> Unit = {},
    onDangerModeCancelConfirmation: () -> Unit = {},
    onDangerModeCancelRun: () -> Unit = {},
    onDangerModeRunInBackground: () -> Unit = {},
    onDangerModeViewProgress: () -> Unit = {},
    onDangerModeRestore: () -> Unit = {},
    onDangerModeDismissReport: () -> Unit = {},
    onDangerModeDismissRestoreReport: () -> Unit = {},
    onDangerModeDismissGuidance: () -> Unit = {},
    onDangerModeDismissError: () -> Unit = {},
    onDangerModeViewReport: () -> Unit = {},
    onSafeListChoose: () -> Unit = {},
    onSafeListAdd: (String) -> Unit = {},
    onSafeListRemove: (String) -> Unit = {},
    onSafeListQueryChange: (String) -> Unit = {},
    onSafeListToggleSystemApps: () -> Unit = {},
    onSafeListDismissPicker: () -> Unit = {},
    onSafeListDismissError: () -> Unit = {},
    modifier: Modifier = Modifier,
    /** #12: island shield tap — scroll Threats into view. */
    threatsRequestToken: Int = 0,
) {
    // Entering the dashboard re-reads live-merged dangers
    // (flagged reviews) so Threats is never stale (Jit,
    // 9 Dec 2026).
    LaunchedEffect(Unit) { onRefreshFindings() }
    ModernDashboard(
        state = state,
        threatsRequestToken = threatsRequestToken,
        onRefreshFindings = onRefreshFindings,
        onSmartScan = onSmartScan,
        onCancelScan = onCancelScan,
        onStopTargetedCheck = onStopTargetedCheck,
        onDangerAction = onDangerAction,
        onDangerTap = onDangerTap,
        onIgnoreDangerApp = onIgnoreDangerApp,
        onDismissDangerDetail = onDismissDangerDetail,
        onOpenNotifications = onOpenNotifications,
        onOpenBattery = onOpenBattery,
        onOpenData = onOpenData,
        onOpenTracking = onOpenTracking,
        onOpenDns = onOpenDns,
        onOpenSmartRun = onOpenSmartRun,
        onOpenPermanentDelete = onOpenPermanentDelete,
        onOpenThreatHistory = onOpenThreatHistory,
        onMarkNonThreat = onMarkNonThreat,
        onDismissDashboardActionError = onDismissDashboardActionError,
        onFixAll = onFixAll,
        onCancelFixAll = onCancelFixAll,
        onFixAllConfirm = onFixAllConfirm,
        onFixAllDismissConfirm = onFixAllDismissConfirm,
        onDismissFixAllSummary = onDismissFixAllSummary,
        onOpenAllThreats = onOpenAllThreats,
        onOpenTrustedApps = onOpenTrustedApps,
        onOpenGlobalVpn = onOpenGlobalVpn,
        onOpenSettings = onOpenSettings,
        onGrantUsageAccess = onGrantUsageAccess,
        onGrantNotificationAccess = onGrantNotificationAccess,
        onEnableNotifications = onEnableNotifications,
        onOpenNotificationSettings = onOpenNotificationSettings,
        notificationCanRequest = notificationCanRequest,
        onShizukuDownload = onShizukuDownload,
        onShizukuStart = onShizukuStart,
        onShizukuAuthorize = onShizukuAuthorize,
        onShizukuManage = onShizukuManage,
        onDangerModeStart = onDangerModeStart,
        onDangerModeConfirm = onDangerModeConfirm,
        onDangerModeCancelConfirmation = onDangerModeCancelConfirmation,
        onDangerModeCancelRun = onDangerModeCancelRun,
        onDangerModeRestore = onDangerModeRestore,
        onDangerModeDismissReport = onDangerModeDismissReport,
        onDangerModeDismissRestoreReport = onDangerModeDismissRestoreReport,
        onDangerModeDismissGuidance = onDangerModeDismissGuidance,
        onDangerModeDismissError = onDangerModeDismissError,
        onDangerModeViewReport = onDangerModeViewReport,
        onSafeListChoose = onSafeListChoose,
        onSafeListAdd = onSafeListAdd,
        onSafeListRemove = onSafeListRemove,
        onSafeListQueryChange = onSafeListQueryChange,
        onSafeListToggleSystemApps = onSafeListToggleSystemApps,
        onSafeListDismissPicker = onSafeListDismissPicker,
        onSafeListDismissError = onSafeListDismissError,
        modifier = modifier,
    )
}

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
internal fun DangerDetailSheet(
    state: DashboardUiState,
    finding: DangerFinding,
    onAction: (DangerAction) -> Unit,
    onIgnoreApp: () -> Unit,
    onMarkNonThreat: () -> Unit = {},
    onDismiss: () -> Unit,
) {
    // Uninstall via Shizuku is immediate, so it gets the existing confirm
    // dialog first; Tier-0 uninstall already shows the system confirm.
    var pendingUninstall by remember(finding.id) { mutableStateOf(false) }
    val acting = state.actingDangerId == finding.id
    fun requestAction(action: DangerAction) {
        if (action == DangerAction.UNINSTALL && state.shizukuSettledConnected) {
            pendingUninstall = true
        } else {
            onAction(action)
        }
    }
    val sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true)
    // ModalBottomSheet animates its scrim alpha with the sheet offset
    // natively; the explicit scrim color keeps that fade on-brand.
    androidx.compose.material3.ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        scrimColor = MaterialTheme.colorScheme.scrim.copy(alpha = 0.36f),
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().sheetShape(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                // Guidance + secondary action make the sheet taller;
                // scroll instead of clipping on small screens.
                .verticalScroll(rememberScrollState())
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            // Sheet header: title + explicit close (48 dp target) so
            // dismissing never depends on discovering the drag handle.
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = stringResource(R.string.v211_threat_details_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                val closeInteraction = remember { MutableInteractionSource() }
                IconButton(
                    onClick = onDismiss,
                    interactionSource = closeInteraction,
                    modifier = Modifier
                        .size(48.dp)
                        .pressScale(scale = 0.9f, interactionSource = closeInteraction)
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
            Spacer(Modifier.height(12.dp))
            // MALWARE-category extreme banner (v2.1.2): the detail
            // sheet reads as extreme as the row/notification.
            val isMalwareDetail = finding.category ==
                com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE
            if (isMalwareDetail) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    ) {
                        Icon(
                            Icons.Rounded.BugReport,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(24.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = stringResource(R.string.v212_malware_detail_banner),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
                Spacer(Modifier.height(12.dp))
            }
            // App identity card with the same floating severity pill as
            // the danger card, so sheet and card read as one surface.
            // v2.1.3: category tint matches the box (red malware /
            // yellow warning).
            GlassCard(
                modifier = Modifier.fillMaxWidth(),
                strong = true,
                tint = if (isMalwareDetail) {
                    MaterialTheme.colorScheme.errorContainer
                } else {
                    ScoreColors.Warning.copy(alpha = 0.18f)
                },
            ) {
                // No decorative accent bar (checker D-3): the
                // card face removed it; severity reads from the
                // pill + tint here too.
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(IntrinsicSize.Min),
                ) {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .padding(start = 12.dp, end = 16.dp, top = 14.dp, bottom = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        AppIcon(
                            packageName = finding.packageName,
                            appName = finding.appName,
                            size = 54.dp,
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = finding.appName,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = finding.packageName,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        SeverityChip(severity = finding.severity)
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            // Plain-language explanation first (v2.1.4): what the
            // threat is and why it matters, in simple words. The
            // technical evidence sits below in the collapsed
            // "Technical details" section.
            Text(
                text = finding.plainLabel.ifBlank { finding.title },
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = if (isMalwareDetail) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.onSurface
                },
                modifier = Modifier.testTag("threat_details_label"),
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = finding.detailExplanation.ifBlank { finding.reason },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.testTag("threat_details_explanation"),
            )
            // Plain capability list: exactly what the app can do
            // that does not fit, in simple words (no raw
            // permission names on this surface).
            if (finding.capabilityPhrases.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                Text(
                    text = stringResource(R.string.v214_detail_access_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(6.dp))
                Column(
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    modifier = Modifier.testTag("threat_details_capabilities"),
                ) {
                    finding.capabilityPhrases.forEach { phrase ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Rounded.Check,
                                contentDescription = null,
                                tint = if (isMalwareDetail) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    ScoreColors.warningText(
                                        com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark,
                                    )
                                },
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.v214_cap_line_fmt, phrase),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                }
            }
            // Verified action options (v2.1.4): computed once for
            // the points wording and the action buttons below.
            val detailOptions = finding.actionOptions.ifEmpty {
                legacyActionOptions(finding, state.shizukuSettledConnected)
            }
            // Audit B3: access granted on paper but currently
            // off, distinguished in plain words (details only).
            if (finding.inactivePhrases.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Column(
                    modifier = Modifier.testTag("threat_details_inactive"),
                ) {
                    for (phrase in finding.inactivePhrases) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(vertical = 2.dp),
                        ) {
                            Icon(
                                Icons.Rounded.Info,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = phrase,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
            if (finding.comboSentence.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.testTag("threat_details_combo"),
                ) {
                    Icon(
                        Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = ScoreColors.warningText(
                            com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark,
                        ),
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = finding.comboSentence,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            // Per-danger score cost (v2.1.2), same label as the row.
            if (finding.scorePoints > 0) {
                Spacer(Modifier.height(10.dp))
                Text(
                    text = threatPointsText(finding, detailOptions, short = false),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = if (isMalwareDetail) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurface
                    },
                    modifier = Modifier.testTag("threat_details_points"),
                )
            }
            // Audit C mitigation honesty: containment reduces
            // exposure; it never removes the permissions.
            if (finding.mitigationOnly || finding.mitigated) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stringResource(R.string.v214_detail_mitigation_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("threat_details_mitigation"),
                )
            }
            // "How to stay safe" guidance (v2.1 danger-guidance contract):
            // plain-language safety guidance between evidence and actions.
            // Mint-washed card with a shield header so guidance reads as
            // the helpful block, distinct from the neutral evidence well.
            if (finding.guidance.isNotBlank()) {
                Spacer(Modifier.height(12.dp))
                // Details trim (Jit, 9 Dec 2026): guidance is
                // collapsed by default — essentials first
                // (problem, access list, actions); the full
                // guidance expands on tap, like Technical
                // details below.
                var guidanceExpanded by rememberSaveable(finding.id) {
                    mutableStateOf(false)
                }
                val guidanceChevron by animateFloatAsState(
                    targetValue = if (guidanceExpanded) 180f else 0f,
                    animationSpec = motionTween(
                        MotionTokens.DurationStandard,
                        rememberMotionScale(),
                    ),
                    label = "guidanceChevron",
                )
                GlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    tint = MaterialTheme.colorScheme.primaryContainer,
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        val guidanceInteraction = remember {
                            MutableInteractionSource()
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .pressScale(
                                    scale = MotionTokens.PressScaleCard,
                                    interactionSource = guidanceInteraction,
                                )
                                .clickable(
                                    interactionSource = guidanceInteraction,
                                    indication = ripple(),
                                    role = androidx.compose.ui.semantics.Role.Button,
                                ) { guidanceExpanded = !guidanceExpanded }
                                .testTag("threat_details_guidance_toggle"),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(34.dp)
                                    .clip(CircleShape)
                                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Shield,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(19.dp),
                                )
                            }
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = stringResource(R.string.v21_guidance_title),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.weight(1f),
                            )
                            Icon(
                                Icons.Rounded.ExpandMore,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier
                                    .size(22.dp)
                                    .rotate(guidanceChevron),
                            )
                        }
                        if (guidanceExpanded) {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = finding.guidance,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier
                                    .testTag("threat_details_guidance_text"),
                            )
                        }
                    }
                }
            }
            // Technical details (v2.1.4): the full technical
            // evidence, collapsed by default so the plain
            // explanation leads. Expanding shows exactly what
            // the engine recorded — nothing is hidden, it is
            // just not the first thing a user has to read.
            finding.evidence?.let { evidence ->
                Spacer(Modifier.height(12.dp))
                var technicalExpanded by rememberSaveable(finding.id) {
                    mutableStateOf(false)
                }
                val chevronRotation by animateFloatAsState(
                    targetValue = if (technicalExpanded) 180f else 0f,
                    animationSpec = motionTween(
                        MotionTokens.DurationStandard,
                        rememberMotionScale(),
                    ),
                    label = "technicalChevron",
                )
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column {
                        val toggleInteraction = remember { MutableInteractionSource() }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .pressScale(
                                    scale = MotionTokens.PressScaleCard,
                                    interactionSource = toggleInteraction,
                                )
                                .clickable(
                                    interactionSource = toggleInteraction,
                                    indication = ripple(),
                                    role = androidx.compose.ui.semantics.Role.Button,
                                ) { technicalExpanded = !technicalExpanded }
                                .padding(horizontal = 14.dp, vertical = 10.dp)
                                .testTag("threat_details_technical_toggle"),
                        ) {
                            Text(
                                text = stringResource(R.string.v214_technical_details),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f),
                            )
                            Icon(
                                Icons.Rounded.ExpandMore,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier
                                    .size(22.dp)
                                    .rotate(chevronRotation),
                            )
                        }
                        if (technicalExpanded) {
                            Column {
                                EvidenceBlock(
                                    evidence = evidence,
                                    modifier = Modifier
                                        .padding(horizontal = 12.dp)
                                        .padding(bottom = 12.dp)
                                        .testTag("threat_details_technical_evidence"),
                                )
                                // #14: raw failure text lives only
                                // here, never in the main error line.
                                state.actionErrorDetail?.let { detail ->
                                    Text(
                                        text = detail,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme
                                            .onSurfaceVariant,
                                        modifier = Modifier
                                            .padding(horizontal = 12.dp)
                                            .padding(bottom = 12.dp)
                                            .testTag(
                                                "threat_details_error_detail",
                                            ),
                                    )
                                }
                            }
                        }
                    }
                }
            }
            // Actions (v2.1.4): only actions that can actually be
            // taken for this app, best one suggested first with a
            // path-honest label (direct vs "Open settings to …").
            // Containment/alternative rungs follow under their
            // header. Every button executes through the same
            // verified action path; a success clears the box and
            // restores its points immediately.
            val suggestedOption = detailOptions.firstOrNull { it.suggested }
                ?: detailOptions.firstOrNull()
            if (suggestedOption != null) {
                Spacer(Modifier.height(18.dp))
                Text(
                    text = stringResource(R.string.v214_suggested_action),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(6.dp))
                val actionInteraction = remember { MutableInteractionSource() }
                Button(
                    onClick = { requestAction(suggestedOption.action) },
                    enabled = !acting,
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                    interactionSource = actionInteraction,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                        .pressScale(
                            haptic = !acting,
                            interactionSource = actionInteraction,
                        )
                        .testTag("threat_details_primary_action"),
                ) {
                    if (acting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(17.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(
                        text = threatOptionLabel(suggestedOption),
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                    )
                }
            }
            val otherOptions = detailOptions.filter { it != suggestedOption }
            if (otherOptions.isNotEmpty()) {
                Spacer(Modifier.height(16.dp))
                Text(
                    text = stringResource(
                        if (isMalwareDetail) {
                            R.string.v213_containment_title
                        } else {
                            R.string.v213_other_actions_title
                        },
                    ),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                otherOptions.forEach { option ->
                    Spacer(Modifier.height(10.dp))
                    val optionInteraction = remember(option.action) { MutableInteractionSource() }
                    OutlinedButton(
                        onClick = { requestAction(option.action) },
                        enabled = !acting,
                        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                        interactionSource = optionInteraction,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                            .pressScale(
                                haptic = !acting,
                                interactionSource = optionInteraction,
                            )
                            .testTag("threat_details_action_${option.action.name}"),
                    ) {
                        Text(
                            text = threatOptionLabel(option),
                            fontWeight = FontWeight.SemiBold,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }
            // Honest action outcome: failures/unverified results are shown,
            // never swallowed (v2.1) — in a high-contrast error well.
            state.actionError?.let { error ->
                Spacer(Modifier.height(12.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                        .background(MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f))
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                ) {
                    Text(
                        text = error,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }
            if (finding.packageName.isNotBlank() &&
                finding.category != com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE &&
                !finding.id.startsWith("spoof-")
            ) {
                Spacer(Modifier.height(16.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
                Spacer(Modifier.height(12.dp))
                // Trust this app (v2.1.7): false-positive trust
                // with the update/new-threat safeguard stated
                // plainly. Never offered for malware/impostor
                // findings.
                var showMarkConfirm by remember(finding.id) { mutableStateOf(false) }
                OutlinedButton(
                    onClick = { showMarkConfirm = true },
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Rounded.Shield, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.v211_mark_non_threat))
                }
                if (showMarkConfirm) {
                    androidx.compose.material3.AlertDialog(
                        onDismissRequest = { showMarkConfirm = false },
                        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().dialogShape(),
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        title = {
                            Text(
                                stringResource(
                                    R.string.v211_mark_non_threat_title,
                                    finding.appName,
                                ),
                            )
                        },
                        text = { Text(stringResource(R.string.v211_mark_non_threat_body)) },
                        confirmButton = {
                            TextButton(
                                onClick = {
                                    showMarkConfirm = false
                                    onMarkNonThreat()
                                },
                            ) {
                                Text(stringResource(R.string.v211_mark_non_threat_confirm))
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showMarkConfirm = false }) {
                                Text(stringResource(R.string.v211_close))
                            }
                        },
                    )
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    text = stringResource(R.string.v2_ignore_app_body),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val ignoreInteraction = remember { MutableInteractionSource() }
                    TextButton(
                        onClick = onIgnoreApp,
                        interactionSource = ignoreInteraction,
                        colors = ButtonDefaults.textButtonColors(
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        ),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .pressScale(interactionSource = ignoreInteraction),
                    ) {
                        Text(stringResource(R.string.v2_ignore_app))
                    }
                    Spacer(Modifier.weight(1f))
                    val dismissInteraction = remember { MutableInteractionSource() }
                    TextButton(
                        onClick = onDismiss,
                        interactionSource = dismissInteraction,
                        colors = ButtonDefaults.textButtonColors(
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        ),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .pressScale(interactionSource = dismissInteraction),
                    ) {
                        Text(stringResource(R.string.v211_close))
                    }
                }
            } else {
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    val dismissInteraction = remember { MutableInteractionSource() }
                    TextButton(
                        onClick = onDismiss,
                        interactionSource = dismissInteraction,
                        colors = ButtonDefaults.textButtonColors(
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        ),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .pressScale(interactionSource = dismissInteraction),
                    ) {
                        Text(stringResource(R.string.v211_close))
                    }
                }
            }
            Spacer(Modifier.height(20.dp))
        }
    }
    if (pendingUninstall) {
        V2ConfirmDialog(
            title = stringResource(R.string.v21_uninstall_confirm_title, finding.appName),
            body = stringResource(R.string.v21_uninstall_confirm_body),
            confirmLabel = stringResource(R.string.v21_uninstall_confirm_button),
            onConfirm = {
                pendingUninstall = false
                onAction(DangerAction.UNINSTALL)
            },
            onDismiss = { pendingUninstall = false },
        )
    }
}

/**
 * Localized label for the engine's pre-count scan phases (v2.1.4).
 * The engine emits English phase labels; map the known ones so the
 * Classic status pill never shows raw English to Bengali users.
 * Returns null for unknown labels (caller falls back).
 */
@Composable
private fun localizedScanPhaseLabel(engineLabel: String?): String? {
    val label = engineLabel ?: return null
    return when {
        label.startsWith("Listing apps") ->
            stringResource(R.string.v214g_scan_listing)
        label.startsWith("Reading app permissions") ->
            stringResource(R.string.v214g_scan_reading_perms)
        label.startsWith("Offline malware scan") -> {
            val counts = Regex("""(\d+)\s*/\s*(\d+)""").find(label)
            if (counts != null) {
                stringResource(
                    R.string.v214g_scan_offline_fmt,
                    counts.groupValues[1].toInt(),
                    counts.groupValues[2].toInt(),
                )
            } else {
                stringResource(R.string.v214g_scan_offline)
            }
        }
        else -> null
    }
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Score section (caption + ring + status line + Smart Scan pill)
// ---------------------------------------------------------------------------

/**
 * Score hero. Parameters are primitives (v2.1.2) so unrelated
 * dashboard state changes (VPN session, offline-DB status, counts)
 * skip this section instead of recomposing the ring subtree.
 */
/** Weekly summary card (Jit, 9 Dec 2026): real 7-day counts. */
@Composable
internal fun WeeklySummaryCard(
    blocked: Int,
    reviews: Int,
    malware: Int,
    onOpenHistory: () -> Unit,
    modifier: Modifier = Modifier,
    /** False on the History screen itself (already there). */
    showChevron: Boolean = true,
) {
    val interaction = remember { MutableInteractionSource() }
    GlassCard(
        modifier = modifier
            .fillMaxWidth()
            .testTag("weekly_summary_card")
            .then(
                if (showChevron) {
                    Modifier
                        .pressScale(scale = 0.99f, interactionSource = interaction)
                        .clickable(interactionSource = interaction, indication = null) {
                            onOpenHistory()
                        }
                } else {
                    Modifier
                },
            ),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.History,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(24.dp),
            )
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.v216_weekly_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = stringResource(
                        R.string.v216_weekly_fmt, blocked, reviews, malware,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = stringResource(R.string.v216_weekly_sub),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (showChevron) {
                Icon(
                    imageVector = Icons.Rounded.ChevronRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(22.dp),
                )
            }
        }
    }
}

/**
 * Threat-category group header (v2.1.2): the MALWARE group is an
 * unmistakable extreme-red banner ("Malware — remove
 * immediately"); the WARNING group stays calm. Count reuses the
 * danger-count plural.
 */
@Composable
internal fun ThreatCategoryHeader(
    category: com.appcontrol.pro.v2.engine.ThreatCategory,
    count: Int,
) {
    val countText = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_danger_count,
        count,
        rememberAnimatedInt(count),
    )
    when (category) {
        com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE -> {
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape(),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 16.dp, bottom = 4.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(
                        Icons.Rounded.BugReport,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.size(22.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.v212_malware_group_title),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = countText,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }
        }
        com.appcontrol.pro.v2.engine.ThreatCategory.WARNING -> {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(top = 16.dp, bottom = 2.dp, start = 2.dp),
            ) {
                Icon(
                    Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = stringResource(R.string.v212_warning_group_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = countText,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/**
 * Trusted-apps summary card (v2.1.7, Jit 9 Dec 2026): the
 * dashboard no longer lists every trusted app as a full card.
 * One compact card — real count, source chips with real
 * counts (Trusted by you / Safe list / Verified), an avatar
 * stack of the first apps — opens the dedicated Trusted Apps
 * screen with the full unified list. Counts stay
 * one-state-truth: card total == chip sum == list total.
 * Trusted apps are never permission-threats; their behavior
 * notes remain information only, never scored.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun TrustedAppsSummaryCard(
    entries: List<com.appcontrol.pro.ui.v2.state.TrustedAppEntry>,
    onOpenTrustedApps: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val userCount = entries.count {
        it.source == com.appcontrol.pro.ui.v2.state.TrustedSource.USER
    }
    val safeCount = entries.count {
        it.source == com.appcontrol.pro.ui.v2.state.TrustedSource.SAFE_LIST
    }
    val verifiedCount = entries.count {
        it.source == com.appcontrol.pro.ui.v2.state.TrustedSource.VERIFIED
    }
    val avatars = remember(entries) { entries.take(5) }
    val interaction = remember { MutableInteractionSource() }
    GlassCard(
        modifier = modifier
            .fillMaxWidth()
            .testTag("trusted_apps_summary")
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .clickable(interactionSource = interaction, indication = null) {
                onOpenTrustedApps()
            },
    ) {
        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        Icons.Rounded.Verified,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(22.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.v217_trusted_title),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = stringResource(
                            R.string.v217_trusted_subtitle_fmt,
                            entries.size,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag("trusted_apps_count"),
                    )
                }
                // Overlapping avatar stack: first trusted apps.
                Box(
                    modifier = Modifier.width(
                        (avatars.size * 18 + 10).dp,
                    ),
                ) {
                    avatars.forEachIndexed { index, entry ->
                        Box(
                            modifier = Modifier
                                .offset(x = (index * 18).dp)
                                .size(28.dp)
                                .clip(CircleShape)
                                .background(MaterialTheme.colorScheme.surface)
                                .padding(1.5.dp),
                        ) {
                            AppIcon(
                                packageName = entry.packageName,
                                appName = entry.appLabel,
                                size = 25.dp,
                            )
                        }
                    }
                }
                Spacer(Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.v217_trusted_view_all),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                )
                Icon(
                    Icons.Rounded.ChevronRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
            }
            Spacer(Modifier.height(10.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.testTag("trusted_apps_chips"),
            ) {
                val chips = buildList {
                    if (userCount > 0) {
                        add(stringResource(R.string.v217_source_user) to userCount)
                    }
                    if (safeCount > 0) {
                        add(stringResource(R.string.v217_source_safe) to safeCount)
                    }
                    if (verifiedCount > 0) {
                        add(stringResource(R.string.v217_source_verified) to verifiedCount)
                    }
                }
                chips.forEachIndexed { index, (label, count) ->
                    Surface(
                        color = MaterialTheme.colorScheme.primary
                            .copy(alpha = 0.10f),
                        shape = com.appcontrol.pro.ui.v2.theme
                            .innerGeometry().buttonShape(),
                        modifier = Modifier.testTag("trusted_chip_$index"),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v217_trusted_chip_fmt,
                                label,
                                count,
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(
                                horizontal = 8.dp,
                                vertical = 3.dp,
                            ),
                        )
                    }
                }
            }
        }
    }
}

/**
 * Localized plain label for an info note (v2.1.4 §F sweep):
 * producer titles are English; the note's kind/id map to the
 * same plain labels threat cards use.
 */
@Composable
internal fun plainInfoNoteLabel(
    note: com.appcontrol.pro.v2.domain.InfoNote,
): String {
    if (note.sourceKind == com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO) {
        return stringResource(R.string.v214_label_permission_note)
    }
    val key = PlainThreatLanguage.labelKeyFor(
        note.sourceKind,
        note.id.removePrefix("info-safelist-").removePrefix("info-"),
        com.appcontrol.pro.v2.domain.DangerSeverity.MEDIUM,
    )
    val context = LocalContext.current
    val resId = remember(key) {
        context.resources.getIdentifier(key, "string", context.packageName)
    }
    return if (resId != 0) stringResource(resId) else note.title
}

/**
 * Localized plain WHY for an info note (checker D-1): built
 * from the note's source kind through the same plain-language
 * templates as threat cards — never the engine's English
 * reason sentence.
 */
@Composable
internal fun plainInfoNoteWhy(
    note: com.appcontrol.pro.v2.domain.InfoNote,
): String {
    val context = LocalContext.current
    val plain = remember(note.id, note.sourceKind) {
        PlainThreatLanguage.textFor(
            com.appcontrol.pro.v2.domain.Danger(
                id = note.id.removePrefix("info-safelist-").removePrefix("info-"),
                app = com.appcontrol.pro.v2.domain.AppRef(
                    packageName = note.packageName,
                    label = note.appLabel,
                    uid = 0,
                    isSystem = false,
                    versionCode = 0,
                    installer = null,
                    firstInstallMs = 0,
                    lastUpdateMs = 0,
                    hasLauncher = false,
                ),
                kind = note.sourceKind,
                severity = com.appcontrol.pro.v2.domain.DangerSeverity.MEDIUM,
                title = "",
                reason = "",
                evidence = "",
                action = null,
                targetPermissions = note.targetPermissions,
                permissionRisk = note.permissionRisk,
            ),
        )
    }
    fun resIdOf(key: String): Int =
        context.resources.getIdentifier(key, "string", context.packageName)
    val resId = remember(plain.whyKey) { resIdOf(plain.whyKey) }
    if (resId == 0) return stringResource(R.string.v214_why_perm_generic)
    if (plain.whyArgs.isEmpty()) return stringResource(resId)
    val args = plain.whyArgs.map { arg ->
        when (arg) {
            is PlainThreatLanguage.PlainArg.Key -> {
                val id = resIdOf(arg.key)
                if (id != 0) stringResource(id) else ""
            }
            is PlainThreatLanguage.PlainArg.Literal -> arg.value
            is PlainThreatLanguage.PlainArg.Joined -> {
                val shown = arg.keys.take(arg.maxShown).map { key ->
                    val id = resIdOf(key)
                    if (id != 0) stringResource(id) else ""
                }
                val comma = stringResource(R.string.v214_join_comma).trim().ifEmpty { "," } + " "
                val and = " " + stringResource(R.string.v214_join_and).trim().ifEmpty { "and" } + " "
                val more = " " + stringResource(R.string.v214_join_more).trim().ifEmpty { "and more" }
                when {
                    shown.isEmpty() -> ""
                    arg.keys.size > arg.maxShown ->
                        shown.joinToString(comma) + more
                    shown.size == 1 -> shown.first()
                    else -> shown.dropLast(1).joinToString(comma) +
                        and + shown.last()
                }
            }
        }
    }
    return stringResource(resId, *args.toTypedArray())
}

/**
 * Optimistic-action failure line (v2.1.4): a background save
 * behind an instant UI update failed and the card was
 * reconciled to persisted truth — this row says why, plainly,
 * with a dismiss. Worker F state contract:
 * [DashboardUiState.dashboardActionError].
 */
@Composable
internal fun DashboardActionErrorRow(
    message: String,
    onDismiss: () -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Icons.Rounded.WarningAmber,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
            )
            Spacer(Modifier.width(10.dp))
            Text(
                message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            androidx.compose.material3.TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.v214_dismiss))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Danger row + tiles
// ---------------------------------------------------------------------------

@Composable
internal fun DangerRow(
    finding: DangerFinding,
    acting: Boolean,
    onAction: () -> Unit,
    onTap: () -> Unit,
    modifier: Modifier = Modifier,
    highlighted: Boolean = false,
    onMarkNonThreat: () -> Unit = {},
    shizukuConnected: Boolean = false,
    onDestinationDecision: (DangerAction) -> Unit = {},
    showEscalation: Boolean = false,
) {
    val isMalware = finding.category == ThreatCategory.MALWARE
    val accent = if (isMalware) {
        MaterialTheme.colorScheme.error
    } else {
        ScoreColors.Warning
    }
    val cardShape = RoundedCornerShape(innerGeometry().threatBoxRadius)
    // Audit B9: severity differs by more than pill tint — HIGH
    // and CRITICAL warnings carry an emphasis border.
    val emphasisBorder = isMalware ||
        finding.severity == Severity.HIGH ||
        finding.severity == Severity.CRITICAL
    val border = BorderStroke(
        if (emphasisBorder) {
            V2DesignTokens.BorderEmphasis
        } else {
            V2DesignTokens.BorderHairline
        },
        accent.copy(alpha = if (emphasisBorder) 0.85f else 0.55f),
    )
    val options = finding.actionOptions.ifEmpty {
        legacyActionOptions(finding, shizukuConnected)
    }
    val suggested = options.firstOrNull { it.suggested }
    // Explicit card state (v2.1.4): LIVE_FOUND while streaming,
    // MITIGATED when containment is verified but access
    // remains, ACTIVE otherwise. Resolved / marked-non-threat /
    // safe-listed findings never reach this composable.
    val cardState = threatCardState(finding)
    var confirmMark by rememberSaveable(finding.id) { mutableStateOf(false) }
    var marking by rememberSaveable(finding.id) { mutableStateOf(false) }
    val cardAlpha by animateFloatAsState(
        targetValue = if (marking) 0.45f else 1f,
        animationSpec = motionTween(MotionTokens.DurationFast, rememberMotionScale()),
        label = "markNonThreatDim",
    )
    if (confirmMark) {
        AlertDialog(
            onDismissRequest = { confirmMark = false },
            title = {
                Text(
                    stringResource(
                        R.string.v211_mark_non_threat_title,
                        finding.appName.ifBlank { finding.title },
                    ),
                )
            },
            text = {
                Text(stringResource(R.string.v211_mark_non_threat_body))
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmMark = false
                        // Instant feedback in the tap frame: dim
                        // now; the optimistic state layer removes
                        // the card + restores points immediately.
                        marking = true
                        onMarkNonThreat()
                    },
                ) {
                    Text(stringResource(R.string.v211_mark_non_threat_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmMark = false }) {
                    Text(stringResource(R.string.v2_cancel))
                }
            },
        )
    }
    GlassCard(
        modifier = modifier
            .fillMaxWidth()
            .alpha(cardAlpha)
            .testTag("threat_card")
            .border(
                if (highlighted) {
                    BorderStroke(
                        V2DesignTokens.BorderEmphasis,
                        MaterialTheme.colorScheme.primary,
                    )
                } else {
                    border
                },
                cardShape,
            ),
        shape = cardShape,
        // Soft category wash: mostly surface, a breath of the
        // category color (GlassCard applies it near-opaque).
        tint = androidx.compose.ui.graphics.lerp(
            MaterialTheme.colorScheme.surface,
            accent,
            0.18f,
        ),
        onClick = onTap,
    ) {
        // Compact card at narrow width / large font (v2.1.4
        // density fix): at 320 dp + fontScale 1.3 the stacked
        // actions and a 3-line WHY pushed cards to 242–266 dp,
        // past the 230 dp compactness budget (§G.2). The compact
        // rhythm trims padding/gaps and caps the WHY at 2 lines
        // (ellipsis; the full text lives in Threat details) so
        // the action stays visible and the card fits the budget.
        // Roomy widths keep the original rhythm untouched.
        val compactCard = androidx.compose.ui.platform.LocalConfiguration.current
            .screenWidthDp < 340 ||
            androidx.compose.ui.platform.LocalDensity.current.fontScale > 1.15f
        Column(
            modifier = Modifier.padding(
                horizontal = 12.dp,
                vertical = if (compactCard) 8.dp else 10.dp,
            ),
        ) {
            // Line 1: icon + name + severity pill (+ points).
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIcon(
                    packageName = finding.packageName,
                    appName = finding.appName,
                    size = 40.dp,
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = finding.appName.ifBlank { finding.title },
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                Column(horizontalAlignment = Alignment.End) {
                    SeverityChip(
                        finding.severity,
                        modifier = Modifier.testTag("threat_card_severity"),
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = threatPointsText(finding, options, short = true),
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        // Full-contrast text (audit B9): never grey
                        // on the category wash.
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.testTag("threat_card_points"),
                    )
                }
            }
            // Line 2: the threat in one plain sentence.
            Spacer(Modifier.height(if (compactCard) 4.dp else 6.dp))
            Text(
                text = finding.cardWhy.ifBlank { finding.reason },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
                // Large font: 2 lines with ellipsis (full WHY in
                // Threat details); at font 1.0 the usual 3 lines
                // fit the budget even at 320 dp, so no ellipsis
                // is introduced there.
                maxLines = if (
                    androidx.compose.ui.platform.LocalDensity.current.fontScale > 1.15f
                ) {
                    2
                } else {
                    3
                },
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.testTag("threat_card_why"),
            )
            if (cardState == ThreatCardState.MITIGATED) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.v214_mitigated_status),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = ScoreColors.goodText(
                        LocalGlassTokens.current.isDark,
                    ),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.testTag("threat_card_mitigated"),
                )
            }
            // Line 3: verified actions only.
            Spacer(Modifier.height(if (compactCard) 6.dp else 8.dp))
            // Action row (checker D-6): at narrow widths the
            // guided primary label (long in BN) stacks above
            // Non-threat instead of truncating beside it.
            androidx.compose.foundation.layout.BoxWithConstraints(
                modifier = Modifier.fillMaxWidth(),
            ) {
                val stacked = maxWidth < 340.dp
                val primaryButton: @Composable (Modifier) -> Unit = { buttonModifier ->
                    if (suggested != null) {
                        Button(
                            onClick = onAction,
                            enabled = !acting,
                            modifier = buttonModifier
                                .heightIn(min = 48.dp)
                                .testTag("threat_card_primary_action"),
                            contentPadding = PaddingValues(
                                horizontal = 10.dp,
                                vertical = if (compactCard) 4.dp else 6.dp,
                            ),
                        ) {
                            if (acting) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary,
                                )
                                Spacer(Modifier.width(8.dp))
                            }
                            Text(
                                text = threatOptionLabel(suggested),
                                style = MaterialTheme.typography.labelLarge,
                                textAlign = TextAlign.Center,
                                // Compact cards cap the action label
                                // at 2 lines (the guided labels fit
                                // 2 lines at 320 dp/font 1.3 in EN
                                // and BN; a 3rd line pushed the
                                // OEM card past the 230 dp budget).
                                // The action itself stays fully
                                // visible and tappable; the full
                                // label is in Threat details.
                                maxLines = if (compactCard) 2 else 3,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
                // v2.1.7: malware-database and impostor (spoof)
                // findings can never be trusted away — no Trust
                // button for them (engine guard matches).
                val trustable = finding.packageName.isNotBlank() &&
                    !isMalware && !finding.id.startsWith("spoof-")
                val markButton: @Composable (Modifier) -> Unit = { buttonModifier ->
                    if (trustable) {
                        OutlinedButton(
                            onClick = { confirmMark = true },
                            enabled = !acting && !marking,
                            modifier = buttonModifier
                                .heightIn(min = 48.dp)
                                .testTag("threat_card_mark_non_threat"),
                            contentPadding = PaddingValues(
                                horizontal = 10.dp,
                                vertical = if (compactCard) 4.dp else 6.dp,
                            ),
                        ) {
                            Icon(
                                Icons.Rounded.Shield,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = stringResource(
                                    R.string.v214_mark_non_threat_short,
                                ),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
                if (stacked) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(
                            if (compactCard) 6.dp else 8.dp,
                        ),
                    ) {
                        primaryButton(Modifier.fillMaxWidth())
                        markButton(Modifier.fillMaxWidth())
                    }
                } else {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        primaryButton(Modifier.weight(1f))
                        if (suggested != null &&
                            finding.packageName.isNotBlank()
                        ) {
                            Spacer(Modifier.width(8.dp))
                        }
                        markButton(Modifier)
                    }
                }
            }
            // Flagged-country review shortcuts (Jit, 9 Dec
            // 2026): the decision lives ON the card — Allow
            // once / Always allow / Keep blocked — the same
            // decision the island and notification carry.
            // Always allow asks first (persisted exception).
            if (finding.kind == DangerKind.FLAGGED_COUNTRY &&
                !finding.destinationIp.isNullOrBlank()
            ) {
                var confirmAlways by rememberSaveable(finding.id) {
                    mutableStateOf(false)
                }
                if (confirmAlways) {
                    AlertDialog(
                        onDismissRequest = { confirmAlways = false },
                        title = {
                            Text(
                                stringResource(
                                    R.string.v214_live_island_confirm_always_title,
                                ),
                            )
                        },
                        text = {
                            Text(
                                stringResource(
                                    R.string.v214_live_island_confirm_always_body,
                                ),
                            )
                        },
                        confirmButton = {
                            Button(
                                onClick = {
                                    confirmAlways = false
                                    onDestinationDecision(
                                        DangerAction.ALLOW_DESTINATION,
                                    )
                                },
                            ) {
                                Text(
                                    stringResource(
                                        R.string.v214_live_island_confirm_yes,
                                    ),
                                )
                            }
                        },
                        dismissButton = {
                            TextButton(
                                onClick = { confirmAlways = false },
                            ) {
                                Text(
                                    stringResource(
                                        R.string.v214_live_island_confirm_no,
                                    ),
                                )
                            }
                        },
                    )
                }
                Spacer(Modifier.height(if (compactCard) 6.dp else 8.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("threat_card_review_shortcuts"),
                ) {
                    OutlinedButton(
                        onClick = {
                            onDestinationDecision(
                                DangerAction.ALLOW_ONCE_DESTINATION,
                            )
                        },
                        enabled = !acting,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("threat_card_allow_once"),
                        contentPadding = PaddingValues(
                            horizontal = 6.dp, vertical = 4.dp,
                        ),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v214_live_island_action_allow_once,
                            ),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            textAlign = TextAlign.Center,
                        )
                    }
                    OutlinedButton(
                        onClick = { confirmAlways = true },
                        enabled = !acting,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("threat_card_allow_always"),
                        contentPadding = PaddingValues(
                            horizontal = 6.dp, vertical = 4.dp,
                        ),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v214_live_island_action_always_allow,
                            ),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            textAlign = TextAlign.Center,
                        )
                    }
                    Button(
                        onClick = {
                            onDestinationDecision(
                                DangerAction.BLOCK_DESTINATION,
                            )
                        },
                        enabled = !acting,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("threat_card_keep_blocked"),
                        contentPadding = PaddingValues(
                            horizontal = 6.dp, vertical = 4.dp,
                        ),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v214_live_island_action_keep_blocked,
                            ),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }
            // #14 escalation: removal failed because the phone
            // maker protects this access — offer the actions
            // that actually work (Disable stops the app
            // entirely; background data off is system-level).
            if (showEscalation) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.v215_escalation_intro),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("threat_card_escalation"),
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Button(
                        onClick = {
                            onDestinationDecision(DangerAction.DISABLE_APP)
                        },
                        enabled = !acting,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("threat_card_escalation_disable"),
                        contentPadding = PaddingValues(
                            horizontal = 6.dp, vertical = 4.dp,
                        ),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v215_escalation_disable,
                            ),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            textAlign = TextAlign.Center,
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            onDestinationDecision(DangerAction.RESTRICT_DATA)
                        },
                        enabled = !acting,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("threat_card_escalation_bgdata"),
                        contentPadding = PaddingValues(
                            horizontal = 6.dp, vertical = 4.dp,
                        ),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v215_escalation_bgdata,
                            ),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }
        }
    }
}


/**
 * Score-points line shared by the card face and Threat Details:
 * fixing this danger now restores exactly these points;
 * unfixable deductions say why instead of promising a restore.
 */
@Composable
internal fun threatPointsText(
    finding: DangerFinding,
    options: List<ThreatActionOption>,
    short: Boolean,
): String {
    // Audit B5/C honesty: a verified permission-removal action
    // restores the points even when the app itself cannot be
    // removed; containment for unchangeable permissions is
    // mitigation ("reduces exposure"), never "threat removed";
    // a mitigated finding says so.
    val canFix = finding.fixable ||
        options.any { it.action == DangerAction.REMOVE_PERMISSION }
    if (short) {
        return when {
            finding.mitigated -> stringResource(
                R.string.v214_points_short_mitigated_fmt,
                finding.scorePoints,
            )
            // Unfixable findings say so on the card face too
            // (checker D-4), not only in details.
            !canFix && !finding.mitigationOnly -> stringResource(
                R.string.v214r3_points_short_unfixable_fmt,
                finding.scorePoints,
            )
            // #15: cap-absorbed points never read "−0 points"
            // beside a High severity — say what fixing does.
            finding.scorePoints == 0 -> stringResource(
                R.string.v215_points_zero_short,
            )
            else -> stringResource(
                R.string.v214_points_short_fmt, finding.scorePoints,
            )
        }
    }
    return when {
        finding.mitigated -> stringResource(
            R.string.v214_points_mitigated_fmt,
            finding.scorePoints,
        )
        // #15: zero marginal points (warning cap already
        // reached) reads plainly, never "restores 0 points".
        canFix && finding.scorePoints == 0 -> stringResource(
            R.string.v215_points_zero_fix,
        )
        canFix -> stringResource(
            R.string.v212_points_fix_fmt,
            finding.scorePoints,
        )
        finding.mitigationOnly -> stringResource(
            R.string.v214_points_mitigation_fmt,
            finding.scorePoints,
        )
        else -> stringResource(
            R.string.v212_points_unfixable_fmt,
            finding.scorePoints,
            stringResource(
                when (finding.unfixableReason) {
                    com.appcontrol.pro.v2.engine.UnfixableReason.SYSTEM_UPDATE ->
                        R.string.v212_points_reason_system_update
                    com.appcontrol.pro.v2.engine.UnfixableReason.SYSTEM_APP_CANNOT_REMOVE ->
                        R.string.v212_points_reason_system_app
                    else -> R.string.v212_points_reason_build
                },
            ),
        )
    }
}

/**
 * Path-honest label for one action option. Mapping-resolved
 * options carry their localized [ThreatActionOption.label];
 * hand-built options resolve their key from resources.
 */
@Composable
private fun threatOptionLabel(option: ThreatActionOption): String {
    if (option.label.isNotBlank()) return option.label
    val context = LocalContext.current
    fun resIdOf(key: String): Int =
        context.resources.getIdentifier(key, "string", context.packageName)
    val resId = remember(option.labelKey) { resIdOf(option.labelKey) }
    if (resId == 0) return ""
    if (option.labelArgs.isEmpty()) return stringResource(resId)
    val args = option.labelArgs.map { arg ->
        when (arg) {
            is PlainThreatLanguage.PlainArg.Key -> {
                val id = resIdOf(arg.key)
                if (id != 0) stringResource(id) else ""
            }
            is PlainThreatLanguage.PlainArg.Literal -> arg.value
            is PlainThreatLanguage.PlainArg.Joined -> {
                val shown = arg.keys.take(arg.maxShown).map { key ->
                    val id = resIdOf(key)
                    if (id != 0) stringResource(id) else ""
                }
                // Separators padded in code (Jit, 9 Dec 2026):
                // resource whitespace must never glue words.
                val comma = stringResource(R.string.v214_join_comma).trim().ifEmpty { "," } + " "
                val and = " " + stringResource(R.string.v214_join_and).trim().ifEmpty { "and" } + " "
                val more = " " + stringResource(R.string.v214_join_more).trim().ifEmpty { "and more" }
                when {
                    shown.isEmpty() -> ""
                    arg.keys.size > arg.maxShown ->
                        shown.joinToString(comma) + more
                    shown.size == 1 -> shown.first()
                    else -> shown.dropLast(1).joinToString(comma) +
                        and + shown.last()
                }
            }
        }
    }
    return stringResource(resId, *args.toTypedArray())
}

/**
 * Legacy fallback for hand-built findings (previews/tests) that
 * carry no mapping-resolved [DangerFinding.actionOptions]:
 * derive options from the legacy action fields through the
 * same availability rules.
 */
private fun legacyActionOptions(
    finding: DangerFinding,
    shizukuConnected: Boolean,
): List<ThreatActionOption> {
    // Recorded (history) findings carry no live actions: the
    // ViewModel clears action/secondary/additional/options.
    // Never resurrect buttons for them through this fallback.
    if (finding.action == DangerAction.NONE &&
        finding.secondaryAction == null &&
        finding.additionalActions.isEmpty()
    ) {
        return emptyList()
    }
    return ThreatActionOptions.resolve(
    kind = finding.kind,
    dangerId = finding.id,
    category = finding.category,
    isSystemApp = finding.isSystemApp,
    isOemApp = finding.isOemApp,
    shizukuConnected = shizukuConnected,
    hasRemovablePermissions = finding.targetPermissions.isNotEmpty(),
    hasBlockableDestination = !finding.destinationIp.isNullOrBlank(),
    primary = finding.action,
    secondary = finding.secondaryAction,
    additional = finding.additionalActions,
    settingsTarget = finding.settingsTarget,
    removablePermissions = finding.targetPermissions,
    removablePhraseKeys = PlainThreatLanguage
        .buttonPhraseKeysOf(finding.targetPermissions),
    )
}

/**
 * Inset evidence block shared by the danger card and the Threat Details
 * sheet: a quiet captioned well so raw proof (destination, counts) reads
 * as evidence, not as body copy. Text stays full-contrast onSurface.
 */
@Composable
internal fun EvidenceBlock(evidence: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f))
            .border(
                width = 1.dp,
                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
                shape = RoundedCornerShape(14.dp),
            )
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Text(
            text = stringResource(R.string.v211_evidence_title).uppercase(),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.2.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = evidence,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

/**
 * Permanent Delete dashboard entry (v2.1): highlighted full-width glass
 * card with a red shield. Opens the free-space sanitization screen;
 * existing files are never deleted by the feature.
 */
/**
 * Shizuku status sheet (v2.1.1): opened from the small top-corner
 * button. One-line hint + the state-appropriate action. Amar Security
 * works fully without Shizuku — this sheet is its only dashboard
 * presence.
 */
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
private fun ShizukuSheet(
    status: ShizukuStatus,
    onDownload: () -> Unit,
    onStart: () -> Unit,
    onAuthorize: () -> Unit,
    onManage: () -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = androidx.compose.material3.rememberModalBottomSheetState(
        skipPartiallyExpanded = true,
    )
    val shizukuBadgeStyle = com.appcontrol.pro.ui.v2.theme.innerGeometry().badgeStyle
    val ringAccent = MaterialTheme.colorScheme.primary
    androidx.compose.material3.ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        scrimColor = MaterialTheme.colorScheme.scrim.copy(alpha = 0.36f),
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().sheetShape(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                // Scrolls instead of clipping on short/landscape
                // screens at large font scales.
                .verticalScroll(rememberScrollState())
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f))
                        .drawBehind {
                            if (shizukuBadgeStyle ==
                                com.appcontrol.pro.ui.v2.theme.BadgeStyle.RING
                            ) {
                                drawCircle(
                                    color = ringAccent.copy(alpha = 0.30f),
                                    radius = size.minDimension / 2f - 4.dp.toPx(),
                                    style = androidx.compose.ui.graphics.drawscope.Stroke(
                                        width = 1.5.dp.toPx(),
                                    ),
                                )
                            }
                        },
                    contentAlignment = Alignment.Center,
                ) {
                    com.appcontrol.pro.ui.v2.components.ShizukuGlyph(
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(24.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Text(
                    text = stringResource(R.string.v211_shizuku_sheet_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Spacer(Modifier.height(12.dp))
            // Fixed layout across status flips (v2.1.4 jank
            // audit): the status text reserves two lines and the
            // connecting progress occupies a permanent slot, so
            // Connected ↔ Connecting ↔ NotRunning transitions
            // never shift the sheet's content up or down.
            Text(
                text = stringResource(
                    when (status) {
                        is ShizukuStatus.Connected -> R.string.v211_shizuku_status_connected
                        is ShizukuStatus.PermissionRequired -> R.string.v2_banner_permission
                        is ShizukuStatus.NotRunning -> R.string.v2_banner_not_running
                        is ShizukuStatus.NotInstalled -> R.string.v2_banner_not_installed
                        is ShizukuStatus.Connecting -> R.string.v2_banner_connecting
                        is ShizukuStatus.Error -> R.string.v211_shizuku_status_error
                    },
                ),
                style = MaterialTheme.typography.bodyMedium,
                minLines = 2,
            )
            Spacer(Modifier.height(6.dp))
            // Shared connection bar (Worker L): real stage +
            // percentage in a fixed-height slot; completes to
            // 100% only on a true Connected state. Settled
            // states keep the slot empty (status text + pill
            // below carry them) so the sheet never shifts.
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(56.dp),
                contentAlignment = Alignment.Center,
            ) {
                if (status is ShizukuStatus.Connecting ||
                    status is ShizukuStatus.Connected
                ) {
                    com.appcontrol.pro.ui.v2.components.ShizukuConnectionBar(
                        status = status,
                        onDownload = onDownload,
                        onStart = onStart,
                        onAuthorize = onAuthorize,
                        onManage = onManage,
                        height = 56.dp,
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.v211_shizuku_sheet_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(14.dp))
            com.appcontrol.pro.ui.v2.components.ShizukuStatusPill(
                status = status,
                onDownload = onDownload,
                onStart = onStart,
                onAuthorize = onAuthorize,
                onManage = onManage,
            )
            Spacer(Modifier.height(20.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// Halo / Orbit dashboard (v2.1.3 design system)
// ---------------------------------------------------------------------------

/**
 * Halo/Orbit dashboard: one [LazyColumn] scroll (header → banners
 * → ring/scan → sticky tabs → tab content → device controls →
 * advanced tools → DB line → footer), binding the exact same
 * state and callbacks as [ClassicDashboard]. Worker A's threats
 * composables ([DangerRow], [ThreatCategoryHeader],
 * [ThreatsStatusLine], info notes, [DangerDetailSheet]) are
 * reused as-is and restyled only through the design theme/tokens,
 * so the live-threats state truth (displayed list, section mode,
 * score fix-scroll) is identical in every design.
 */
@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
@Composable
private fun ModernDashboard(
    state: DashboardUiState,
    /** Re-read live-merged dangers into Threats (Jit, 9 Dec 2026). */
    onRefreshFindings: () -> Unit = {},
    onSmartScan: () -> Unit,
    onCancelScan: () -> Unit,
    onStopTargetedCheck: () -> Unit = {},
    onDangerAction: (DangerFinding, DangerAction) -> Unit,
    onDangerTap: (DangerFinding) -> Unit,
    onIgnoreDangerApp: () -> Unit,
    onDismissDangerDetail: () -> Unit,
    onOpenNotifications: () -> Unit,
    onOpenBattery: () -> Unit,
    onOpenData: () -> Unit,
    onOpenTracking: () -> Unit,
    onOpenDns: () -> Unit,
    onOpenSmartRun: () -> Unit,
    onOpenPermanentDelete: () -> Unit,
    onOpenThreatHistory: () -> Unit,
    onMarkNonThreat: (DangerFinding) -> Unit,
    /** v2.1.4: dismisses the optimistic-action failure line. */
    onDismissDashboardActionError: () -> Unit = {},
    /** v2.1.4 bulk "Fix all": run / stop the bulk fix runner. */
    onFixAll: () -> Unit = {},
    onCancelFixAll: () -> Unit = {},
    onFixAllConfirm: () -> Unit = {},
    onFixAllDismissConfirm: () -> Unit = {},
    onDismissFixAllSummary: () -> Unit = {},
    onOpenAllThreats: () -> Unit = {},
    onOpenTrustedApps: () -> Unit = {},
    onOpenGlobalVpn: () -> Unit,
    onOpenSettings: () -> Unit,
    onGrantUsageAccess: () -> Unit,
    onGrantNotificationAccess: () -> Unit,
    onEnableNotifications: () -> Unit,
    onOpenNotificationSettings: () -> Unit,
    notificationCanRequest: Boolean,
    onShizukuDownload: () -> Unit,
    onShizukuStart: () -> Unit,
    onShizukuAuthorize: () -> Unit,
    onShizukuManage: () -> Unit,
    onDangerModeStart: () -> Unit = {},
    onDangerModeConfirm: () -> Unit = {},
    onDangerModeCancelConfirmation: () -> Unit = {},
    onDangerModeCancelRun: () -> Unit = {},
    onDangerModeRunInBackground: () -> Unit = {},
    onDangerModeViewProgress: () -> Unit = {},
    onDangerModeRestore: () -> Unit = {},
    onDangerModeDismissReport: () -> Unit = {},
    onDangerModeDismissRestoreReport: () -> Unit = {},
    onDangerModeDismissGuidance: () -> Unit = {},
    onDangerModeDismissError: () -> Unit = {},
    onDangerModeViewReport: () -> Unit = {},
    onSafeListChoose: () -> Unit = {},
    onSafeListAdd: (String) -> Unit = {},
    onSafeListRemove: (String) -> Unit = {},
    onSafeListQueryChange: (String) -> Unit = {},
    onSafeListToggleSystemApps: () -> Unit = {},
    onSafeListDismissPicker: () -> Unit = {},
    onSafeListDismissError: () -> Unit = {},
    modifier: Modifier = Modifier,
    /** #12: island shield tap — scroll Threats into view. */
    threatsRequestToken: Int = 0,
) {
    var showShizukuSheet by remember { mutableStateOf(false) }
    // #12: shield tap re-reads findings and scrolls to the
    // "Needs your attention" section.
    LaunchedEffect(threatsRequestToken) {
        if (threatsRequestToken > 0) {
            onRefreshFindings()
        }
    }
    GlassBackdrop(modifier = modifier.fillMaxSize()) {
        val listState = rememberLazyListState()
        val motionScale = rememberMotionScale()
        val tokens = LocalDesignTokens.current
        val groupedThreats = remember(state.displayedThreats) {
            state.displayedThreatsByCategory
        }
        val cappedGroups = remember(state.displayedThreats) {
            ThreatPriority.cappedGroups(state.displayedThreats)
        }
        val threatsMode = com.appcontrol.pro.ui.v2.state.threatsSectionMode(state)
        val malwareCount =
            groupedThreats[com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE]?.size ?: 0
        val warningCount =
            groupedThreats[com.appcontrol.pro.v2.engine.ThreatCategory.WARNING]?.size ?: 0
        val bannerCount =
            (if (com.appcontrol.pro.ui.v2.DashboardBannerLogic
                    .showNotificationPermissionCard(state.notificationPermissionState)
            ) {
                1
            } else {
                0
            }) +
                (if (com.appcontrol.pro.ui.v2.DashboardBannerLogic
                        .showUsageAccessBanner(state.tier)
                ) {
                    1
                } else {
                    0
                }) +
                (if (com.appcontrol.pro.ui.v2.DashboardBannerLogic
                        .showNotificationAccessBanner(state.tier)
                ) {
                    1
                } else {
                    0
                })
        // Lazy indices: header(0) + banners + score → the
        // "Needs your attention" header.
        val threatsIndex = 1 + bannerCount + 1
        val listScope = androidx.compose.runtime.rememberCoroutineScope()
        fun scrollToThreats() {
            listScope.launch { listState.animateScrollToItem(threatsIndex) }
        }
        // #12: shield tap scrolls the Threats list into view.
        LaunchedEffect(threatsRequestToken) {
            if (threatsRequestToken > 0) scrollToThreats()
        }

        // Device-control cells (real status tags from dashboard state).
        val notifOffAnimated = rememberAnimatedInt(state.notificationsOffCount)
        val batteryAnimated = rememberAnimatedInt(state.batteryDisabledCount)
        val dataAnimated = rememberAnimatedInt(state.dataRestrictedCount)
        val flaggedAnimated = rememberAnimatedInt(state.trackingFlaggedCount)
        val nextAutoDateLabel = remember(state.nextAutoScanMs) {
            if (state.nextAutoScanMs > 0L) {
                java.text.DateFormat
                    .getDateInstance(java.text.DateFormat.MEDIUM)
                    .format(java.util.Date(state.nextAutoScanMs))
            } else {
                ""
            }
        }
        val tools = listOf(
            ModernTool(
                key = "notifications",
                palette = tokens.toolNotifications,
                icon = Icons.Rounded.Notifications,
                name = stringResource(R.string.v2_tile_notifications),
                subtitle = stringResource(R.string.v213e_tool_notif_sub),
                tag = when {
                    !state.shizukuSettledConnected -> stringResource(R.string.v213e_tag_limited)
                    state.notificationsOffCount > 0 ->
                        androidx.compose.ui.res.pluralStringResource(
                            R.plurals.v213e_tag_off_count,
                            state.notificationsOffCount,
                            notifOffAnimated,
                        )
                    else -> stringResource(R.string.v213e_tag_all_on)
                },
                onClick = onOpenNotifications,
            ),
            ModernTool(
                key = "background_apps",
                palette = tokens.toolBackgroundApps,
                icon = Icons.Rounded.BatteryChargingFull,
                name = stringResource(R.string.v2_tile_battery),
                subtitle = stringResource(R.string.v213e_tool_battery_sub),
                tag = when {
                    !state.shizukuSettledConnected -> stringResource(R.string.v213e_tag_limited)
                    state.batteryDisabledCount > 0 ->
                        androidx.compose.ui.res.pluralStringResource(
                            R.plurals.v213e_tag_restricted_count,
                            state.batteryDisabledCount,
                            batteryAnimated,
                        )
                    else -> stringResource(R.string.v213e_tag_smart)
                },
                onClick = onOpenBattery,
            ),
            ModernTool(
                key = "background_data",
                palette = tokens.toolMobileData,
                icon = Icons.Rounded.SwapVert,
                name = stringResource(R.string.v2_tile_data),
                subtitle = stringResource(R.string.v213e_tool_data_sub),
                tag = when {
                    !state.shizukuSettledConnected -> stringResource(R.string.v213e_tag_limited)
                    state.dataRestrictedCount > 0 ->
                        androidx.compose.ui.res.pluralStringResource(
                            R.plurals.v213e_tag_restricted_count,
                            state.dataRestrictedCount,
                            dataAnimated,
                        )
                    else -> stringResource(R.string.v213e_tag_all_on)
                },
                onClick = onOpenData,
            ),
            ModernTool(
                key = "network_protection",
                palette = tokens.toolTracking,
                icon = Icons.Rounded.Radar,
                name = stringResource(R.string.v217_network_protection),
                subtitle = if (state.trackingEnabled && state.trackingFlaggedCount > 0) {
                    stringResource(
                        R.string.v2_tile_tracking_on_fmt,
                        flaggedAnimated,
                    )
                } else {
                    stringResource(R.string.v217_network_protection_sub)
                },
                tag = stringResource(
                    if (state.trackingEnabled ||
                        state.monitoringStatus ==
                        com.appcontrol.pro.v2.platform.MonitoringStatus.STARTING
                    ) {
                        R.string.v2_state_on
                    } else {
                        R.string.v2_state_off
                    },
                ),
                onClick = onOpenTracking,
            ),
            ModernTool(
                key = "dns",
                palette = tokens.toolDns,
                icon = Icons.Rounded.Dns,
                name = stringResource(R.string.v2_dns_card_title),
                subtitle = stringResource(R.string.v213e_tool_dns_sub),
                tag = state.dns.customHostname
                    ?: if (state.dns.active == com.appcontrol.pro.ui.v2.state.V2DnsOptions.AUTOMATIC) {
                        stringResource(R.string.v213e_tag_auto)
                    } else {
                        state.dns.active.providerName
                    },
                onClick = onOpenDns,
            ),
            ModernTool(
                key = "auto_protection",
                palette = tokens.toolAutoProtection,
                icon = Icons.Rounded.Schedule,
                name = stringResource(R.string.v2_tile_smartrun),
                subtitle = stringResource(R.string.v213e_tool_auto_sub),
                tag = if (state.nextAutoScanMs > 0L) {
                    stringResource(R.string.v213e_tag_auto_next_fmt, nextAutoDateLabel)
                } else {
                    state.smartRunSummary ?: stringResource(R.string.v213e_tag_auto)
                },
                onClick = onOpenSmartRun,
            ),
            ModernTool(
                key = "global_vpn",
                palette = com.appcontrol.pro.ui.v2.theme.ToolPalette(
                    main = tokens.advancedVpn.main,
                    tint = tokens.advancedVpn.orbTint,
                    deep = tokens.advancedVpn.main,
                    text = tokens.advancedVpn.title,
                ),
                icon = Icons.Rounded.Public,
                name = stringResource(R.string.v211_global_vpn_title),
                subtitle = when {
                    state.vpnConnected -> stringResource(
                        R.string.v213e_vpn_on_fmt,
                        state.vpnCountryLabel ?: "",
                    )
                    state.vpnBusy -> stringResource(
                        R.string.v211_global_vpn_connecting_fmt,
                        state.vpnCountryLabel ?: "",
                    )
                    state.vpnCountryLabel != null -> stringResource(
                        R.string.v213e_vpn_selected_fmt,
                        state.vpnCountryLabel,
                    )
                    else -> stringResource(R.string.v213e_vpn_off_sub)
                },
                tag = stringResource(
                    if (state.vpnConnected) R.string.v2_state_on else R.string.v2_state_off,
                ),
                onClick = onOpenGlobalVpn,
            ),
            // v2.1.8 (Jit): Permanent Delete lives on the
            // dashboard again. It is NOT a file cleanup — it
            // deep-erases already-deleted data so it can never
            // be recovered; current files are never touched.
            ModernTool(
                key = "permanent_delete",
                palette = com.appcontrol.pro.ui.v2.theme.ToolPalette(
                    main = tokens.advancedVpn.main,
                    tint = tokens.advancedVpn.orbTint,
                    deep = tokens.advancedVpn.main,
                    text = tokens.advancedVpn.title,
                ),
                icon = Icons.Rounded.DeleteForever,
                name = stringResource(R.string.pd_title),
                subtitle = stringResource(R.string.v218_pd_dash_sub),
                tag = stringResource(R.string.v218_pd_dash_tag),
                onClick = onOpenPermanentDelete,
            ),
        )

        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val compact = maxWidth <= 350.dp
            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize().testTag("dashboard_list"),
                contentPadding = com.appcontrol.pro.ui.v2.components.v2ListPadding(),
                verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
            ) {
                item(key = "header", contentType = "header") {
                    EntranceItem(index = 0) {
                        ModernHeader(
                            compact = compact,
                            onOpenThreats = { scrollToThreats() },
                            onOpenSettings = onOpenSettings,
                        )
                    }
                }

                if (com.appcontrol.pro.ui.v2.DashboardBannerLogic
                        .showNotificationPermissionCard(state.notificationPermissionState)
                ) {
                    item(key = "notif-permission-card", contentType = "banner") {
                        EntranceItem(index = 1) {
                            NotificationPermissionCard(
                                canRequestPermission = notificationCanRequest,
                                onEnable = onEnableNotifications,
                                onOpenSettings = onOpenNotificationSettings,
                            )
                        }
                    }
                }
                if (com.appcontrol.pro.ui.v2.DashboardBannerLogic.showUsageAccessBanner(state.tier)) {
                    item(key = "usage-banner", contentType = "banner") {
                        EntranceItem(index = 1) {
                            UsageAccessBanner(onOpenSettings = onGrantUsageAccess)
                        }
                    }
                }
                if (com.appcontrol.pro.ui.v2.DashboardBannerLogic
                        .showNotificationAccessBanner(state.tier)
                ) {
                    item(key = "notif-access-banner", contentType = "banner") {
                        EntranceItem(index = 1) {
                            NotificationAccessBanner(onOpenSettings = onGrantNotificationAccess)
                        }
                    }
                }

                item(key = "score", contentType = "score") {
                    EntranceItem(index = 2) {
                        ModernScoreSection(
                            state = state,
                            shizukuStatus = state.shizukuStatus,
                            onShizukuTap = { showShizukuSheet = true },
                            malwareCount = malwareCount,
                            warningCount = warningCount,
                            threatsMode = threatsMode,
                            onFixIssues = { scrollToThreats() },
                            onSmartScan = onSmartScan,
                            onCancelScan = onCancelScan,
                            onStopTargetedCheck = onStopTargetedCheck,
                        )
                    }
                }

                item(key = "needs-attention-header", contentType = "sectionHeader") {
                    DesignSectionHeader(
                        title = stringResource(R.string.v217_needs_attention_title),
                        modifier = Modifier.padding(top = 10.dp),
                    )
                }
                        item(key = "threats-summary", contentType = "summary") {
                            ModernThreatsSummary(
                                mode = threatsMode,
                                malwareCount = malwareCount,
                                warningCount = warningCount,
                                checkedCount = state.scanCheckedCount,
                                totalCount = state.scanTotalCount,
                                onOpenThreats = if (state.displayedDangers.isNotEmpty()) {
                                    { scrollToThreats() }
                                } else {
                                    null
                                },
                            )
                        }
                        // v2.1.4: optimistic-action failure line
                        // (background save failed; card reconciled).
                        if (state.dashboardActionError != null &&
                            state.selectedDanger == null
                        ) {
                            item(
                                key = "dashboard-action-error",
                                contentType = "actionError",
                            ) {
                                DashboardActionErrorRow(
                                    message = state.dashboardActionError,
                                    onDismiss = onDismissDashboardActionError,
                                )
                            }
                        }
                        item(key = "fix-all", contentType = "fixAll") {
                            FixAllRow(
                                state = state,
                                onFixAll = onFixAll,
                                onCancelFixAll = onCancelFixAll,
                            )
                        }
                        // v2.1.4: no separate status line here — the
                        // summary card above already carries the mode
                        // title, subtitle and live counts (audit B10:
                        // one status line maximum). Classic keeps its
                        // ThreatsStatusLine below the header.
                        cappedGroups.forEach { (category, findings) ->
                            if (findings.isNotEmpty()) {
                                item(
                                    key = "threat-category-${category.name}",
                                    contentType = "categoryHeader",
                                ) {
                                    ThreatCategoryHeader(
                                        category = category,
                                        count = groupedThreats[category]?.size
                                            ?: findings.size,
                                    )
                                }
                                items(findings, key = { it.id }, contentType = { "danger" }) { finding ->
                                    // v2.1.4: stable callbacks +
                                    // remembered item modifier (see
                                    // Classic) so unchanged rows skip.
                                    val stableOnAction = remember(finding) {
                                        { onDangerAction(finding, finding.action) }
                                    }
                                    val stableOnMark = remember(finding) {
                                        { onMarkNonThreat(finding) }
                                    }
                                    val stableOnTap = remember(finding) {
                                        { onDangerTap(finding) }
                                    }
                                    val rowModifier = remember(motionScale) {
                                        Modifier.animateItem(
                                            fadeInSpec = motionTween(
                                                MotionTokens.DurationStandard,
                                                motionScale,
                                            ),
                                            placementSpec = motionSpringOffset(motionScale),
                                            fadeOutSpec = motionTween(
                                                MotionTokens.DurationFast,
                                                motionScale,
                                            ),
                                        )
                                    }
                                    DangerRow(
                                        finding = finding,
                                        acting = state.actingDangerId == finding.id,
                                        highlighted = state.highlightedDangerId == finding.id,
                                        onAction = stableOnAction,
                                        onMarkNonThreat = stableOnMark,
                                        onTap = stableOnTap,
                                        shizukuConnected = state.shizukuSettledConnected,
                                        onDestinationDecision = { action ->
                                            onDangerAction(finding, action)
                                        },
                                        showEscalation =
                                            state.actionEscalationFindingId ==
                                                finding.id,
                                        modifier = rowModifier,
                                    )
                                }
                            }
                        }
                        if (ThreatPriority.hasMore(state.displayedThreats)) {
                            item(key = "threats-view-all", contentType = "viewAll") {
                                ViewAllThreatsRow(
                                    shown = ThreatPriority.capped(
                                        state.displayedDangers,
                                    ).size,
                                    total = state.displayedDangers.size,
                                    onOpenAllThreats = onOpenAllThreats,
                                )
                            }
                        }
                item(key = "protections-header", contentType = "sectionHeader") {
                    DesignSectionHeader(
                        title = stringResource(R.string.v217_protections_title),
                        modifier = Modifier.padding(top = 10.dp),
                    )
                }
                items(
                    tools,
                    key = { it.key },
                    contentType = { "protection" },
                ) { tool ->
                    ProtectionRow(tool = tool)
                }

                // v2.1.7 (Jit): one compact trusted-apps summary
                // card; the full list lives on its own screen.
                if (state.trustedApps.isNotEmpty()) {
                    item(key = "trusted-summary", contentType = "trustedSummary") {
                        TrustedAppsSummaryCard(
                            entries = state.trustedApps,
                            onOpenTrustedApps = onOpenTrustedApps,
                        )
                    }
                }

                item(key = "footer", contentType = "footer") {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(1.dp)
                                .background(tokens.line),
                        )
                        Spacer(Modifier.height(13.dp))
                        Text(
                            text = stringResource(R.string.app_name),
                            style = androidx.compose.ui.text.TextStyle(
                                fontSize = 10.sp, lineHeight = 14.sp,
                            ),
                            color = tokens.textMuted,
                            textAlign = TextAlign.Center,
                        )
                        Text(
                            text = stringResource(R.string.v213e_footer_line),
                            style = androidx.compose.ui.text.TextStyle(
                                fontSize = 10.sp, lineHeight = 14.sp,
                            ),
                            color = tokens.textMuted,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            // Danger Mode (v2.1.4, Jit 09:58): emergency lockdown
            // at the very bottom of the dashboard, below the
            // footer, in every design.
            item(key = "danger-mode", contentType = "dangerMode") {
                DangerModeSection(
                    state = state.dangerMode,
                    shizukuConnected = state.shizukuSettledConnected,
                    shizukuStatus = state.shizukuStatus,
                    onStart = onDangerModeStart,
                    onRestore = onDangerModeRestore,
                    onViewReport = onDangerModeViewReport,
                    onDismissError = onDangerModeDismissError,
                    onSafeListChoose = onSafeListChoose,
                    onSafeListRemove = onSafeListRemove,
                    onSafeListDismissError = onSafeListDismissError,
                    onViewProgress = onDangerModeViewProgress,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            }
        }

        if (showShizukuSheet) {
            ShizukuSheet(
                status = state.shizukuStatus,
                onDownload = { showShizukuSheet = false; onShizukuDownload() },
                onStart = { showShizukuSheet = false; onShizukuStart() },
                onAuthorize = { showShizukuSheet = false; onShizukuAuthorize() },
                onManage = { showShizukuSheet = false; onShizukuManage() },
                onDismiss = { showShizukuSheet = false },
            )
        }

        state.selectedDanger?.let { finding ->
            DangerDetailSheet(
                state = state,
                finding = finding,
                onAction = { action -> onDangerAction(finding, action) },
                onIgnoreApp = onIgnoreDangerApp,
                onMarkNonThreat = { onMarkNonThreat(finding) },
                onDismiss = onDismissDangerDetail,
            )
        }

        // Bulk "Fix all" confirmation + finished summary
        // (v2.1.4, Jit 10:50) — same dialogs on the full
        // threats screen.
        state.fixAllConfirmPlan?.let { plan ->
            FixAllConfirmDialog(
                plan = plan,
                onConfirm = onFixAllConfirm,
                onDismiss = onFixAllDismissConfirm,
            )
        }
        FixAllSummaryDialog(
            state = state,
            onDismiss = onDismissFixAllSummary,
        )

        DangerModeSheets(
            state = state.dangerMode,
            onConfirm = onDangerModeConfirm,
            onCancelConfirmation = onDangerModeCancelConfirmation,
            onCancelRun = onDangerModeCancelRun,
            onDismissReport = onDangerModeDismissReport,
            onRestore = onDangerModeRestore,
            onDismissRestoreReport = onDangerModeDismissRestoreReport,
            onDismissGuidance = onDangerModeDismissGuidance,
            onShizukuConnect = {
                onDangerModeDismissGuidance()
                showShizukuSheet = true
            },
            onSafeListQueryChange = onSafeListQueryChange,
            onSafeListToggleSystemApps = onSafeListToggleSystemApps,
            onSafeListAdd = onSafeListAdd,
            onSafeListRemove = onSafeListRemove,
            onSafeListDismissPicker = onSafeListDismissPicker,
            onSafeListDismissError = onSafeListDismissError,
            onSafeListRetryLoad = onSafeListChoose,
            onRunInBackground = onDangerModeRunInBackground,
        )
    }
}

private data class ModernTool(
    val key: String,
    val palette: com.appcontrol.pro.ui.v2.theme.ToolPalette,
    val icon: ImageVector,
    val name: String,
    val subtitle: String,
    val tag: String,
    val onClick: () -> Unit,
)

/**
 * One simple protection row (v2.1.7, Jit): icon medallion,
 * plain title, one-line status, status tag, chevron. The whole
 * row opens the protection's own screen.
 */
@Composable
private fun ProtectionRow(tool: ModernTool) {
    val interaction = remember { MutableInteractionSource() }
    val description = stringResource(
        R.string.v217_protection_row_desc_fmt, tool.name, tool.tag,
    )
    GlassCard(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("protection_row_${tool.key}")
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .clickable(interactionSource = interaction, indication = null) {
                tool.onClick()
            }
            .semantics { contentDescription = description },
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
        ) {
            DesignToolOrb(palette = tool.palette, icon = tool.icon, size = 44.dp)
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = tool.name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = tool.subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(8.dp))
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f))
                    .padding(horizontal = 9.dp, vertical = 4.dp),
            ) {
                Text(
                    text = tool.tag,
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(4.dp))
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}

@Composable
private fun ModernHeader(
    compact: Boolean,
    onOpenThreats: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    val tokens = LocalDesignTokens.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // Real master-emblem shield asset (the full emblem's
        // baked wordmark duplicates the brand text beside it and
        // is illegible at 45 dp — v2.1.2 finding).
        Image(
            painter = painterResource(id = R.drawable.amar_security_shield),
            contentDescription = null,
            contentScale = ContentScale.Fit,
            modifier = Modifier.size(if (compact) 38.dp else 45.dp),
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = stringResource(R.string.app_name),
                style = androidx.compose.ui.text.TextStyle(
                    fontSize = if (compact) 18.sp else 21.sp,
                    lineHeight = if (compact) 21.sp else 24.sp,
                    letterSpacing = (-0.8).sp,
                ),
                fontWeight = FontWeight.Bold,
                color = tokens.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = stringResource(R.string.companion_brand),
                style = androidx.compose.ui.text.TextStyle(
                    fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.6.sp,
                ),
                fontWeight = FontWeight.Bold,
                color = tokens.brandSub,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        DesignIconButton(
            icon = Icons.Rounded.Shield,
            contentDescription = stringResource(R.string.v213e_open_threats_desc),
            onClick = onOpenThreats,
            visualSize = if (compact) 36.dp else 40.dp,
        )
        DesignIconButton(
            icon = Icons.Rounded.Settings,
            contentDescription = stringResource(R.string.v2_open_settings),
            onClick = onOpenSettings,
            visualSize = if (compact) 36.dp else 40.dp,
        )
    }
}

@Composable
private fun ModernScoreSection(
    state: DashboardUiState,
    shizukuStatus: ShizukuStatus,
    onShizukuTap: () -> Unit,
    malwareCount: Int,
    warningCount: Int,
    threatsMode: com.appcontrol.pro.ui.v2.state.ThreatsSectionMode,
    onFixIssues: () -> Unit,
    onSmartScan: () -> Unit,
    onCancelScan: () -> Unit,
    onStopTargetedCheck: () -> Unit = {},
) {
    val tokens = LocalDesignTokens.current
    val scanning = state.scanPhase == ScanPhase.SCANNING
    val failed = state.scanPhase == ScanPhase.FAILED ||
        state.scanPhase == ScanPhase.PARTIAL
    val score = state.score
    // Hoisted so no remember sits inside a conditional branch.
    val lastFullDateLabel = remember(state.lastFullScanMs) {
        if (state.lastFullScanMs > 0L) {
            java.text.DateFormat
                .getDateInstance(java.text.DateFormat.MEDIUM)
                .format(java.util.Date(state.lastFullScanMs))
        } else {
            ""
        }
    }
    val dateTimeFormat = remember {
        java.text.DateFormat.getDateTimeInstance(
            java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT,
        )
    }
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Eyebrow row: centered caption with the Shizuku corner
        // button in the header area (existing component/logic).
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = stringResource(R.string.v2_smart_security_caption),
                style = androidx.compose.ui.text.TextStyle(
                    fontSize = 10.sp, lineHeight = 13.sp, letterSpacing = 3.sp,
                ),
                fontWeight = FontWeight.Bold,
                color = tokens.eyebrow,
                textAlign = TextAlign.Center,
                maxLines = 1,
            )
            ShizukuButton(
                status = shizukuStatus,
                onClick = onShizukuTap,
                modifier = Modifier.align(Alignment.CenterEnd),
            )
        }
        Spacer(Modifier.height(8.dp))
        DesignScoreRing(
            score = state.score,
            scanning = scanning,
            progressFraction = com.appcontrol.pro.ui.v2.state.scanProgressFraction(state),
            malwareDeduction = state.scoreMalwareDeduction,
        )
        Spacer(Modifier.height(10.dp))
        // One clear status word (v2.1.7, Jit): an ordinary user
        // reads the state in a second. "Protected" only after a
        // completed clean scan (existing one-state-truth rule).
        val (statusText, statusColor) = when {
            scanning -> stringResource(R.string.v217_status_scanning) to tokens.textPrimary
            malwareCount > 0 -> stringResource(R.string.v217_status_action_needed) to tokens.findingRed
            warningCount > 0 -> stringResource(R.string.v217_status_action_needed) to tokens.findingAmber
            threatsMode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PROTECTED ->
                stringResource(R.string.v217_status_protected) to tokens.findingGreen
            threatsMode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PARTIAL_NONE ||
                threatsMode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PARTIAL_FINDINGS ->
                stringResource(R.string.v217_status_action_needed) to tokens.findingAmber
            else -> stringResource(R.string.v217_status_not_scanned) to tokens.textMuted
        }
        Text(
            text = statusText,
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = statusColor,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .testTag("dashboard_status")
                .semantics { liveRegion = LiveRegionMode.Polite },
        )
        Spacer(Modifier.height(8.dp))
        // Scan-meta pill (real counts; error tint after a stopped scan).
        val pillText = when {
            // v2.1.8: a resumed scan says so — progress
            // continues from the checkpoint, never from 0.
            scanning && state.scanResumed && state.scanTotalCount > 0 -> stringResource(
                R.string.v218_scan_resumed_fmt,
                state.scanCheckedCount, state.scanTotalCount,
            )
            scanning && state.scanTotalCount > 0 -> stringResource(
                R.string.v213e_apps_checked_fmt,
                state.scanCheckedCount, state.scanTotalCount,
            )
            scanning -> localizedScanPhaseLabel(state.scanProgressLabel)
                ?: stringResource(R.string.v2_score_scanning_sub)
            failed -> state.scanProgressLabel ?: stringResource(R.string.v2_scan_failed)
            state.lastFullScanMs > 0L -> stringResource(
                R.string.v213e_last_checked_fmt,
                state.lastScanAppsChecked, lastFullDateLabel,
            )
            state.scanDue && state.lastScanTimeLabel != null ->
                stringResource(
                    R.string.v216_scan_due_fmt, state.lastScanTimeLabel,
                )
            state.lastScanTimeLabel != null ->
                stringResource(R.string.v2_last_scan_fmt, state.lastScanTimeLabel)
            else -> stringResource(R.string.v213e_ready_to_scan)
        }
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(30.dp))
                .background(
                    if (failed) {
                        MaterialTheme.colorScheme.errorContainer
                    } else {
                        tokens.scanPillBg
                    },
                )
                .semantics { liveRegion = LiveRegionMode.Polite }
                .padding(horizontal = 13.dp, vertical = 7.dp),
        ) {
            Text(
                text = pillText,
                style = androidx.compose.ui.text.TextStyle(
                    fontSize = 11.sp, lineHeight = 14.sp,
                ),
                fontWeight = FontWeight.Bold,
                color = if (failed) {
                    MaterialTheme.colorScheme.onErrorContainer
                } else {
                    tokens.scanPillText
                },
                textAlign = TextAlign.Center,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (scanning && state.scanCurrentApp != null) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(
                    R.string.v212_scan_current_app_fmt,
                    state.scanCurrentApp,
                ),
                style = androidx.compose.ui.text.TextStyle(
                    fontSize = 11.sp, lineHeight = 14.sp,
                ),
                color = tokens.textMuted,
                textAlign = TextAlign.Center,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        // Findings line: red only for malware, amber for warnings.
        Spacer(Modifier.height(6.dp))
        val (findingText, findingColor) = when {
            malwareCount > 0 ->
                androidx.compose.ui.res.pluralStringResource(
                    R.plurals.v213e_finding_malware, malwareCount, malwareCount,
                ) to tokens.findingRed
            warningCount > 0 ->
                androidx.compose.ui.res.pluralStringResource(
                    R.plurals.v213e_finding_warnings, warningCount, warningCount,
                ) to tokens.findingAmber
            threatsMode ==
                com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.SCANNING_NONE_YET ->
                stringResource(R.string.v213e_finding_scanning_none) to tokens.textMuted
            threatsMode ==
                com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PARTIAL_NONE ->
                stringResource(R.string.v213e_finding_partial_none) to tokens.textMuted
            threatsMode ==
                com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PROTECTED ->
                stringResource(R.string.v213e_finding_clean) to tokens.findingGreen
            else -> stringResource(R.string.v213e_finding_never) to tokens.textMuted
        }
        Text(
            text = findingText,
            style = androidx.compose.ui.text.TextStyle(
                fontSize = 12.sp, lineHeight = 15.sp,
            ),
            fontWeight = FontWeight.Bold,
            color = findingColor,
            textAlign = TextAlign.Center,
        )
        // Explainable breakdown + honest path (same bindings as
        // Classic; hidden mid-scan / on partial results).
        if (!scanning && state.scanPhase != ScanPhase.PARTIAL &&
            score != null && score < 100
        ) {
            val breakdownParts = buildList {
                if (state.scoreMalwareDeduction > 0) {
                    add(
                        stringResource(
                            R.string.v212_score_breakdown_malware,
                            state.scoreMalwareDeduction,
                        ),
                    )
                }
                if (state.scoreWarningDeduction > 0) {
                    add(
                        stringResource(
                            R.string.v212_score_breakdown_warning,
                            state.scoreWarningDeduction,
                        ),
                    )
                }
            }
            if (breakdownParts.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = breakdownParts.joinToString(" · "),
                    style = androidx.compose.ui.text.TextStyle(
                        fontSize = 11.sp, lineHeight = 14.sp,
                    ),
                    fontWeight = FontWeight.SemiBold,
                    color = if (state.scoreMalwareDeduction > 0) {
                        tokens.findingRed
                    } else {
                        tokens.textMuted
                    },
                    textAlign = TextAlign.Center,
                )
            }
            if (state.pathFixableCount > 0) {
                TextButton(onClick = onFixIssues) {
                    Text(
                        text = if (state.pathReachableScore >= 100) {
                            androidx.compose.ui.res.pluralStringResource(
                                R.plurals.v212_score_path_fix_to_100,
                                state.pathFixableCount,
                                state.pathFixableCount,
                            )
                        } else {
                            androidx.compose.ui.res.pluralStringResource(
                                R.plurals.v212_score_path_fix_to_reachable,
                                state.pathFixableCount,
                                state.pathFixableCount,
                                state.pathReachableScore,
                            )
                        },
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            } else if (state.pathHasUnfixable) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(
                        R.string.v212_score_path_max_fmt,
                        state.pathReachableScore,
                    ),
                    style = androidx.compose.ui.text.TextStyle(
                        fontSize = 11.sp, lineHeight = 14.sp,
                    ),
                    fontWeight = FontWeight.SemiBold,
                    color = tokens.textMuted,
                    textAlign = TextAlign.Center,
                )
            }
            if (state.pathHasUnfixable) {
                Text(
                    text = stringResource(
                        when {
                            state.pathUnfixableMixed ->
                                R.string.v212_score_path_reason_mixed
                            state.pathUnfixableReason ==
                                com.appcontrol.pro.v2.engine.UnfixableReason.SYSTEM_UPDATE ->
                                R.string.v212_score_path_reason_system_update
                            state.pathUnfixableReason ==
                                com.appcontrol.pro.v2.engine.UnfixableReason.SYSTEM_APP_CANNOT_REMOVE ->
                                R.string.v212_score_path_reason_system_app
                            else -> R.string.v212_score_path_reason_build
                        },
                    ),
                    style = androidx.compose.ui.text.TextStyle(
                        fontSize = 11.sp, lineHeight = 14.sp,
                    ),
                    color = tokens.textMuted,
                    textAlign = TextAlign.Center,
                )
            }
        }
        // Single-app/file check in progress (v2.1.7): one calm
        // line with its own Stop; never a full scan.
        if (state.targetedCheckLabel != null) {
            Spacer(Modifier.height(10.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .clip(RoundedCornerShape(30.dp))
                    .background(tokens.scanPillBg)
                    .padding(start = 13.dp, end = 5.dp, top = 4.dp, bottom = 4.dp),
            ) {
                CircularProgressIndicator(
                    modifier = Modifier.size(14.dp),
                    strokeWidth = 2.dp,
                    color = tokens.scanPillText,
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (state.targetedCheckLabel.isNotEmpty()) {
                        stringResource(
                            R.string.v217_checking_app_fmt, state.targetedCheckLabel,
                        )
                    } else {
                        stringResource(R.string.v217_checking_new_app)
                    },
                    style = androidx.compose.ui.text.TextStyle(
                        fontSize = 11.sp, lineHeight = 14.sp,
                    ),
                    fontWeight = FontWeight.Bold,
                    color = tokens.scanPillText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier
                        .testTag("targeted_check_line")
                        .semantics { liveRegion = LiveRegionMode.Polite },
                )
                TextButton(
                    onClick = onStopTargetedCheck,
                    modifier = Modifier
                        .heightIn(min = 40.dp)
                        .testTag("targeted_check_stop"),
                ) {
                    Text(
                        text = stringResource(R.string.v217_stop_check),
                        fontWeight = FontWeight.Bold,
                        color = tokens.scanPillText,
                    )
                }
            }
        }
        Spacer(Modifier.height(15.dp))
        // ONE primary button: Scan now; while scanning it becomes
        // Stop scan (v2.1.7, Jit — every scan is stoppable).
        MintButton(
            text = stringResource(
                when {
                    scanning -> R.string.v217_stop_scan
                    failed -> R.string.v212_scan_retry
                    score != null -> R.string.v213e_scan_again
                    else -> R.string.v213e_start_smart_scan
                },
            ),
            onClick = if (scanning) onCancelScan else onSmartScan,
            loading = false,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("dashboard_scan_button"),
        )
        Spacer(Modifier.height(2.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
        ) {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = null,
                tint = tokens.offlineText,
                modifier = Modifier.size(14.dp),
            )
            Spacer(Modifier.width(5.dp))
            Text(
                text = stringResource(
                    if (state.offlineDbReady) {
                        R.string.v213e_offline_scan_available
                    } else {
                        R.string.v211_offline_preparing
                    },
                ),
                style = androidx.compose.ui.text.TextStyle(
                    fontSize = 10.sp, lineHeight = 13.sp,
                ),
                fontWeight = FontWeight.SemiBold,
                color = tokens.offlineText,
            )
        }
        if (state.lastFullScanMs > 0L) {
            Spacer(Modifier.height(10.dp))
            Text(
                text = stringResource(
                    R.string.v211_last_full_scan_fmt,
                    dateTimeFormat.format(java.util.Date(state.lastFullScanMs)),
                    state.lastScanAppsChecked,
                    state.dangers.size,
                ),
                style = androidx.compose.ui.text.TextStyle(
                    fontSize = 10.sp, lineHeight = 13.sp,
                ),
                color = tokens.textMuted,
                textAlign = TextAlign.Center,
            )
            if (state.nextAutoScanMs > 0L) {
                Text(
                    text = stringResource(
                        R.string.v211_next_auto_scan_fmt,
                        dateTimeFormat.format(java.util.Date(state.nextAutoScanMs)),
                    ),
                    style = androidx.compose.ui.text.TextStyle(
                        fontSize = 10.sp, lineHeight = 13.sp,
                    ),
                    color = tokens.textMuted,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

@Composable
private fun ModernThreatsSummary(
    mode: com.appcontrol.pro.ui.v2.state.ThreatsSectionMode,
    malwareCount: Int,
    warningCount: Int,
    checkedCount: Int,
    totalCount: Int,
    onOpenThreats: (() -> Unit)?,
) {
    val tokens = LocalDesignTokens.current
    val scanning = mode ==
        com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.SCANNING_FINDINGS ||
        mode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.SCANNING_NONE_YET
    val partial = mode ==
        com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PARTIAL_FINDINGS ||
        mode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PARTIAL_NONE
    val partialSub = if (totalCount > 0) {
        stringResource(R.string.v213_threats_partial_checked_fmt, checkedCount, totalCount)
    } else {
        stringResource(R.string.v213_threats_partial_rerun)
    }
    when {
        malwareCount > 0 -> DesignSummaryCard(
            icon = Icons.Rounded.BugReport,
            circleColor = tokens.noticeMalwareCircle,
            iconColor = tokens.noticeMalwareIcon,
            title = androidx.compose.ui.res.pluralStringResource(
                R.plurals.v213e_summary_malware_title, malwareCount, malwareCount,
            ),
            subtitle = when {
                scanning -> stringResource(R.string.v213e_summary_scanning_sub)
                partial -> partialSub
                else -> stringResource(R.string.v213e_summary_review_sub)
            },
            onClick = onOpenThreats,
        )
        warningCount > 0 -> DesignSummaryCard(
            icon = Icons.Rounded.WarningAmber,
            circleColor = tokens.noticeWarningCircle,
            iconColor = tokens.noticeWarningIcon,
            title = androidx.compose.ui.res.pluralStringResource(
                R.plurals.v213e_summary_warnings_title, warningCount, warningCount,
            ),
            subtitle = when {
                scanning -> stringResource(R.string.v213e_summary_scanning_sub)
                partial -> partialSub
                else -> stringResource(R.string.v213e_summary_review_sub)
            },
            onClick = onOpenThreats,
        )
        mode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.SCANNING_NONE_YET ->
            DesignSummaryCard(
                icon = Icons.Rounded.DocumentScanner,
                circleColor = tokens.scanPillBg,
                iconColor = tokens.tabActive,
                title = stringResource(R.string.v213_threats_scanning_none_yet),
                subtitle = stringResource(R.string.v213e_summary_scanning_sub),
            )
        mode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PARTIAL_NONE ->
            DesignSummaryCard(
                icon = Icons.Rounded.WarningAmber,
                circleColor = tokens.noticeWarningCircle,
                iconColor = tokens.noticeWarningIcon,
                title = stringResource(R.string.v213_threats_partial_title),
                subtitle = if (totalCount > 0) {
                    stringResource(
                        R.string.v213_threats_partial_none_fmt, checkedCount, totalCount,
                    )
                } else {
                    stringResource(R.string.v213_threats_partial_none_unstarted)
                },
            )
        mode == com.appcontrol.pro.ui.v2.state.ThreatsSectionMode.PROTECTED ->
            DesignSummaryCard(
                icon = Icons.Rounded.CheckCircle,
                circleColor = tokens.noticeSafeCircle,
                iconColor = tokens.noticeSafeIcon,
                title = stringResource(R.string.v213e_summary_protected_title),
                subtitle = stringResource(R.string.v213e_summary_protected_sub),
            )
        else -> DesignSummaryCard(
            icon = Icons.Rounded.DocumentScanner,
            circleColor = tokens.scanPillBg,
            iconColor = tokens.tabActive,
            title = stringResource(R.string.v213e_summary_never_title),
            subtitle = stringResource(R.string.v213e_summary_never_sub),
        )
    }
}

// ---------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------

@Preview(showBackground = true, backgroundColor = 0xFFF3F7FA, heightDp = 1400)
@Composable
private fun DashboardHaloPreview() {
    AmarV2Theme(
        mode = com.appcontrol.pro.ui.v2.state.V2ThemeMode.LIGHT,
    ) {
        DashboardScreen(
            state = DashboardUiState(
                score = 82,
                scanPhase = ScanPhase.DONE,
                lastScanTimeLabel = "Today 18:20",
                lastFullScanMs = 1_764_000_000_000L,
                lastScanAppsChecked = 498,
                dangers = listOf(
                    DangerFinding(
                        id = "1",
                        packageName = "com.example.chat",
                        appName = "Example Chat",
                        title = "Flagged-country server",
                        reason = "This app sends data to a server in a flagged country (CN).",
                        severity = Severity.HIGH,
                        action = DangerAction.RESTRICT_DATA,
                        evidence = "Destination: api.example.cn (CN)",
                        guidance = "Restricting background data stops its background traffic right away.",
                        plainLabel = "Flagged-country servers",
                        cardWhy = "Sends data to api.example.cn in a flagged country.",
                        detailExplanation = "Example Chat sent data to api.example.cn, in a country you flagged.",
                        scorePoints = 12,
                        actionOptions = listOf(
                            ThreatActionOption(
                                action = DangerAction.RESTRICT_DATA,
                                path = com.appcontrol.pro.ui.v2.ActionPath.DIRECT,
                                suggested = true,
                                labelKey = "v214_action_turn_off_bg_data",
                                label = "Open settings to turn off background data",
                            ),
                        ),
                    ),
                ),
                notificationsOffCount = 3,
                batteryDisabledCount = 2,
                dataRestrictedCount = 1,
                trackingEnabled = true,
                monitoringStatus = com.appcontrol.pro.v2.platform.MonitoringStatus.ON,
                monitoringServiceRunning = true,
                trackingFlaggedCount = 1,
                offlineDbReady = true,
                offlineSignatureCount = 13132,
                offlineDbUpdatedMs = 1_764_000_000_000L,
            ),
            onSmartScan = {},
            onDangerAction = { _, _ -> },
            onOpenNotifications = {},
            onOpenBattery = {},
            onOpenData = {},
            onOpenTracking = {},
            onDangerTap = {},
            onIgnoreDangerApp = {},
            onDismissDangerDetail = {},
            onOpenDns = {},
            onOpenSmartRun = {},
            onOpenPermanentDelete = {},
            onOpenThreatHistory = {},
            onMarkNonThreat = {},
            onOpenGlobalVpn = {},
            onOpenSettings = {},
            onGrantUsageAccess = {},
            onGrantNotificationAccess = {},
            onShizukuDownload = {},
            onShizukuStart = {},
            onShizukuAuthorize = {},
            onShizukuManage = {},
        )
    }
}
