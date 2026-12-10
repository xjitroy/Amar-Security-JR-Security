package com.appcontrol.pro.ui.v2.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.ThreatPriority
import com.appcontrol.pro.ui.v2.components.EmptyState
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.SectionHeader
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.theme.innerGeometry
import com.appcontrol.pro.v2.engine.ThreatCategory

/**
 * Full threats list (v2.1.4, Jit 10:50): the dashboard shows
 * only the top pending-action threats; this screen carries
 * every listed threat in the same priority order (malware
 * first, then score impact) with the same compact cards,
 * the same Fix-all row/dialogs and the same Threat Details
 * sheet — nothing is hidden from reach, the dashboard just
 * stays short.
 *
 * Test tags (Worker C render verification):
 *  - all_threats_list / all_threats_empty / all_threats_count
 *  - threat_card* (shared DangerRow tags)
 *  - fix_all_button / fix_all_progress / fix_all_confirm_run
 */
@Composable
internal fun AllThreatsScreen(
    state: DashboardUiState,
    onBack: () -> Unit,
    onDangerAction: (DangerFinding, DangerAction) -> Unit,
    onDangerTap: (DangerFinding) -> Unit,
    onIgnoreDangerApp: () -> Unit,
    onDismissDangerDetail: () -> Unit,
    onMarkNonThreat: (DangerFinding) -> Unit,
    onDismissDashboardActionError: () -> Unit = {},
    onFixAll: () -> Unit = {},
    onFixAllConfirm: () -> Unit = {},
    onFixAllDismissConfirm: () -> Unit = {},
    onDismissFixAllSummary: () -> Unit = {},
    onCancelFixAll: () -> Unit = {},
) {
    // Threat/Review separation (Jit, 9 Dec 2026): network
    // dangers that are not actually blocked move to the
    // Review section below (same card design); scan dangers
    // and blocked network dangers stay Threat.
    val threatFindings = remember(state.displayedDangers) {
        state.displayedDangers.filter { it.networkBlocked != false }
    }
    val reviewFindings = remember(state.displayedDangers) {
        ThreatPriority.ordered(
            state.displayedDangers.filter { it.networkBlocked == false },
        )
    }
    val groups = remember(threatFindings) {
        ThreatPriority.ordered(threatFindings)
            .groupBy { it.category }
            .entries
            .sortedBy { if (it.key == ThreatCategory.MALWARE) 0 else 1 }
            .map { it.key to it.value }
    }
    V2ScreenScaffold(
        title = stringResource(R.string.v214_all_threats_title),
        subtitle = stringResource(
            R.string.v214_all_threats_count_fmt,
            threatFindings.size,
        ),
        onBack = onBack,
    ) { listPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("all_threats_list"),
            contentPadding = listPadding,
            verticalArrangement = Arrangement.spacedBy(
                innerGeometry().cardSpacing,
            ),
        ) {
            if (state.dashboardActionError != null &&
                state.selectedDanger == null
            ) {
                item(key = "all-action-error", contentType = "actionError") {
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
            if (threatFindings.isEmpty() && reviewFindings.isEmpty()) {
                item(key = "all-threats-empty", contentType = "empty") {
                    GlassCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("all_threats_empty"),
                    ) {
                        EmptyState(
                            icon = Icons.Rounded.Shield,
                            title = stringResource(R.string.v214_all_threats_title),
                            message = stringResource(R.string.v214_all_threats_empty),
                        )
                    }
                }
            }
            for ((category, findings) in groups) {
                item(
                    key = "all-category-${category.name}",
                    contentType = "categoryHeader",
                ) {
                    ThreatCategoryHeader(
                        category = category,
                        count = findings.size,
                    )
                }
                items(findings, key = { it.id }, contentType = { "danger" }) { finding ->
                    val stableOnAction = remember(finding) {
                        { onDangerAction(finding, finding.action) }
                    }
                    val stableOnMark = remember(finding) {
                        { onMarkNonThreat(finding) }
                    }
                    val stableOnTap = remember(finding) {
                        { onDangerTap(finding) }
                    }
                    DangerRow(
                        finding = finding,
                        acting = state.actingDangerId == finding.id,
                        highlighted = state.highlightedDangerId == finding.id,
                        onAction = stableOnAction,
                        onMarkNonThreat = stableOnMark,
                        onTap = stableOnTap,
                        // Settled state everywhere (checker D-5):
                        // action-path labels must not disagree
                        // with the dashboard while connecting.
                        shizukuConnected = state.shizukuSettledConnected,
                        modifier = Modifier.animateItem(),
                    )
                }
            }
            // Review section: flagged-not-blocked network
            // items awaiting a decision, same cards (amber
            // Review status comes from the card itself).
            if (reviewFindings.isNotEmpty()) {
                item(key = "review-section", contentType = "categoryHeader") {
                    SectionHeader(
                        title = stringResource(
                            R.string.v216_review_section_title_fmt,
                            reviewFindings.size,
                        ),
                    )
                }
                items(
                    reviewFindings,
                    key = { "review-${it.id}" },
                    contentType = { "danger" },
                ) { finding ->
                    val stableOnAction = remember(finding) {
                        { onDangerAction(finding, finding.action) }
                    }
                    val stableOnMark = remember(finding) {
                        { onMarkNonThreat(finding) }
                    }
                    val stableOnTap = remember(finding) {
                        { onDangerTap(finding) }
                    }
                    DangerRow(
                        finding = finding,
                        acting = state.actingDangerId == finding.id,
                        highlighted = state.highlightedDangerId == finding.id,
                        onAction = stableOnAction,
                        onMarkNonThreat = stableOnMark,
                        onTap = stableOnTap,
                        shizukuConnected = state.shizukuSettledConnected,
                        modifier = Modifier.animateItem(),
                    )
                }
            }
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
    }
}
