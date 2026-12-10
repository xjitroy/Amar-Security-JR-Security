package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.core.animateFloat
import androidx.compose.foundation.BorderStroke
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Flag
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import kotlinx.coroutines.launch
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EmptyState
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.SectionHeader
import com.appcontrol.pro.ui.v2.components.StateChip
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.rememberAnimatedInt
import com.appcontrol.pro.ui.v2.state.NetworkTrackingUiState
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.motionSpringSize
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.v2.vpnmode.DashboardAppRow
import com.appcontrol.pro.v2.vpnmode.DashboardDestination
import com.appcontrol.pro.v2.vpnmode.DashboardStats
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.DestinationStatus
import com.appcontrol.pro.v2.vpnmode.EgressUiState
import com.appcontrol.pro.v2.vpnmode.VpnSessionState
import com.appcontrol.pro.v2.vpnmode.countryFlagEmoji
import java.util.Locale

/** Preset flagged-country choices shown as toggle chips. */

/**
 * Auto-collapse rule for settings sections (Jit, 9 Dec 2026):
 * an expanded section collapses once it has scrolled fully out
 * of view; a visible section never collapses on its own.
 */
internal fun shouldAutoCollapse(expanded: Boolean, itemVisible: Boolean): Boolean =
    expanded && !itemVisible

/**
 * Network Intelligence (v2.1 unified engine): one inspection pipeline,
 * two egress kinds. Monitoring-only egress keeps the phone's IP;
 * Global VPN egress sends the same inspected traffic through a
 * country-locked tunnel. Live per-app rows show threat status;
 * tapping a destination opens detail + block/allow actions.
 *
 * Connect is 100% in-app automatic (free VPN Gate + Riseup sources
 * fetched by the app itself). Country names localize via Locale
 * display names (EN/BN), not hand-written strings.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
/**
 * Network Monitoring place (v2.1.1 UI separation): live per-app traffic
 * rows, threat alerts, monitoring toggle, flagged countries. Global VPN
 * controls live in their own dashboard place ([GlobalVpnScreen]); the
 * engine stays unified — monitoring and threat protection keep running
 * in both modes.
 */
fun NetworkTrackingScreen(
    state: NetworkTrackingUiState,
    egressState: EgressUiState,
    dashboardRows: List<DashboardAppRow>,
    dashboardStats: DashboardStats,
    onBack: () -> Unit,
    onToggleTracking: (Boolean) -> Unit,
    onOpenGlobalVpn: () -> Unit,
    onAllowDestination: (String?, String) -> Unit,
    onBlockDestination: (String?, String) -> Unit,
    onClearDestinationDecision: (String?, String) -> Unit,
    onToggleFlaggedCountry: (String) -> Unit,
    onClearData: () -> Unit,
    onThreatIslandToggle: (Boolean) -> Unit,
    onIslandModeChange: (com.appcontrol.pro.v2.platform.IslandPresentationMode) -> Unit,
    onShowFlagsChange: (Boolean) -> Unit,
    onAddressVisibilityChange: (com.appcontrol.pro.v2.platform.AddressVisibility) -> Unit,
    onUpdateSpeedChange: (com.appcontrol.pro.v2.platform.LiveUpdateSpeed) -> Unit,
    onHideAppNamesChange: (Boolean) -> Unit,
    onHideOnLockScreenChange: (Boolean) -> Unit,
    onShowStatusWordChange: (Boolean) -> Unit,
    onShowBlockedCountChange: (Boolean) -> Unit,
    onIslandTemporarilyOffChange: (Boolean) -> Unit = {},
    onOpenOverlayPermission: () -> Unit,
    onOpenLiveUpdateSettings: () -> Unit,
    onOpenIslandPanel: (String?) -> Unit,
    onOpenIslandPanelForDest: (String) -> Unit = {},
    onSetCountryBlocked: (String, Boolean) -> Unit = { _, _ -> },
    onRemoveAppCountryAllow: (String, String) -> Unit = { _, _ -> },
    modifier: Modifier = Modifier,
) {
    var detail by remember { mutableStateOf<Pair<DashboardAppRow, DashboardDestination>?>(null) }
    val locale = Locale.getDefault()

    // Settings sections collapse by default (Jit, 9 Dec 2026):
    // tap expands, tap again or scrolling past collapses.
    var islandExpanded by rememberSaveable { mutableStateOf(false) }
    var customizeExpanded by rememberSaveable { mutableStateOf(false) }
    val listState = rememberLazyListState()
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    LaunchedEffect(listState) {
        // Auto-collapse arms only after the expanded section's
        // bottom edge has been seen below the viewport
        // midpoint (true immediately after expanding, since
        // the expanded section is tall). It then collapses
        // when the bottom edge crosses back above the
        // midpoint — i.e. the user scrolled well past.
        // Scrolling within the section keeps the bottom edge
        // below the midpoint, and expanding never collapses
        // instantly even if the header sits near the top.
        var armed = false
        snapshotFlow {
            val layout = listState.layoutInfo
            val info = layout.visibleItemsInfo
                .firstOrNull { it.key == "dynamic-island" }
            val bottom = info?.let { it.offset + it.size }
            bottom to layout.viewportSize.height / 2
        }.collect { (bottom, midpoint) ->
            if (!islandExpanded) {
                armed = false
            } else if (bottom != null && bottom > midpoint) {
                armed = true
            } else if (armed && (bottom == null || bottom <= midpoint)) {
                islandExpanded = false
                customizeExpanded = false
                armed = false
            }
        }
    }

    V2ScreenScaffold(
        modifier = modifier,
        title = stringResource(R.string.v211_monitoring_title),
        subtitle = stringResource(R.string.v211_monitoring_subtitle),
        onBack = onBack,
    ) { listPadding ->
        LazyColumn(
            state = listState,
            modifier = Modifier.fillMaxSize(),
            contentPadding = listPadding,
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
        ) {

            item(key = "status") {
                EntranceItem(index = 1) {
                    StatusHero(
                        state = state,
                        egressState = egressState,
                        locale = locale,
                        onToggleTracking = onToggleTracking,
                    )
                }
            }

            // Scroll targets (Jit, 9 Dec 2026): tiles open
            // their lists. Indices: status, stats, protections,
            // live-line, blocked-countries, review-header,
            // review items/empty, blocked-header, blocked
            // items/empty, island, vpn-link, destinations.
            val reviewCountForIndex = dashboardRows.sumOf { it.reviewCount }
            val blockedCountForIndex = dashboardRows.sumOf { it.threatCount }
            val reviewSectionIndex = 5
            val blockedSectionIndex = reviewSectionIndex + 1 +
                maxOf(reviewCountForIndex, 1)
            val destinationsIndex = blockedSectionIndex + 1 +
                maxOf(blockedCountForIndex, 1) + 2

            item(key = "stats") {
                EntranceItem(index = 2) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.height(IntrinsicSize.Max),
                    ) {
                        StatCard(
                            value = dashboardStats.activeApps,
                            label = stringResource(R.string.vpnmode_stat_apps),
                            subtitle = stringResource(R.string.v216_tile_past_week),
                            onClick = {
                                scope.launch {
                                    listState.animateScrollToItem(destinationsIndex)
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("stat_active_apps"),
                        )
                        StatCard(
                            value = dashboardStats.connections,
                            label = stringResource(R.string.vpnmode_stat_connections),
                            subtitle = stringResource(R.string.v216_tile_past_week),
                            onClick = {
                                scope.launch {
                                    listState.animateScrollToItem(destinationsIndex)
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("stat_connections"),
                        )
                        StatCard(
                            value = dashboardStats.threatAlerts,
                            label = stringResource(R.string.vpnmode_stat_alerts),
                            subtitle = stringResource(
                                R.string.v216_tile_blocked_today_fmt,
                                state.blockedTodayCount,
                            ),
                            highlight = dashboardStats.threatAlerts > 0,
                            onClick = {
                                scope.launch {
                                    listState.animateScrollToItem(blockedSectionIndex)
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("stat_threats"),
                        )
                        // Review: flagged-not-blocked awaiting a
                        // decision (Jit, 9 Dec 2026). Tap scrolls
                        // to the Review section.
                        StatCard(
                            value = dashboardStats.reviewAlerts,
                            label = stringResource(R.string.v216_stat_review),
                            subtitle = if (dashboardStats.reviewAlerts > 0) {
                                stringResource(R.string.v216_tile_waiting)
                            } else {
                                stringResource(R.string.v216_tile_all_clear)
                            },
                            highlight = dashboardStats.reviewAlerts > 0,
                            reviewHighlight = true,
                            onClick = {
                                scope.launch {
                                    listState.animateScrollToItem(reviewSectionIndex)
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("stat_review"),
                        )
                    }
                }
            }

            item(key = "protections") {
                EntranceItem(index = 3) {
                    ProtectionsCard(
                        monitoringActive = state.trackingEnabled,
                        protectionsActive = state.protectionsActive,
                        threatsBlocked = state.threatsBlockedCount,
                        ticker = true,
                    )
                }
            }

            // Live line (Jit, 9 Dec 2026): the same live line as
            // the island + notification, inside the screen below
            // Inbuilt protections — latest app, flag, IP/domain
            // and Safe/Risky/Danger, updating live. Tap opens
            // the interactive panel.
            item(key = "live-line") {
                EntranceItem(index = 4) {
                    LiveLineCard(
                        monitoringActive = state.trackingEnabled,
                        onOpenIslandPanelForDest = onOpenIslandPanelForDest,
                    )
                }
            }

            // Blocked countries (Jit, 9 Dec 2026): right below
            // the live feed, where blocked rows are seen.
            item(key = "blocked-countries") {
                EntranceItem(index = 4) {
                    BlockedCountriesSection(
                        blockState = state.countryBlockState,
                        blockedCounts = state.countryBlockedCounts,
                        appAllows = state.appCountryAllows,
                        monitoringActive = state.trackingEnabled,
                        onSetCountryBlocked = onSetCountryBlocked,
                        onRemoveAppAllow = onRemoveAppCountryAllow,
                    )
                }
            }

            // Review (Jit, 9 Dec 2026): flagged-not-blocked
            // destinations awaiting a decision, same card
            // design as threats (amber Review status).
            val reviewDestinations = dashboardRows.flatMap { row ->
                row.destinations.filter { it.isReview }.map { row to it }
            }
            item(key = "review-header") {
                SectionHeader(
                    title = stringResource(
                        R.string.v216_review_section_title_fmt,
                        reviewDestinations.size,
                    ),
                )
            }
            if (reviewDestinations.isEmpty()) {
                item(key = "review-empty") {
                    CalmEmptyCard(
                        text = stringResource(R.string.v216_review_empty),
                        testTag = "review_empty",
                    )
                }
            } else {
                items(
                    reviewDestinations,
                    key = { "review-${it.second.host}|${it.second.ip}" },
                    contentType = { "reviewCard" },
                ) { (row, destination) ->
                    NetworkDecisionCard(
                        row = row,
                        destination = destination,
                        onTap = {
                            onOpenIslandPanelForDest(
                                com.appcontrol.pro.v2.platform.liveDestKey(
                                    destination.host, destination.ip,
                                ),
                            )
                        },
                        modifier = Modifier.animateItem(),
                    )
                }
            }

            // Blocked (Threat): destinations actually blocked.
            val blockedDestinations = dashboardRows.flatMap { row ->
                row.destinations.filter { it.isThreat }.map { row to it }
            }
            item(key = "blocked-header") {
                SectionHeader(
                    title = stringResource(
                        R.string.v216_blocked_section_title_fmt,
                        blockedDestinations.size,
                    ),
                )
            }
            if (blockedDestinations.isEmpty()) {
                item(key = "blocked-empty") {
                    CalmEmptyCard(
                        text = stringResource(R.string.v216_blocked_empty),
                        testTag = "blocked_empty",
                    )
                }
            } else {
                items(
                    blockedDestinations,
                    key = { "blocked-${it.second.host}|${it.second.ip}" },
                    contentType = { "blockedCard" },
                ) { (row, destination) ->
                    NetworkDecisionCard(
                        row = row,
                        destination = destination,
                        onTap = {
                            onOpenIslandPanelForDest(
                                com.appcontrol.pro.v2.platform.liveDestKey(
                                    destination.host, destination.ip,
                                ),
                            )
                        },
                        modifier = Modifier.animateItem(),
                    )
                }
            }

            item(key = "dynamic-island") {
                EntranceItem(index = 4) {
                    DynamicIslandSection(
                        state = state,
                        expanded = islandExpanded,
                        onExpandedChange = { islandExpanded = it },
                        customizeExpanded = customizeExpanded,
                        onCustomizeExpandedChange = { customizeExpanded = it },
                        onThreatIslandToggle = onThreatIslandToggle,
                        onIslandModeChange = onIslandModeChange,
                        onShowFlagsChange = onShowFlagsChange,
                        onAddressVisibilityChange = onAddressVisibilityChange,
                        onUpdateSpeedChange = onUpdateSpeedChange,
                        onHideAppNamesChange = onHideAppNamesChange,
                        onHideOnLockScreenChange = onHideOnLockScreenChange,
                        onShowStatusWordChange = onShowStatusWordChange,
                        onShowBlockedCountChange = onShowBlockedCountChange,
                        onOpenOverlayPermission = onOpenOverlayPermission,
                        onOpenLiveUpdateSettings = onOpenLiveUpdateSettings,
                        onIslandTemporarilyOffChange = onIslandTemporarilyOffChange,
                    )
                }
            }

            item(key = "global-vpn-link") {
                EntranceItem(index = 4) {
                    GlobalVpnLinkCard(
                        egressState = egressState,
                        locale = locale,
                        onOpenGlobalVpn = onOpenGlobalVpn,
                    )
                }
            }

            item(key = "destinations-header") {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    SectionHeader(
                        title = stringResource(R.string.vpnmode_live_title),
                        modifier = Modifier.weight(1f),
                    )
                    if (dashboardRows.isNotEmpty()) {
                        val clearInteraction = remember { MutableInteractionSource() }
                        TextButton(
                            onClick = onClearData,
                            interactionSource = clearInteraction,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .pressScale(interactionSource = clearInteraction),
                        ) {
                            Icon(Icons.Rounded.DeleteSweep, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(stringResource(R.string.v2_tracking_clear))
                        }
                    }
                }
            }

            if (dashboardRows.isEmpty()) {
                item(key = "empty") {
                    EntranceItem(index = 5, modifier = Modifier.animateItem()) {
                        GlassCard(modifier = Modifier.fillMaxWidth()) {
                            EmptyState(
                            icon = Icons.Rounded.Radar,
                            title = stringResource(
                                if (state.trackingEnabled) {
                                    R.string.v2_tracking_empty_on_title
                                } else {
                                    R.string.v2_tracking_empty_off_title
                                },
                            ),
                            message = stringResource(
                                if (state.trackingEnabled) {
                                    R.string.v2_tracking_empty_on_sub
                                } else {
                                    R.string.v2_tracking_empty_off_sub
                                },
                            ),
                            )
                        }
                    }
                }
            } else {
                items(dashboardRows, key = { it.packageName }, contentType = { "trackingApp" }) { row ->
                    DashboardAppCard(
                        row = row,
                        locale = locale,
                        onDestinationTap = { destination -> detail = row to destination },
                        modifier = Modifier.animateItem(),
                    )
                }
            }

            item(key = "limits") {
                EntranceItem(index = 6, modifier = Modifier.animateItem()) {
                    TrackingLimitsCard()
                }
            }
        }
    }

    detail?.let { (row, destination) ->
        val sheetState = rememberModalBottomSheetState()
        ModalBottomSheet(
            onDismissRequest = { detail = null },
            sheetState = sheetState,
            containerColor = MaterialTheme.colorScheme.surface,
            scrimColor = MaterialTheme.colorScheme.scrim.copy(alpha = 0.36f),
            shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().sheetShape(),
        ) {
            DestinationDetail(
                row = row,
                destination = destination,
                locale = locale,
                onAllow = {
                    onAllowDestination(destination.host, destination.ip)
                    detail = null
                },
                onBlock = {
                    onBlockDestination(destination.host, destination.ip)
                    detail = null
                },
                onClearDecision = {
                    onClearDestinationDecision(destination.host, destination.ip)
                    detail = null
                },
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Live line (in-screen mirror of the island + notification live line)
// ---------------------------------------------------------------------------

/**
 * The live line inside Network Monitoring (Jit, 9 Dec 2026):
 * the same content the island pill and the protection
 * notification show — latest app (icon + name), flag,
 * IP/domain and Safe/Risky/Danger — built from the same
 * [com.appcontrol.pro.v2.platform.LiveIsland] state and content
 * builder, so all three surfaces always agree. Tap opens the
 * interactive island panel.
 */
@Composable
private fun LiveLineCard(
    monitoringActive: Boolean,
    onOpenIslandPanelForDest: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val feed by com.appcontrol.pro.v2.platform.LiveIsland.feed
        .collectAsStateWithLifecycle()
    val render by com.appcontrol.pro.v2.platform.LiveIsland.render
        .collectAsStateWithLifecycle()
    val islandState by com.appcontrol.pro.v2.platform.LiveIsland.state
        .collectAsStateWithLifecycle()
    val context = LocalContext.current
    val strings = remember(context) {
        com.appcontrol.pro.v2.platform.AndroidLiveIslandStrings(context)
    }
    val badge = when (val s = islandState) {
        is com.appcontrol.pro.v2.platform.LiveIslandUiState.Live -> s.badge
        is com.appcontrol.pro.v2.platform.LiveIslandUiState.AllowedTransient -> s.badge
        is com.appcontrol.pro.v2.platform.LiveIslandUiState.Warning ->
            if (s.reviewCount > 0) {
                com.appcontrol.pro.v2.platform.LiveBadgeState(
                    s.reviewCount, s.reviewTopEntryKey ?: s.entry.key, false,
                )
            } else {
                null
            }
        else -> null
    }
    val motionScale = rememberMotionScale()
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    val danger = islandState is com.appcontrol.pro.v2.platform.LiveIslandUiState.Warning ||
        badge != null
    val dotColor = when {
        !monitoringActive -> MaterialTheme.colorScheme.onSurfaceVariant
        danger -> ScoreColors.Critical
        else -> ScoreColors.Good
    }
    val dotAlpha = if (monitoringActive && motionScale > 0f) {
        val transition = androidx.compose.animation.core.rememberInfiniteTransition(
            label = "liveDotPulse",
        )
        val alpha by transition.animateFloat(
            initialValue = 0.35f,
            targetValue = 1f,
            animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                animation = androidx.compose.animation.core.tween(900),
                repeatMode = androidx.compose.animation.core.RepeatMode.Reverse,
            ),
            label = "liveDotAlpha",
        )
        alpha
    } else {
        1f
    }

    GlassCard(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(dotColor.copy(alpha = dotAlpha)),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = stringResource(R.string.v215_live_card_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                if (badge != null) {
                    LiveStatusChip(
                        label = strings.dangerBadge(badge.count),
                        vivid = ScoreColors.Warning,
                        textColor = ScoreColors.warningText(isDark),
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            LiveFeedBox(
                entries = feed,
                monitoringActive = monitoringActive,
                options = render.displayOptions,
                strings = strings,
                onRowTap = onOpenIslandPanelForDest,
            )
            if (monitoringActive && feed.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stringResource(R.string.v215_live_card_tap_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/**
 * Compact live feed (Jit, 9 Dec 2026): recent destinations
 * newest-first in small terminal-style rows — time, app,
 * flag + country, host/IP, status. Blocked rows are red
 * and tappable to the decision panel. Fixed-height box
 * with internal scroll; new entries slide in at the top.
 */
enum class FeedFilter { ALL, BLOCKED, REVIEW, SAFE }

/** Rows shown in the fixed-height live feed box. */
private const val FEED_VISIBLE_ROWS = 6

@Composable
internal fun LiveFeedBox(
    entries: List<com.appcontrol.pro.v2.platform.LiveFeedEntry>,
    monitoringActive: Boolean,
    options: com.appcontrol.pro.v2.platform.LiveDisplayOptions,
    strings: com.appcontrol.pro.v2.platform.LiveIslandStrings,
    onRowTap: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    // Feed filters (Jit, 9 Dec 2026): filtering never stops
    // the live updates — new rows keep arriving underneath.
    var filter by remember { mutableStateOf(FeedFilter.ALL) }
    val visible = entries.filter { entry ->
        when (filter) {
            FeedFilter.ALL -> true
            FeedFilter.BLOCKED -> entry.verdict ==
                com.appcontrol.pro.v2.platform.LiveVerdict.RISKY_BLOCKED ||
                entry.verdict ==
                com.appcontrol.pro.v2.platform.LiveVerdict.FLAGGED_BLOCKED ||
                entry.verdict ==
                com.appcontrol.pro.v2.platform.LiveVerdict.USER_BLOCKED
            FeedFilter.REVIEW -> entry.verdict ==
                com.appcontrol.pro.v2.platform.LiveVerdict.RISKY_UNBLOCKED
            FeedFilter.SAFE -> entry.verdict ==
                com.appcontrol.pro.v2.platform.LiveVerdict.NORMAL ||
                entry.verdict ==
                com.appcontrol.pro.v2.platform.LiveVerdict.USER_ALLOWED
        }
    }
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.testTag("live_feed_filters"),
        ) {
            FeedFilter.entries.forEach { option ->
                val selected = filter == option
                val label = stringResource(
                    when (option) {
                        FeedFilter.ALL -> R.string.v216_feed_filter_all
                        FeedFilter.BLOCKED -> R.string.v216_feed_filter_blocked
                        FeedFilter.REVIEW -> R.string.v216_feed_filter_review
                        FeedFilter.SAFE -> R.string.v216_feed_filter_safe
                    },
                )
                FilterChip(
                    selected = selected,
                    onClick = { filter = option },
                    label = { Text(label) },
                    modifier = Modifier
                        .heightIn(min = 36.dp)
                        .testTag("feed_filter_${option.name.lowercase()}"),
                )
            }
        }
        Spacer(Modifier.height(8.dp))
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(168.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
            .border(
                1.dp,
                MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
                RoundedCornerShape(14.dp),
            )
            .testTag("live_feed_box"),
    ) {
        when {
            !monitoringActive -> {
                Text(
                    text = stringResource(R.string.v215_live_card_off),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(12.dp),
                )
            }
            visible.isEmpty() -> {
                Text(
                    text = strings.placeholderText(),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(12.dp),
                )
            }
            else -> {
                // Latest rows, auto-trimmed (Jit: internal
                // scroll OR auto-trim). A plain column avoids
                // the nested same-direction scroll trap and
                // keeps the box height fixed.
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(vertical = 4.dp),
                ) {
                    visible.take(FEED_VISIBLE_ROWS).forEach { entry ->
                        LiveFeedRow(
                            entry = entry,
                            options = options,
                            strings = strings,
                            isDark = isDark,
                            onTap = { onRowTap(entry.destKey) },
                        )
                    }
                    if (visible.size > FEED_VISIBLE_ROWS) {
                        Text(
                            text = stringResource(
                                R.string.v216_feed_more_fmt,
                                visible.size - FEED_VISIBLE_ROWS,
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        }
    }
    }
}

@Composable
private fun LiveFeedRow(
    entry: com.appcontrol.pro.v2.platform.LiveFeedEntry,
    options: com.appcontrol.pro.v2.platform.LiveDisplayOptions,
    strings: com.appcontrol.pro.v2.platform.LiveIslandStrings,
    isDark: Boolean,
    onTap: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val blocked = entry.verdict in setOf(
        com.appcontrol.pro.v2.platform.LiveVerdict.RISKY_BLOCKED,
        com.appcontrol.pro.v2.platform.LiveVerdict.FLAGGED_BLOCKED,
        com.appcontrol.pro.v2.platform.LiveVerdict.USER_BLOCKED,
    )
    val review = entry.verdict ==
        com.appcontrol.pro.v2.platform.LiveVerdict.RISKY_UNBLOCKED
    val timeFormat = remember {
        java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)
    }
    val interaction = remember { MutableInteractionSource() }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 30.dp)
            .testTag(
                if (blocked) "live_feed_row_blocked_${entry.destKey}"
                else "live_feed_row_${entry.destKey}",
            )
            .background(
                when {
                    blocked -> ScoreColors.Critical.copy(alpha = 0.10f)
                    review -> ScoreColors.Warning.copy(alpha = 0.10f)
                    else -> androidx.compose.ui.graphics.Color.Transparent
                },
            )
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .clickable(interactionSource = interaction, indication = null) { onTap() }
            .padding(horizontal = 10.dp, vertical = 3.dp),
    ) {
        Text(
            text = timeFormat.format(java.util.Date(entry.lastSeenMs)),
            style = MaterialTheme.typography.labelSmall.copy(
                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
            ),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
        Spacer(Modifier.width(7.dp))
        if (entry.packageName != null) {
            AppIcon(
                packageName = entry.packageName,
                appName = entry.appLabel ?: entry.packageName,
                size = 16.dp,
            )
            Spacer(Modifier.width(5.dp))
        }
        if (blocked) {
            Text(
                text = "⚠",
                style = MaterialTheme.typography.labelSmall,
                color = ScoreColors.criticalText(isDark),
            )
            Spacer(Modifier.width(4.dp))
        }
        Text(
            text = if (options.hideAppNames) {
                strings.unknownApp()
            } else {
                entry.appLabel ?: strings.unknownApp()
            },
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1.2f),
        )
        val flag = com.appcontrol.pro.v2.platform.LiveIslandContentBuilder
            .flagOf(entry.countryCode, options)
        Text(
            text = listOf(flag, strings.countryName(entry.countryCode))
                .filter { it.isNotBlank() }.joinToString(" "),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        // Real host/IP when known and visible; omitted (never
        // placeholder text) when hidden or unknown.
        val address = when (options.addressVisibility) {
            com.appcontrol.pro.v2.platform.AddressVisibility.FULL ->
                entry.host ?: entry.ip.takeIf { it.isNotBlank() }
            com.appcontrol.pro.v2.platform.AddressVisibility.DOMAIN_ONLY -> entry.host
            com.appcontrol.pro.v2.platform.AddressVisibility.HIDDEN -> null
        }
        if (address != null) {
            Text(
                text = address,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                ),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1.2f),
            )
        }
        Spacer(Modifier.width(6.dp))
        val (chipLabel, chipVivid, chipText) = when (entry.verdict) {
            com.appcontrol.pro.v2.platform.LiveVerdict.NORMAL -> Triple(
                strings.statusSafe(), ScoreColors.Good, ScoreColors.goodText(isDark),
            )
            com.appcontrol.pro.v2.platform.LiveVerdict.USER_ALLOWED -> Triple(
                strings.statusAllowed(), MaterialTheme.colorScheme.primary,
                MaterialTheme.colorScheme.primary,
            )
            com.appcontrol.pro.v2.platform.LiveVerdict.RISKY_UNBLOCKED -> Triple(
                strings.statusReview(), ScoreColors.Warning,
                ScoreColors.warningText(isDark),
            )
            else -> Triple(
                strings.statusBlocked(), ScoreColors.Critical,
                ScoreColors.criticalText(isDark),
            )
        }
        LiveStatusChip(label = chipLabel, vivid = chipVivid, textColor = chipText)
    }
}

@Composable
private fun LiveStatusChip(
    label: String,
    vivid: androidx.compose.ui.graphics.Color,
    textColor: androidx.compose.ui.graphics.Color,
) {
    Box(
        modifier = Modifier
            .widthIn(max = 160.dp)
            .clip(RoundedCornerShape(50))
            .background(vivid.copy(alpha = 0.16f))
            .padding(horizontal = 9.dp, vertical = 4.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = textColor,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

// ---------------------------------------------------------------------------
// Protections status (shared with the Global VPN place)
// ---------------------------------------------------------------------------

/**
 * Inbuilt protections status (v2.1.2 single-source): Threat
 * protection and Browser protection enforce whenever the unified
 * service runs — monitoring-only mode and Global VPN mode alike,
 * including while traffic tracking is paused under an active tunnel.
 * The Monitoring row reflects tracking itself.
 */
/**
 * Protections ticker timing (Jit, 9 Dec 2026): first entry
 * shows the full list for ~18 s, then compacts to one
 * protection at a time (cycling); a tap re-expands for
 * ~12 s. Pure constants/logic so the timing is unit-tested.
 */
internal object ProtectionsTickerLogic {
    const val FIRST_EXPAND_MS: Long = 18_000L
    const val RE_EXPAND_MS: Long = 12_000L
    const val CYCLE_MS: Long = 2_500L

    fun autoCollapseDelayMs(firstEntry: Boolean): Long =
        if (firstEntry) FIRST_EXPAND_MS else RE_EXPAND_MS

    fun nextCycleIndex(current: Int, count: Int): Int =
        if (count <= 0) 0 else (current + 1) % count

    /** The ticker runs only while protection is actually on. */
    fun tickerActive(
        monitoringActive: Boolean,
        protectionsActive: Boolean,
    ): Boolean = monitoringActive || protectionsActive

    /** Reduced motion: static compact summary, no cycling. */
    fun staticSummary(motionScale: Float): Boolean = motionScale <= 0f
}

@Composable
internal fun ProtectionsCard(
    monitoringActive: Boolean,
    protectionsActive: Boolean,
    threatsBlocked: Int,
    modifier: Modifier = Modifier,
    ticker: Boolean = false,
) {
    val motionScale = rememberMotionScale()
    val tickerOn = ticker &&
        ProtectionsTickerLogic.tickerActive(monitoringActive, protectionsActive)
    // First entry: expanded (Jit, 9 Dec 2026), auto-compacts
    // after ~18 s; later taps expand for ~12 s.
    var expanded by rememberSaveable { mutableStateOf(true) }
    var expandGeneration by rememberSaveable { mutableStateOf(0) }
    var cycleIndex by rememberSaveable { mutableStateOf(0) }
    val showExpanded = !tickerOn || expanded
    LaunchedEffect(tickerOn, expanded, expandGeneration) {
        if (tickerOn && expanded) {
            kotlinx.coroutines.delay(
                ProtectionsTickerLogic.autoCollapseDelayMs(
                    firstEntry = expandGeneration == 0,
                ),
            )
            expanded = false
        }
    }
    LaunchedEffect(tickerOn, showExpanded, motionScale) {
        if (tickerOn && !showExpanded &&
            !ProtectionsTickerLogic.staticSummary(motionScale)
        ) {
            while (true) {
                kotlinx.coroutines.delay(ProtectionsTickerLogic.CYCLE_MS)
                cycleIndex = ProtectionsTickerLogic.nextCycleIndex(cycleIndex, 3)
            }
        }
    }
    val labels = listOf(
        stringResource(R.string.v211_protection_monitoring) to monitoringActive,
        stringResource(R.string.v211_protection_threat) to protectionsActive,
        stringResource(R.string.v211_protection_browser) to protectionsActive,
    )
    GlassCard(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = if (tickerOn) {
                    Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clickable(
                            role = androidx.compose.ui.semantics.Role.Button,
                        ) {
                            if (expanded) {
                                expanded = false
                            } else {
                                expandGeneration++
                                expanded = true
                            }
                        }
                        .testTag("protections_header")
                } else {
                    Modifier
                },
            ) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.v211_protections_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                if (tickerOn) {
                    Icon(
                        imageVector = if (showExpanded) {
                            Icons.Rounded.ExpandLess
                        } else {
                            Icons.Rounded.ExpandMore
                        },
                        contentDescription = stringResource(
                            if (showExpanded) {
                                R.string.v215_section_collapse
                            } else {
                                R.string.v215_section_expand
                            },
                        ),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(22.dp),
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            if (showExpanded) {
                Column(modifier = Modifier.testTag("protections_expanded")) {
                    labels.forEach { (label, active) ->
                        ProtectionRow(label = label, active = active)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = if (threatsBlocked > 0) {
                            androidx.compose.ui.res.pluralStringResource(
                                R.plurals.v211_protections_blocked,
                                threatsBlocked, threatsBlocked,
                            )
                        } else {
                            stringResource(R.string.v211_protections_blocked_none)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (!protectionsActive) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.v211_protections_off_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else if (!monitoringActive) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.v212_protections_paused_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            } else {
                // Compact (Jit, 9 Dec 2026): one protection at
                // a time, cycling with a smooth transition;
                // reduced motion shows a static summary line.
                Column(modifier = Modifier.testTag("protections_compact")) {
                    if (ProtectionsTickerLogic.staticSummary(motionScale)) {
                        Text(
                            text = labels.joinToString(" · ") { it.first },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    } else {
                        AnimatedContent(
                            targetState = cycleIndex,
                            transitionSpec = {
                                (androidx.compose.animation.fadeIn(
                                    motionTween(
                                        MotionTokens.DurationStandard,
                                        motionScale,
                                    ),
                                ) + androidx.compose.animation.slideInVertically(
                                    motionTween(
                                        MotionTokens.DurationStandard,
                                        motionScale,
                                    ),
                                ) { it / 3 }) togetherWith
                                    androidx.compose.animation.fadeOut(
                                        motionTween(
                                            MotionTokens.DurationStandard,
                                            motionScale,
                                        ),
                                    )
                            },
                            label = "protectionCycle",
                        ) { index ->
                            val (label, active) = labels[index]
                            ProtectionRow(label = label, active = active)
                        }
                        Spacer(Modifier.height(6.dp))
                        Row(
                            horizontalArrangement =
                                androidx.compose.foundation.layout.Arrangement
                                    .spacedBy(6.dp),
                        ) {
                            labels.indices.forEach { index ->
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(
                                            if (index == cycleIndex) {
                                                MaterialTheme.colorScheme.primary
                                            } else {
                                                MaterialTheme.colorScheme
                                                    .surfaceVariant
                                            },
                                        ),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ProtectionRow(label: String, active: Boolean) {
    val motionScale = rememberMotionScale()
    val iconColor by animateColorAsState(
        targetValue = if (active) {
            ScoreColors.Good
        } else {
            MaterialTheme.colorScheme.onSurfaceVariant
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "protectionIconColor",
    )
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
    ) {
        Icon(
            imageVector = Icons.Rounded.CheckCircle,
            contentDescription = null,
            tint = iconColor,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = if (active) {
                MaterialTheme.colorScheme.onSurface
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(8.dp))
        StateChip(
            label = stringResource(if (active) R.string.v2_state_on else R.string.v2_state_off),
            active = active,
        )
    }
}

/**
 * Dynamic Island section (v2.1.4 Worker K, spec §3/§10): the two
 * completely separate island systems side by side so they are
 * never confused —
 *  1. Threat island alerts (danger/malicious 10 s alerts),
 *  2. Live Monitoring Island (persistent live connection line)
 *     with its presentation mode (Automatic default) and
 *     customization.
 * Either switch never affects the other. The overlay permission
 * is explained and requested only when the custom path is
 * actually needed.
 */
@Composable
private fun DynamicIslandSection(
    state: NetworkTrackingUiState,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    customizeExpanded: Boolean,
    onCustomizeExpandedChange: (Boolean) -> Unit,
    onThreatIslandToggle: (Boolean) -> Unit,
    onIslandModeChange: (com.appcontrol.pro.v2.platform.IslandPresentationMode) -> Unit,
    onShowFlagsChange: (Boolean) -> Unit,
    onAddressVisibilityChange: (com.appcontrol.pro.v2.platform.AddressVisibility) -> Unit,
    onUpdateSpeedChange: (com.appcontrol.pro.v2.platform.LiveUpdateSpeed) -> Unit,
    onHideAppNamesChange: (Boolean) -> Unit,
    onHideOnLockScreenChange: (Boolean) -> Unit,
    onShowStatusWordChange: (Boolean) -> Unit,
    onShowBlockedCountChange: (Boolean) -> Unit,
    onOpenOverlayPermission: () -> Unit,
    onOpenLiveUpdateSettings: () -> Unit,
    onIslandTemporarilyOffChange: (Boolean) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val motionScale = rememberMotionScale()
    val headerInteraction = remember { MutableInteractionSource() }
    val expandStateDescription = stringResource(
        if (expanded) R.string.v215_section_collapse else R.string.v215_section_expand,
    )
    GlassCard(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            // Collapsible settings section (Jit, 9 Dec 2026):
            // collapsed by default; tap expands, tap again or
            // scrolling past collapses (screen-level watcher).
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .testTag("dynamic_island_header")
                    .semantics {
                        role = Role.Button
                        stateDescription = expandStateDescription
                    }
                    .pressScale(scale = 0.99f, interactionSource = headerInteraction)
                    .clickable(interactionSource = headerInteraction, indication = null) {
                        onExpandedChange(!expanded)
                    },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.v214_live_island_section_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    if (!expanded) {
                        Text(
                            text = stringResource(
                                when (state.islandPresentation) {
                                    com.appcontrol.pro.v2.platform.IslandPresentation.NATIVE ->
                                        R.string.v214_live_island_status_native
                                    com.appcontrol.pro.v2.platform.IslandPresentation.CUSTOM ->
                                        R.string.v214_live_island_status_custom
                                    com.appcontrol.pro.v2.platform.IslandPresentation.NOTIFICATION ->
                                        R.string.v214_live_island_status_notification
                                    com.appcontrol.pro.v2.platform.IslandPresentation.OFF ->
                                        R.string.v214_live_island_status_off
                                },
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Icon(
                    imageVector = if (expanded) {
                        Icons.Rounded.ExpandLess
                    } else {
                        Icons.Rounded.ExpandMore
                    },
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(24.dp),
                )
            }
            AnimatedVisibility(
                visible = expanded,
                enter = fadeIn(
                    motionTween(MotionTokens.DurationStandard, motionScale),
                ) + expandVertically(motionSpringSize(motionScale)),
                exit = fadeOut(
                    motionTween(MotionTokens.DurationFast, motionScale),
                ) + shrinkVertically(
                    motionTween(MotionTokens.DurationFast, motionScale),
                ),
            ) {
                Column {
                    Spacer(Modifier.height(12.dp))

            // System 1: threat island alerts.
            IslandToggleRow(
                title = stringResource(R.string.v214_live_island_threat_toggle_title),
                subtitle = stringResource(R.string.v214_live_island_threat_toggle_sub),
                checked = state.threatIslandEnabled,
                testTag = "island_threat_toggle",
                onToggle = onThreatIslandToggle,
            )

            Spacer(Modifier.height(12.dp))

            // Island display on/off (Jit, 9 Dec 2026): the
            // same switch as the notification's Turn off/on
            // island button — one state, both places.
            IslandToggleRow(
                title = stringResource(R.string.v216_island_display_title),
                subtitle = stringResource(R.string.v216_island_display_sub),
                checked = !state.islandTemporarilyOff,
                testTag = "island_display_toggle",
                onToggle = { onIslandTemporarilyOffChange(!it) },
            )

            Spacer(Modifier.height(16.dp))
            HorizontalDivider()
            Spacer(Modifier.height(16.dp))

            // System 2: live monitoring island + presentation mode.
            Text(
                text = stringResource(R.string.v214_live_island_live_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = stringResource(R.string.v214_live_island_live_sub),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            com.appcontrol.pro.v2.platform.IslandPresentationMode.entries.forEach { mode ->
                IslandModeRow(
                    label = stringResource(
                        when (mode) {
                            com.appcontrol.pro.v2.platform.IslandPresentationMode.AUTOMATIC ->
                                R.string.v214_live_island_mode_automatic
                            com.appcontrol.pro.v2.platform.IslandPresentationMode.NATIVE ->
                                R.string.v214_live_island_mode_native
                            com.appcontrol.pro.v2.platform.IslandPresentationMode.CUSTOM ->
                                R.string.v214_live_island_mode_custom
                            com.appcontrol.pro.v2.platform.IslandPresentationMode.NOTIFICATION ->
                                R.string.v214_live_island_mode_notification
                            com.appcontrol.pro.v2.platform.IslandPresentationMode.OFF ->
                                R.string.v214_live_island_mode_off
                        },
                    ),
                    selected = state.islandMode == mode,
                    testTag = "island_mode_${mode.name.lowercase()}",
                    onSelect = { onIslandModeChange(mode) },
                )
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(
                    when (state.islandPresentation) {
                        com.appcontrol.pro.v2.platform.IslandPresentation.NATIVE ->
                            R.string.v214_live_island_status_native
                        com.appcontrol.pro.v2.platform.IslandPresentation.CUSTOM ->
                            R.string.v214_live_island_status_custom
                        com.appcontrol.pro.v2.platform.IslandPresentation.NOTIFICATION ->
                            R.string.v214_live_island_status_notification
                        com.appcontrol.pro.v2.platform.IslandPresentation.OFF ->
                            R.string.v214_live_island_status_off
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("live_island_status"),
            )
            if (state.islandNativePreferred) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.v214_live_island_status_native_preferred),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("live_island_native_preferred"),
                )
            }
            if (state.islandSystemOff) {
                Spacer(Modifier.height(4.dp))
                val settingsInteraction = remember { MutableInteractionSource() }
                TextButton(
                    onClick = onOpenLiveUpdateSettings,
                    interactionSource = settingsInteraction,
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("live_island_system_settings")
                        .pressScale(interactionSource = settingsInteraction),
                ) {
                    Text(stringResource(R.string.v214_live_island_open_system_setting))
                }
            }
            if (state.islandNeedsOverlayPermission) {
                Spacer(Modifier.height(12.dp))
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(
                            text = stringResource(
                                R.string.v214_live_island_overlay_permission_title,
                            ),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(
                                R.string.v214_live_island_overlay_permission_body,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                        Spacer(Modifier.height(8.dp))
                        val overlayInteraction = remember { MutableInteractionSource() }
                        TextButton(
                            onClick = onOpenOverlayPermission,
                            interactionSource = overlayInteraction,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("island_overlay_permission_button")
                                .pressScale(interactionSource = overlayInteraction),
                        ) {
                            Text(
                                stringResource(
                                    R.string.v214_live_island_overlay_permission_button,
                                ),
                            )
                        }
                    }
                }
            }

            if (state.islandMode != com.appcontrol.pro.v2.platform
                    .IslandPresentationMode.OFF
            ) {
                Spacer(Modifier.height(16.dp))
                HorizontalDivider()
                Spacer(Modifier.height(4.dp))
                // Nested collapsible (Jit, 9 Dec 2026): the
                // customization options stay folded until tapped.
                val customizeInteraction = remember { MutableInteractionSource() }
                val customizeStateDescription = stringResource(
                    if (customizeExpanded) {
                        R.string.v215_section_collapse
                    } else {
                        R.string.v215_section_expand
                    },
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("island_customize_header")
                        .semantics {
                            role = Role.Button
                            stateDescription = customizeStateDescription
                        }
                        .pressScale(scale = 0.99f, interactionSource = customizeInteraction)
                        .clickable(
                            interactionSource = customizeInteraction,
                            indication = null,
                        ) { onCustomizeExpandedChange(!customizeExpanded) },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.v214_live_island_customize_title),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    Icon(
                        imageVector = if (customizeExpanded) {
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
                    visible = customizeExpanded,
                    enter = fadeIn(
                        motionTween(MotionTokens.DurationStandard, motionScale),
                    ) + expandVertically(motionSpringSize(motionScale)),
                    exit = fadeOut(
                        motionTween(MotionTokens.DurationFast, motionScale),
                    ) + shrinkVertically(
                        motionTween(MotionTokens.DurationFast, motionScale),
                    ),
                ) {
                    Column {
                Spacer(Modifier.height(4.dp))
                IslandToggleRow(
                    title = stringResource(R.string.v214_live_island_opt_flags),
                    subtitle = null,
                    checked = state.islandDisplayOptions.showFlags,
                    testTag = "island_opt_flags",
                    onToggle = onShowFlagsChange,
                )
                IslandChoiceRow(
                    title = stringResource(R.string.v214_live_island_opt_address),
                    options = listOf(
                        com.appcontrol.pro.v2.platform.AddressVisibility.FULL to
                            stringResource(R.string.v214_live_island_opt_address_full),
                        com.appcontrol.pro.v2.platform.AddressVisibility.DOMAIN_ONLY to
                            stringResource(R.string.v214_live_island_opt_address_domain),
                        com.appcontrol.pro.v2.platform.AddressVisibility.HIDDEN to
                            stringResource(R.string.v214_live_island_opt_address_hidden),
                    ),
                    selected = state.islandDisplayOptions.addressVisibility,
                    testTagPrefix = "island_opt_address",
                    onSelect = onAddressVisibilityChange,
                )
                IslandChoiceRow(
                    title = stringResource(R.string.v214_live_island_opt_speed),
                    options = listOf(
                        com.appcontrol.pro.v2.platform.LiveUpdateSpeed.RELAXED to
                            stringResource(R.string.v214_live_island_opt_speed_relaxed),
                        com.appcontrol.pro.v2.platform.LiveUpdateSpeed.NORMAL to
                            stringResource(R.string.v214_live_island_opt_speed_normal),
                        com.appcontrol.pro.v2.platform.LiveUpdateSpeed.FAST to
                            stringResource(R.string.v214_live_island_opt_speed_fast),
                    ),
                    selected = state.islandUpdateSpeed,
                    testTagPrefix = "island_opt_speed",
                    onSelect = onUpdateSpeedChange,
                )
                IslandToggleRow(
                    title = stringResource(R.string.v214_live_island_opt_hide_apps),
                    subtitle = null,
                    checked = state.islandDisplayOptions.hideAppNames,
                    testTag = "island_opt_hide_apps",
                    onToggle = onHideAppNamesChange,
                )
                IslandToggleRow(
                    title = stringResource(R.string.v214_live_island_opt_hide_lock),
                    subtitle = stringResource(R.string.v214_live_island_opt_hide_lock_sub),
                    checked = state.islandHideOnLockScreen,
                    testTag = "island_opt_hide_lock",
                    onToggle = onHideOnLockScreenChange,
                )
                IslandToggleRow(
                    title = stringResource(R.string.v214_live_island_opt_status_word),
                    subtitle = null,
                    checked = state.islandDisplayOptions.showStatusWord,
                    testTag = "island_opt_status_word",
                    onToggle = onShowStatusWordChange,
                )
                IslandToggleRow(
                    title = stringResource(R.string.v214_live_island_opt_blocked_count),
                    subtitle = null,
                    checked = state.islandDisplayOptions.showBlockedCount,
                    testTag = "island_opt_blocked_count",
                    onToggle = onShowBlockedCountChange,
                )
                    }
                }
            }
                }
            }
        }
    }
}

@Composable
private fun IslandToggleRow(
    title: String,
    subtitle: String?,
    checked: Boolean,
    testTag: String,
    onToggle: (Boolean) -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .testTag(testTag)
            .semantics { contentDescription = title }
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .toggleable(
                value = checked,
                interactionSource = interaction,
                indication = null,
                role = Role.Switch,
                onValueChange = onToggle,
            )
            .padding(horizontal = 8.dp, vertical = 8.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = null,
            colors = com.appcontrol.pro.ui.v2.components.v2SwitchColors(),
        )
    }
}

@Composable
private fun IslandModeRow(
    label: String,
    selected: Boolean,
    testTag: String,
    onSelect: () -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .testTag(testTag)
            .semantics { contentDescription = label }
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .selectable(
                selected = selected,
                interactionSource = interaction,
                indication = null,
                role = Role.RadioButton,
                onClick = onSelect,
            )
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        RadioButton(selected = selected, onClick = null)
        Spacer(Modifier.width(8.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun <T> IslandChoiceRow(
    title: String,
    options: List<Pair<T, String>>,
    selected: T,
    testTagPrefix: String,
    onSelect: (T) -> Unit,
) {
    Column(modifier = Modifier.padding(vertical = 4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.padding(horizontal = 8.dp),
        )
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
        ) {
            options.forEach { (value, label) ->
                val isSelected = value == selected
                Surface(
                    color = if (isSelected) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceVariant
                    },
                    shape = RoundedCornerShape(50),
                    modifier = Modifier
                        .heightIn(min = 40.dp)
                        .testTag("${testTagPrefix}_${label.lowercase()}")
                        .selectable(
                            selected = isSelected,
                            role = Role.RadioButton,
                            onClick = { onSelect(value) },
                        ),
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelLarge,
                        color = if (isSelected) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun GlobalVpnLinkCard(
    egressState: EgressUiState,
    locale: Locale,
    onOpenGlobalVpn: () -> Unit,
) {
    val session = egressState.session
    val statusText = when (session) {
        is VpnSessionState.Connected -> stringResource(
            R.string.v211_monitoring_vpn_connected_fmt,
            displayCountry(session.verifiedCountry, locale),
        )
        is VpnSessionState.Connecting, is VpnSessionState.Verifying,
        is VpnSessionState.Reconnecting, is VpnSessionState.Waiting ->
            stringResource(R.string.v211_monitoring_vpn_connecting)
        else -> stringResource(R.string.v211_monitoring_vpn_off)
    }
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(16.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.VpnKey,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.v211_global_vpn_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(12.dp))
            val interaction = remember { MutableInteractionSource() }
            OutlinedButton(
                onClick = onOpenGlobalVpn,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                interactionSource = interaction,
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .pressScale(interactionSource = interaction),
            ) {
                Text(stringResource(R.string.v211_monitoring_open_vpn))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Status hero
// ---------------------------------------------------------------------------

@Composable
private fun StatusHero(
    state: NetworkTrackingUiState,
    egressState: EgressUiState,
    locale: Locale,
    onToggleTracking: (Boolean) -> Unit,
) {
    val session = egressState.session
    val statusText = when {
        state.monitoringStatus ==
            com.appcontrol.pro.v2.platform.MonitoringStatus.PAUSED ->
            stringResource(R.string.v212_monitoring_status_paused)
        !state.trackingEnabled && !state.starting ->
            stringResource(R.string.vpnmode_status_off)
        session is VpnSessionState.Connected ->
            stringResource(
                R.string.vpnmode_status_vpn_connected,
                displayCountry(session.verifiedCountry, locale),
            )
        session is VpnSessionState.Connecting ->
            stringResource(
                R.string.vpnmode_status_connecting,
                displayCountry(session.countryCode, locale),
            )
        session is VpnSessionState.Waiting ->
            stringResource(
                R.string.vpnmode_status_searching,
                displayCountry(session.countryCode, locale),
            )
        session is VpnSessionState.Verifying ->
            stringResource(R.string.vpnmode_status_verifying)
        session is VpnSessionState.Reconnecting ->
            stringResource(
                R.string.vpnmode_status_reconnecting,
                displayCountry(session.countryCode, locale),
            )
        else -> stringResource(R.string.vpnmode_status_monitoring)
    }
    val heroColorTarget = when {
        session is VpnSessionState.Connected -> ScoreColors.Good
        state.trackingEnabled || state.starting || state.protectionsActive ->
            MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val heroMotionScale = rememberMotionScale()
    val heroColor by animateColorAsState(
        targetValue = heroColorTarget,
        animationSpec = motionTween(MotionTokens.DurationStandard, heroMotionScale),
        label = "monitoringHeroColor",
    )
    GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(CircleShape)
                        .background(heroColor.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    if (state.starting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(22.dp),
                            strokeWidth = 2.5.dp,
                            color = heroColor,
                            trackColor = heroColor.copy(alpha = 0.2f),
                        )
                    } else {
                        Icon(
                            imageVector = when {
                                session is VpnSessionState.Connected -> Icons.Rounded.VpnKey
                                state.trackingEnabled -> Icons.Rounded.Radar
                                else -> Icons.Rounded.Shield
                            },
                            contentDescription = null,
                            tint = heroColor,
                            modifier = Modifier.size(24.dp),
                        )
                    }
                }
                Spacer(Modifier.width(12.dp))
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                text = stringResource(R.string.vpnmode_status_sub),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            state.sinceLabel?.let { since ->
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.vpnmode_status_since, since),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            state.toggleError?.let { error ->
                Spacer(Modifier.height(6.dp))
                Text(
                    text = error,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            Spacer(Modifier.height(12.dp))
            val toggleInteraction = remember { MutableInteractionSource() }
            // Toggle position = really tracking (or starting), from
            // the single-source snapshot — never the raw preference.
            val toggleChecked = state.trackingEnabled || state.starting
            val toggleLabel = stringResource(R.string.vpnmode_monitoring_toggle)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
                    .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                    .semantics {
                        contentDescription = toggleLabel
                    }
                    .pressScale(scale = 0.99f, interactionSource = toggleInteraction)
                    .toggleable(
                        value = toggleChecked,
                        interactionSource = toggleInteraction,
                        indication = null,
                        role = Role.Switch,
                        onValueChange = onToggleTracking,
                    )
                    .padding(horizontal = 8.dp, vertical = 8.dp),
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.vpnmode_monitoring_toggle),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = stringResource(R.string.vpnmode_monitoring_toggle_sub),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(12.dp))
                Switch(
                    checked = toggleChecked,
                    // Row toggleable single-sources the toggle semantics.
                    onCheckedChange = null,
                    colors = com.appcontrol.pro.ui.v2.components.v2SwitchColors(),
                )
            }
            if (!toggleChecked) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(
                        if (state.monitoringStatus ==
                            com.appcontrol.pro.v2.platform.MonitoringStatus.PAUSED
                        ) {
                            R.string.v212_monitoring_paused_note
                        } else {
                            R.string.v211_monitoring_off_note
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Egress picker
// ---------------------------------------------------------------------------
@Composable
private fun DashboardAppCard(
    row: DashboardAppRow,
    locale: Locale,
    onDestinationTap: (DashboardDestination) -> Unit,
    modifier: Modifier = Modifier,
) {
    // Re-derive when alert presence flips so a live alert auto-expands
    // instead of staying collapsed behind a stale initial value.
    var expanded by remember(row.packageName, row.alertCount > 0) {
        mutableStateOf(row.alertCount > 0)
    }
    val destinationsLabel = stringResource(
        R.string.vpnmode_app_destinations,
        row.destinations.size,
    )
    GlassCard(modifier = modifier.fillMaxWidth()) {
        Column {
            val interaction = remember(row.packageName) { MutableInteractionSource() }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 64.dp)
                    .semantics {
                        role = Role.Button
                        contentDescription = "${row.appName}. $destinationsLabel"
                    }
                    .pressScale(scale = 0.99f, interactionSource = interaction)
                    .clickable(interactionSource = interaction, indication = null) {
                        expanded = !expanded
                    }
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                AppIcon(packageName = row.packageName, appName = row.appName, size = 44.dp)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = row.appName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        // Two lines (v2.1.4): beside a trailing
                        // status chip the name column collapsed to
                        // ~40 dp at 320 dp / font-scale 1.3.
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = destinationsLabel,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    // Status chip on its own line (v2.1.4): long
                    // Bengali status labels ("হুমকি তালিকায়
                    // মিলেছে") neither truncate nor squeeze the
                    // app name.
                    Spacer(Modifier.height(6.dp))
                    StatusChip(row.worstStatus)
                }
                Spacer(Modifier.width(6.dp))
                Icon(
                    imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(22.dp),
                )
            }
            val expandMotionScale = rememberMotionScale()
            AnimatedVisibility(
                visible = expanded,
                enter = fadeIn(motionTween(MotionTokens.DurationStandard, expandMotionScale)) +
                    expandVertically(motionSpringSize(expandMotionScale)),
                exit = fadeOut(motionTween(MotionTokens.DurationFast, expandMotionScale)) +
                    shrinkVertically(motionTween(MotionTokens.DurationFast, expandMotionScale)),
            ) {
                Column(
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    row.destinations.forEach { destination ->
                        DestinationRow(
                            destination = destination,
                            locale = locale,
                            onClick = { onDestinationTap(destination) },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DestinationRow(
    destination: DashboardDestination,
    locale: Locale,
    onClick: () -> Unit,
) {
    val interaction = remember(destination.host, destination.ip) { MutableInteractionSource() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .clickable(interactionSource = interaction, indication = null) { onClick() }
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = destination.host ?: destination.ip,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                // Two lines (v2.1.4): long hostnames wrap instead
                // of truncating beside the status chip.
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = buildString {
                    if (destination.host != null) append(destination.ip).append(" · ")
                    destination.countryCode?.let { code ->
                        append(countryFlagEmoji(code)).append(" ")
                            .append(displayCountry(code, locale)).append(" · ")
                    }
                    append(destination.bytesLabel).append(" · ").append(destination.lastSeenLabel)
                    if (destination.viaTunnel) append(" · VPN")
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                // Two lines: country/bytes/last-seen stay whole
                // at 320 dp / font-scale 1.3 (v2.1.4).
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            // Status chip on its own line (v2.1.4), same reason
            // as the app card header.
            Spacer(Modifier.height(6.dp))
            StatusChip(destination.status)
        }
    }
}

@Composable
private fun DestinationDetail(
    row: DashboardAppRow,
    destination: DashboardDestination,
    locale: Locale,
    onAllow: () -> Unit,
    onBlock: () -> Unit,
    onClearDecision: () -> Unit,
) {
    Column(
        modifier = Modifier
            .verticalScroll(rememberScrollState())
            .navigationBarsPadding()
            .padding(start = 20.dp, top = 16.dp, end = 20.dp, bottom = 24.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AppIcon(packageName = row.packageName, appName = row.appName, size = 44.dp)
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = destination.host ?: destination.ip,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = row.appName,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            StatusChip(destination.status)
        }
        Spacer(Modifier.height(12.dp))
        DetailLine(stringResource(R.string.vpnmode_detail_ip), destination.ip)
        destination.countryCode?.let { code ->
            DetailLine(
                stringResource(R.string.vpnmode_detail_country),
                "${countryFlagEmoji(code)} ${displayCountry(code, locale)}",
            )
        }
        DetailLine(stringResource(R.string.vpnmode_detail_data), destination.bytesLabel)
        DetailLine(stringResource(R.string.vpnmode_detail_last_seen), destination.lastSeenLabel)
        if (destination.viaTunnel) {
            DetailLine(
                stringResource(R.string.vpnmode_detail_path),
                stringResource(R.string.vpnmode_detail_path_vpn),
            )
        }
        Spacer(Modifier.height(10.dp))
        Text(
            text = when (destination.status) {
                DestinationStatus.NO_KNOWN_THREAT ->
                    stringResource(R.string.vpnmode_detail_guidance_safe)
                DestinationStatus.REVIEW ->
                    stringResource(R.string.vpnmode_detail_guidance_review)
                DestinationStatus.THREAT_MATCH ->
                    stringResource(R.string.vpnmode_detail_guidance_threat)
                DestinationStatus.BLOCKED ->
                    stringResource(R.string.vpnmode_detail_guidance_blocked)
                DestinationStatus.ALLOWED_BY_USER ->
                    stringResource(R.string.vpnmode_detail_guidance_allowed)
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Spacer(Modifier.height(16.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            if (destination.decision != DestinationDecision.ALLOW) {
                val allowInteraction = remember { MutableInteractionSource() }
                Button(
                    onClick = onAllow,
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                    interactionSource = allowInteraction,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                        .pressScale(interactionSource = allowInteraction),
                ) {
                    Icon(Icons.Rounded.CheckCircle, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.vpnmode_action_allow), fontWeight = FontWeight.Bold, maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                }
            }
            if (destination.decision != DestinationDecision.BLOCK) {
                val blockInteraction = remember { MutableInteractionSource() }
                OutlinedButton(
                    onClick = onBlock,
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                    interactionSource = blockInteraction,
                    border = BorderStroke(1.5.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.7f)),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.06f),
                        contentColor = MaterialTheme.colorScheme.error,
                    ),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                        .pressScale(interactionSource = blockInteraction),
                ) {
                    Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.vpnmode_action_block), fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                }
            }
        }
        if (destination.decision != DestinationDecision.NONE) {
            Spacer(Modifier.height(8.dp))
            val clearInteraction = remember { MutableInteractionSource() }
            TextButton(
                onClick = onClearDecision,
                interactionSource = clearInteraction,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .pressScale(interactionSource = clearInteraction),
            ) {
                Text(stringResource(R.string.vpnmode_action_clear_decision))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Cards: flagged countries, privacy, sources, import
// ---------------------------------------------------------------------------

@OptIn(ExperimentalLayoutApi::class)
/**
 * Blocked countries (Jit, 9 Dec 2026): default-blocked
 * CN/KP/RU/IR + countries the user blocks manually. Applies
 * while Network Monitoring is on; blocked connections ask
 * for a decision on the island (per-app exceptions).
 */
@Composable
internal fun BlockedCountriesSection(
    blockState: com.appcontrol.pro.v2.engine.CountryBlockState,
    blockedCounts: Map<String, Int>,
    appAllows: List<com.appcontrol.pro.ui.v2.state.AppCountryAllowUi>,
    monitoringActive: Boolean,
    onSetCountryBlocked: (String, Boolean) -> Unit,
    onRemoveAppAllow: (String, String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var pickerOpen by remember { mutableStateOf(false) }
    val listed = remember(blockState) {
        (com.appcontrol.pro.v2.engine.CountryBlockState.DEFAULT_BLOCKED_COUNTRIES +
            blockState.userBlocked).toList()
    }
    GlassCard(modifier = modifier.fillMaxWidth().testTag("blocked_countries_section")) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = stringResource(R.string.v216_blocked_countries_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = stringResource(
                    if (monitoringActive) {
                        R.string.v216_blocked_countries_sub
                    } else {
                        R.string.v216_blocked_countries_sub_off
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            listed.forEach { code ->
                val status = blockState.statusOf(code)
                val blocked = blockState.isBlocked(code)
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("blocked_country_$code"),
                ) {
                    Text(
                        text = com.appcontrol.pro.v2.vpnmode.countryFlagEmoji(code),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = displayCountry(code),
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        val count = blockedCounts[code] ?: 0
                        val statusText = stringResource(
                            when (status) {
                                com.appcontrol.pro.v2.engine.CountryBlockStatus.BLOCKED_BY_DEFAULT ->
                                    R.string.v216_country_blocked_default
                                com.appcontrol.pro.v2.engine.CountryBlockStatus.BLOCKED_BY_YOU ->
                                    R.string.v216_country_blocked_you
                                com.appcontrol.pro.v2.engine.CountryBlockStatus.ALLOWED ->
                                    R.string.v216_country_allowed
                            },
                        )
                        Text(
                            text = if (count > 0) {
                                statusText + " · " + stringResource(
                                    R.string.v216_country_blocked_count_fmt, count,
                                )
                            } else {
                                statusText
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Switch(
                        checked = blocked,
                        onCheckedChange = { onSetCountryBlocked(code, it) },
                        modifier = Modifier.testTag("blocked_country_switch_$code"),
                    )
                }
            }
            Spacer(Modifier.height(4.dp))
            val addInteraction = remember { MutableInteractionSource() }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(
                        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                    )
                    .pressScale(scale = 0.99f, interactionSource = addInteraction)
                    .clickable(interactionSource = addInteraction, indication = null) {
                        pickerOpen = true
                    }
                    .padding(horizontal = 12.dp)
                    .testTag("blocked_countries_add"),
            ) {
                Text(
                    text = "+",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary,
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.v216_country_add),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            if (appAllows.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    text = stringResource(R.string.v216_country_exceptions_title),
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = stringResource(R.string.v216_country_exceptions_sub),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                appAllows.forEach { allow ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 44.dp)
                            .testTag(
                                "country_allow_${allow.packageName}_${allow.countryCode}",
                            ),
                    ) {
                        AppIcon(
                            packageName = allow.packageName,
                            appName = allow.appName,
                            size = 22.dp,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = allow.appName,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = com.appcontrol.pro.v2.vpnmode.countryFlagEmoji(allow.countryCode) + " " +
                                displayCountry(allow.countryCode),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                        Spacer(Modifier.width(8.dp))
                        val removeInteraction = remember { MutableInteractionSource() }
                        Text(
                            text = stringResource(R.string.v216_country_exception_remove),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier
                                .pressScale(
                                    scale = 0.96f,
                                    interactionSource = removeInteraction,
                                )
                                .clickable(
                                    interactionSource = removeInteraction,
                                    indication = null,
                                ) {
                                    onRemoveAppAllow(allow.packageName, allow.countryCode)
                                }
                                .padding(6.dp),
                        )
                    }
                }
            }
        }
    }
    if (pickerOpen) {
        CountryPickerDialog(
            listed = listed.toSet(),
            onPick = { code ->
                onSetCountryBlocked(code, true)
                pickerOpen = false
            },
            onDismiss = { pickerOpen = false },
        )
    }
}

/** Searchable country picker with flags (Problem 6). */
@Composable
private fun CountryPickerDialog(
    listed: Set<String>,
    onPick: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var query by remember { mutableStateOf("") }
    val all = remember {
        java.util.Locale.getISOCountries().toList()
            .filter { it !in listed }
            .sortedBy { displayCountry(it).lowercase() }
    }
    val filtered = remember(query, all) {
        val matches = if (query.isBlank()) {
            all
        } else {
            val q = query.trim().lowercase()
            all.filter {
                displayCountry(it).lowercase().contains(q) ||
                    it.lowercase().contains(q)
            }
        }
        // Cap rendered rows: ~240 emoji rows are heavy to
        // measure; search narrows instantly.
        matches.take(30)
    }
    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(text = stringResource(R.string.v216_country_add))
        },
        text = {
            Column {
                androidx.compose.material3.OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    singleLine = true,
                    placeholder = {
                        Text(text = stringResource(R.string.v216_country_search_hint))
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("country_picker_search"),
                )
                Spacer(Modifier.height(8.dp))
                LazyColumn(modifier = Modifier.height(320.dp)) {
                    items(filtered, key = { it }) { code ->
                        val interaction = remember { MutableInteractionSource() }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 44.dp)
                                .testTag("country_picker_$code")
                                .pressScale(scale = 0.99f, interactionSource = interaction)
                                .clickable(
                                    interactionSource = interaction,
                                    indication = null,
                                ) { onPick(code) }
                                .padding(horizontal = 6.dp),
                        ) {
                            Text(
                                text = com.appcontrol.pro.v2.vpnmode.countryFlagEmoji(code),
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = displayCountry(code),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = code,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            androidx.compose.material3.TextButton(onClick = onDismiss) {
                Text(text = stringResource(R.string.v216_country_picker_close))
            }
        },
    )
}

/**
 * Review / Blocked destination card (Problem 7): same
 * compact card design as the threat cards — icon + name +
 * plain-language finding + flag/country + status chip.
 * Tap opens the decision panel (Allow Once / Always Allow
 * / Block). Blocked = red, Review = amber.
 */
/** Calm friendly empty state (Jit, 9 Dec 2026). */
@Composable
internal fun CalmEmptyCard(text: String, testTag: String) {
    GlassCard(modifier = Modifier.fillMaxWidth().testTag(testTag)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
        ) {
            Icon(
                imageVector = androidx.compose.material.icons.Icons.Rounded.CheckCircle,
                contentDescription = null,
                tint = ScoreColors.Good,
                modifier = Modifier.size(22.dp),
            )
            Spacer(Modifier.width(10.dp))
            Text(
                text = text,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
internal fun NetworkDecisionCard(
    row: com.appcontrol.pro.v2.vpnmode.DashboardAppRow,
    destination: com.appcontrol.pro.v2.vpnmode.DashboardDestination,
    onTap: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    val blocked = destination.isThreat
    val interaction = remember { MutableInteractionSource() }
    val haptics = androidx.compose.ui.platform.LocalHapticFeedback.current
    GlassCard(
        modifier = modifier
            .fillMaxWidth()
            .testTag(
                if (blocked) "blocked_card_${destination.host}|${destination.ip}"
                else "review_card_${destination.host}|${destination.ip}",
            )
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .clickable(interactionSource = interaction, indication = null) {
                haptics.performHapticFeedback(
                    androidx.compose.ui.hapticfeedback.HapticFeedbackType.LongPress,
                )
                onTap()
            },
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(14.dp),
        ) {
            AppIcon(
                packageName = row.packageName,
                appName = row.appName,
                size = 34.dp,
            )
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = row.appName,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = stringResource(
                        when {
                            blocked && destination.status ==
                                com.appcontrol.pro.v2.vpnmode.DestinationStatus.BLOCKED ->
                                R.string.v216_card_blocked_finding
                            destination.status ==
                                com.appcontrol.pro.v2.vpnmode.DestinationStatus.THREAT_MATCH ->
                                R.string.v216_card_threat_match_finding
                            else -> R.string.v216_card_review_finding
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                val address = destination.host ?: destination.ip
                Text(
                    text = com.appcontrol.pro.v2.vpnmode.countryFlagEmoji(destination.countryCode ?: "") + " " +
                        displayCountry(destination.countryCode ?: "") +
                        if (address.isNotBlank()) " · $address" else "",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(8.dp))
            LiveStatusChip(
                label = stringResource(
                    if (blocked) R.string.vpnmode_status_blocked
                    else R.string.v216_stat_review,
                ),
                vivid = if (blocked) ScoreColors.Critical else ScoreColors.Warning,
                textColor = if (blocked) {
                    ScoreColors.criticalText(isDark)
                } else {
                    ScoreColors.warningText(isDark)
                },
            )
        }
    }
}

@Composable
private fun StatCard(
    value: Int,
    label: String,
    subtitle: String? = null,
    highlight: Boolean = false,
    reviewHighlight: Boolean = false,
    onClick: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    val interaction = remember { MutableInteractionSource() }
    GlassCard(
        modifier = modifier
            .fillMaxHeight()
            .then(
                if (onClick != null) {
                    Modifier
                        .pressScale(scale = 0.98f, interactionSource = interaction)
                        .clickable(interactionSource = interaction, indication = null) {
                            onClick()
                        }
                } else {
                    Modifier
                },
            ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxHeight()
                .padding(horizontal = 8.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Text(
                text = rememberAnimatedInt(value).toString(),
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
                color = when {
                    highlight && reviewHighlight -> ScoreColors.warningText(isDark)
                    highlight -> ScoreColors.Critical
                    else -> MaterialTheme.colorScheme.onSurface
                },
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                // Two lines + ellipsis: long Bengali labels in a
                // third-width card clipped mid-word at large font
                // scales with the old single-line no-wrap label.
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun StatusChip(status: DestinationStatus) {
    // Text uses the AA-safe hue variant (vivid hues fail as text
    // on light washes); the wash keeps the vivid hue. Halo tag
    // shape: tint pill.
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    val (labelRes, vivid, textColor) = when (status) {
        DestinationStatus.NO_KNOWN_THREAT -> Triple(
            R.string.vpnmode_status_safe, ScoreColors.Good, ScoreColors.goodText(isDark),
        )
        DestinationStatus.REVIEW -> Triple(
            R.string.vpnmode_status_review, ScoreColors.Warning, ScoreColors.warningText(isDark),
        )
        DestinationStatus.THREAT_MATCH -> Triple(
            R.string.vpnmode_status_threat, ScoreColors.Critical, ScoreColors.criticalText(isDark),
        )
        DestinationStatus.BLOCKED -> Triple(
            R.string.vpnmode_status_blocked, ScoreColors.Critical, ScoreColors.criticalText(isDark),
        )
        DestinationStatus.ALLOWED_BY_USER -> Triple(
            R.string.vpnmode_status_allowed,
            MaterialTheme.colorScheme.primary,
            MaterialTheme.colorScheme.primary,
        )
    }
    val motionScale = rememberMotionScale()
    val color by animateColorAsState(
        targetValue = textColor,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "statusChipColor",
    )
    // Width-capped (v2.1.4): an uncapped status label squeezed the
    // app-name column into an ellipsis stub at 320 dp / font-scale
    // 1.3; the chip text ellipsizes inside the cap instead.
    Box(
        modifier = Modifier
            .widthIn(max = 160.dp)
            .clip(RoundedCornerShape(50))
            .background(vivid.copy(alpha = 0.16f))
            .padding(horizontal = 9.dp, vertical = 4.dp),
    ) {
        Text(
            text = stringResource(labelRes),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = color,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
@Composable
internal fun DetailLine(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = TextAlign.End,
            // Two lines: long country names wrap instead of
            // ellipsizing at 320 dp / font-scale 1.3 (v2.1.4).
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
    }
    Spacer(Modifier.height(5.dp))
}

/**
 * Honest tracking limits, collapsed by default (v2.1.3 simplicity):
 * the facts stay one tap away instead of a wall of text.
 */
@Composable
private fun TrackingLimitsCard() {
    var expanded by remember { mutableStateOf(false) }
    val interaction = remember { MutableInteractionSource() }
    val expandStateDescription = stringResource(
        if (expanded) R.string.v2_collapse else R.string.v2_expand,
    )
    val motionScale = rememberMotionScale()
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    // 48 dp minimum touch target (v2.1.4): the bare
                    // icon+text row measured ~22 dp tall.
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
                Icon(
                    imageVector = Icons.Rounded.Info,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.v2_limits_title),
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
                enter = fadeIn(
                    motionTween(MotionTokens.DurationStandard, motionScale),
                ) + expandVertically(motionSpringSize(motionScale)),
                exit = fadeOut(
                    motionTween(MotionTokens.DurationFast, motionScale),
                ) + shrinkVertically(
                    motionTween(MotionTokens.DurationFast, motionScale),
                ),
            ) {
                Column {
                    Spacer(Modifier.height(8.dp))
                    LimitBullet(stringResource(R.string.v2_tracking_limit_cdn))
                    LimitBullet(stringResource(R.string.v2_tracking_limit_doh))
                    LimitBullet(stringResource(R.string.v2_tracking_limit_vpn))
                    LimitBullet(stringResource(R.string.v2_tracking_limit_local))
                }
            }
        }
    }
}

@Composable
private fun LimitBullet(text: String) {
    Row(modifier = Modifier.fillMaxWidth()) {
        Box(
            modifier = Modifier
                .padding(top = 6.dp)
                .size(6.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.7f)),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
    }
    Spacer(Modifier.height(6.dp))
}

internal fun displayCountry(code: String, locale: Locale = Locale.getDefault()): String =
    Locale("", code.uppercase()).getDisplayCountry(locale)
        .ifBlank { code.uppercase() }

@Preview(showBackground = true, backgroundColor = 0xFF0B1210, heightDp = 1400)
@Composable
private fun NetworkTrackingScreenPreview() {
    AmarV2Theme {
        NetworkTrackingScreen(
            state = NetworkTrackingUiState(
                trackingEnabled = true,
                monitoringStatus = com.appcontrol.pro.v2.platform.MonitoringStatus.ON,
                serviceRunning = true,
                protectionsActive = true,
            ),
            egressState = EgressUiState(),
            dashboardRows = emptyList(),
            dashboardStats = DashboardStats(),
            onBack = {},
            onToggleTracking = {},
            onOpenGlobalVpn = {},
            onAllowDestination = { _, _ -> },
            onBlockDestination = { _, _ -> },
            onClearDestinationDecision = { _, _ -> },
            onToggleFlaggedCountry = {},
            onOpenIslandPanel = {},
            onClearData = {},
            onThreatIslandToggle = {},
            onIslandModeChange = {},
            onShowFlagsChange = {},
            onAddressVisibilityChange = {},
            onUpdateSpeedChange = {},
            onHideAppNamesChange = {},
            onHideOnLockScreenChange = {},
            onShowStatusWordChange = {},
            onShowBlockedCountChange = {},
            onOpenOverlayPermission = {},
            onOpenLiveUpdateSettings = {},
        )
    }
}
