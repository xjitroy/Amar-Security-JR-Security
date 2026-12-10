package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredWidth
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EmptyState
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.TierChip
import com.appcontrol.pro.ui.v2.components.V2RadioCircle
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.V2SearchField
import com.appcontrol.pro.ui.v2.components.applyingPulse
import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryFilter
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.state.BatteryUiState
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionSpringSize
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Shared Disable / Smart / Allow table geometry (v2.1.4).
 *
 * Root causes of the v2.1.3 phone defects this replaces:
 * 1. The third (Allow) circle rendered as a thin vertical oval.
 *    The Tier-0 second row held the intrinsic-width "Open battery
 *    settings" button (~198 dp) plus a 20 dp slot plus three 52 dp
 *    mode columns (~374 dp fixed) inside a ~321 dp card row, so
 *    Compose measured the last column into the few dp left over:
 *    its width collapsed while its 48 dp height stayed, and the
 *    circle became a capsule. The selectors now own their row —
 *    no intrinsic-width sibling shares it — and every column is
 *    [requiredWidth][androidx.compose.foundation.layout.requiredWidth],
 *    so a column can never be measured narrower than its geometry.
 * 2. The header showed "A…" and its labels sat left of the
 *    circles. The header row padded itself by
 *    screenGutter + cardPaddingCompact even though the LazyColumn
 *    content padding had already applied the screen gutter, and
 *    it reserved an 84 dp rank+icon spacer plus three 52 dp
 *    columns plus a 20 dp slot (~260 dp) inside a ~252 dp row,
 *    leaving the weighted "Application" label a few dp. The
 *    header now uses the exact same inset and column constants
 *    as the rows (see [batteryContentInset]) and carries no
 *    competing left label, so labels sit exactly over circles
 *    and nothing truncates.
 *
 * The fixed selector block (result slot + 3 columns = 188 dp)
 * fits the narrowest supported card row: at 320 dp with the
 * widest geometry (Halo: 18 dp gutter + 18 dp card padding) the
 * row still has 248 dp. [selectorBlockFits] is unit-tested.
 */
internal object BatteryTableGeometry {
    /** Width of each Disable / Smart / Allow column at font scale 1 (dp). */
    const val MODE_COLUMN_DP = 56

    /** Widest a mode column may grow at huge font scales (dp). */
    const val MODE_COLUMN_MAX_DP = 76

    /** Result-icon slot kept before the columns in header + rows (dp). */
    const val RESULT_SLOT_DP = 20

    /** Selector touch target; must stay >= 48 dp. */
    const val SELECTOR_TOUCH_DP = 48

    /**
     * Mode column width for a font scale: fixed 56 dp up to 1.3,
     * then grows with the scale (capped) so header labels stay
     * whole at any font scale. Header and rows read the same
     * value, so the grid never drifts.
     */
    fun modeColumnDp(fontScale: Float): Int =
        if (fontScale <= 1.3f) {
            MODE_COLUMN_DP
        } else {
            (MODE_COLUMN_DP * fontScale / 1.3f).toInt()
                .coerceAtMost(MODE_COLUMN_MAX_DP)
        }

    /** Total fixed width of the selector block (dp). */
    fun selectorBlockWidthDp(fontScale: Float = 1f): Int =
        RESULT_SLOT_DP + 3 * modeColumnDp(fontScale)

    /** Card-row inner width for a screen width and theme insets (dp). */
    fun cardInnerWidthDp(screenWidthDp: Int, screenGutterDp: Int, cardPaddingDp: Int): Int =
        screenWidthDp - 2 * screenGutterDp - 2 * cardPaddingDp

    /** True when the selector block fits without any squeeze. */
    fun selectorBlockFits(
        screenWidthDp: Int,
        screenGutterDp: Int,
        cardPaddingDp: Int,
        fontScale: Float = 1f,
    ): Boolean =
        selectorBlockWidthDp(fontScale) <=
            cardInnerWidthDp(screenWidthDp, screenGutterDp, cardPaddingDp)

    /**
     * Header labels step down a type size as the font scale
     * grows so "Disable" / "অনুমতি" stay whole inside the
     * column instead of ellipsizing: labelLarge up to 1.15,
     * labelMedium up to 1.6, labelSmall beyond.
     */
    fun headerLabelTier(fontScale: Float): Int = when {
        fontScale <= 1.15f -> 0
        fontScale <= 1.6f -> 1
        else -> 2
    }
}

/** Mode column width for the current font scale (header + rows share it). */
@Composable
private fun modeColumnWidth(): androidx.compose.ui.unit.Dp =
    BatteryTableGeometry.modeColumnDp(
        androidx.compose.ui.platform.LocalDensity.current.fontScale,
    ).dp

/** Result-icon slot width shared by the header and the rows. */
private val ResultSlotWidth = BatteryTableGeometry.RESULT_SLOT_DP.dp

/**
 * Horizontal inset shared by the sticky header and every app row:
 * the LazyColumn content padding already applied the screen
 * gutter, so both add only the card padding — one expression,
 * used in both places, keeps the columns aligned by construction.
 */
@Composable
private fun batteryContentInset(): androidx.compose.ui.unit.Dp =
    com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPaddingCompact

/** What tapping a mode circle does (v2.1.4; unit-tested). */
enum class BatteryTapAction {
    /** Shizuku path: apply the mode now (verified readback follows). */
    APPLY,

    /** No-Shizuku path: show the mode's settings guidance dialog. */
    SHOW_GUIDANCE,

    /** Nothing to do: already in this mode, or an apply is in flight. */
    IGNORE,
}

/**
 * Resolves a mode-circle tap. Unchangeable apps render no
 * circles, so their taps cannot occur; the guard keeps the
 * contract total. No-Shizuku taps always show guidance (even
 * for the current mode — the dialog says it is already set and
 * how to change it), so no tap is ever dead. Shizuku taps apply
 * automatically, except a tap on the already-selected mode or
 * during an in-flight apply.
 */
fun batteryTapAction(
    directControl: Boolean,
    changeable: Boolean,
    modeKnown: Boolean,
    currentMode: BatteryMode,
    tappedMode: BatteryMode,
    applying: Boolean,
): BatteryTapAction = when {
    !changeable -> BatteryTapAction.IGNORE
    applying -> BatteryTapAction.IGNORE
    !directControl -> BatteryTapAction.SHOW_GUIDANCE
    modeKnown && currentMode == tappedMode -> BatteryTapAction.IGNORE
    else -> BatteryTapAction.APPLY
}

/** Which guidance text a No-Shizuku mode tap shows (unit-tested). */
enum class BatteryGuidanceKind {
    /** Normal steps for the tapped mode. */
    NORMAL,

    /** The app is already in the tapped mode. */
    ALREADY_SET,

    /** The current mode could not be read on this phone. */
    UNREADABLE,
}

fun batteryGuidanceKind(
    modeKnown: Boolean,
    currentMode: BatteryMode,
    tappedMode: BatteryMode,
): BatteryGuidanceKind = when {
    !modeKnown -> BatteryGuidanceKind.UNREADABLE
    currentMode == tappedMode -> BatteryGuidanceKind.ALREADY_SET
    else -> BatteryGuidanceKind.NORMAL
}

/**
 * Background Apps: list-first 3-mode table (v2.1.3 rebuild).
 *
 * The app list owns the screen: explanations collapse into a "How it
 * works" section (collapsed by default), search + filters stay
 * compact, and the table header sticks inside the scrolling list
 * with a solid background so rows never slide under it. Each row
 * shows icon, app name (primary line), an honest per-app
 * background-activity estimate (secondary line), and the three mode
 * circles. With Shizuku, tapping a circle applies immediately
 * through [onModeChange] (spinner while applying, verified check
 * or error afterwards, circle ends on the readback mode). Without
 * Shizuku, tapping a circle shows that mode's settings guidance
 * and deep-links to the app's battery page; the return re-read
 * reflects the real state. Apps whose mode cannot be changed
 * show the reason instead of circles. System components stay
 * hidden until [BatteryUiState.showSystemApps] is switched on.
 */
/** Why the battery list is empty (drives the honest empty-state copy). */
enum class BatteryEmptyKind { NO_APPS, SEARCH_NO_MATCH, HIDDEN_SYSTEM_MATCH, FILTER_MODE_UNREADABLE }

fun batteryEmptyKind(state: BatteryUiState): BatteryEmptyKind {
    if (state.apps.isEmpty()) return BatteryEmptyKind.NO_APPS
    val q = state.query.trim().lowercase()
    fun matchesQuery(item: BatteryAppItem): Boolean =
        q.isEmpty() || item.appName.lowercase().contains(q) ||
            item.packageName.lowercase().contains(q)
    if (!state.directControl && state.filter != BatteryFilter.ALL) {
        // v2.1.4: Tier-0 reads Restricted (app-ops) and Unrestricted
        // (PowerManager.isIgnoringBatteryOptimizations), so both
        // mode filters are evaluable without Shizuku. A filter is
        // only unevaluable when every candidate's mode is unreadable
        // on this phone.
        val candidates = state.apps.filter(::matchesQuery)
        if (candidates.isNotEmpty() && candidates.none { it.modeKnown }) {
            return BatteryEmptyKind.FILTER_MODE_UNREADABLE
        }
    }
    val hiddenMatch = !state.showSystemApps && state.apps.any { item ->
        item.isSystemApp && matchesQuery(item)
    }
    return if (hiddenMatch) {
        BatteryEmptyKind.HIDDEN_SYSTEM_MATCH
    } else {
        BatteryEmptyKind.SEARCH_NO_MATCH
    }
}

@OptIn(
    androidx.compose.foundation.layout.ExperimentalLayoutApi::class,
    ExperimentalFoundationApi::class,
)
@Composable
fun BackgroundBatteryScreen(
    state: BatteryUiState,
    onBack: () -> Unit,
    onQueryChange: (String) -> Unit,
    onFilterChange: (BatteryFilter) -> Unit,
    onShowSystemChange: (Boolean) -> Unit,
    onModeChange: (packageName: String, mode: BatteryMode) -> Unit,
    /** Tier-0: open this app's system battery settings page. */
    onOpenAppSettings: (String) -> Unit,
    onRetry: () -> Unit,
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
    V2ScreenScaffold(
        modifier = modifier,
        title = stringResource(R.string.v2_battery_title),
        subtitle = stringResource(R.string.v2_battery_subtitle),
        onBack = onBack,
    ) { listPadding ->
        var helpExpanded by rememberSaveable { mutableStateOf(false) }
        // No-Shizuku guidance dialog (v2.1.4): the tapped mode's
        // exact system-settings steps, shown before opening the
        // app's battery page so the tap is never a blind jump.
        var guidancePackage by rememberSaveable { mutableStateOf<String?>(null) }
        var guidanceModeName by rememberSaveable { mutableStateOf<String?>(null) }
        val visibleApps = remember(
            state.apps, state.query, state.filter, state.showSystemApps,
        ) {
            state.visibleApps
        }
        // Core system components (no home-screen icon): the only
        // apps the system toggle hides. OEM preinstalled apps with
        // a launcher entry (e.g. Albums) are regular controllable
        // apps and always list — caption and list agree (A5).
        val systemComponentCount = remember(state.apps) {
            state.apps.count { it.isSystemApp }
        }

        Column(modifier = Modifier.fillMaxSize()) {
            // One chrome line (v2.1.4 A8): control-path chip, a
            // one-line hint, the Shizuku action when needed, and
            // the single info toggle. All explanation detail lives
            // behind the info icon.
            Row(
                modifier = Modifier.padding(
                    horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                    // Density fix (§A.9): the 48 dp info button
                    // sets this row's height; trim the padding
                    // around it so the list starts higher.
                    vertical = 2.dp,
                ),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TierChip(directControl = state.directControl)
                Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                Text(
                    text = stringResource(
                        if (state.directControl) {
                            R.string.v2_tier_shizuku_desc
                        } else {
                            R.string.v214_battery_tier0_hint_line
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                val helpInteraction = remember { MutableInteractionSource() }
                IconButton(
                    onClick = { helpExpanded = !helpExpanded },
                    interactionSource = helpInteraction,
                    modifier = Modifier.pressScale(
                        scale = MotionTokens.PressScaleIcon,
                        interactionSource = helpInteraction,
                    ),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Info,
                        contentDescription = stringResource(R.string.v213_how_it_works),
                        tint = if (helpExpanded) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.size(V2DesignTokens.IconMedium),
                    )
                }
            }

            // Shared connection bar (Worker L): fixed-height slot
            // for Connecting progress / Connected / settled
            // states, so the list never jumps as Shizuku state
            // changes. Replaces the conditional header pill.
            com.appcontrol.pro.ui.v2.components.ShizukuConnectionBar(
                status = state.shizukuStatus,
                onDownload = onShizukuDownload,
                onStart = onShizukuStart,
                onAuthorize = onShizukuAuthorize,
                onManage = onShizukuManage,
                modifier = Modifier.padding(
                    horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                    // Density fix (§A.9): slimmer No-Shizuku
                    // guidance chrome above the list.
                    vertical = V2DesignTokens.SpaceXs,
                ),
            )

            val helpMotionScale = rememberMotionScale()
            AnimatedVisibility(
                visible = helpExpanded,
                enter = fadeIn(motionTween(MotionTokens.DurationStandard, helpMotionScale)) +
                    expandVertically(motionSpringSize(helpMotionScale)),
                exit = fadeOut(motionTween(MotionTokens.DurationFast, helpMotionScale)) +
                    shrinkVertically(motionTween(MotionTokens.DurationFast, helpMotionScale)),
            ) {
                GlassCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(
                            horizontal = V2DesignTokens.ScreenGutter,
                            vertical = V2DesignTokens.SpaceSm,
                        ),
                    tint = CardTints.backgroundApps().container,
                    contentPadding = V2DesignTokens.CardPaddingCompact,
                ) {
                    Column {
                        Text(
                            text = stringResource(R.string.v213_how_it_works),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        if (!state.directControl) {
                            Spacer(Modifier.height(V2DesignTokens.SpaceSm))
                            Text(
                                text = stringResource(R.string.v214_battery_tier0_banner),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.height(V2DesignTokens.SpaceSm))
                        LegendRow(
                            color = ScoreColors.Critical,
                            textColor = ScoreColors.criticalText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                            title = stringResource(R.string.v2_battery_disable),
                            body = stringResource(R.string.v2_battery_disable_desc),
                        )
                        LegendRow(
                            color = MaterialTheme.colorScheme.primary,
                            title = stringResource(R.string.v2_battery_smart),
                            body = stringResource(R.string.v2_battery_smart_desc),
                        )
                        LegendRow(
                            color = ScoreColors.Excellent,
                            textColor = ScoreColors.excellentText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                            title = stringResource(R.string.v2_battery_allow_short),
                            body = stringResource(R.string.v2_battery_always_desc),
                        )
                        Spacer(Modifier.height(V2DesignTokens.SpaceSm))
                        Text(
                            text = stringResource(R.string.v2_battery_hidden_note),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            EntranceItem(index = 1, modifier = Modifier.fillMaxWidth()) {
                V2SearchField(
                    value = state.query,
                    onValueChange = onQueryChange,
                    modifier = Modifier.padding(
                        horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                        vertical = V2DesignTokens.SpaceXs,
                    ),
                )
            }

            // One taxonomy (v2.1.4 A4): chips read exactly like
            // the columns — All / Disable / Smart / Allow. Filters
            // stay visible in both paths; hiding them would trap a
            // filter chosen while Shizuku was connected. Chips wrap
            // instead of squeezing at 320 dp.
            androidx.compose.foundation.layout.FlowRow(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                        vertical = V2DesignTokens.SpaceXs,
                    ),
                horizontalArrangement = Arrangement.spacedBy(V2DesignTokens.SpaceSm),
                verticalArrangement = Arrangement.spacedBy(V2DesignTokens.SpaceSm),
            ) {
                BatteryFilterChip(
                    label = stringResource(R.string.v2_filter_all),
                    selected = state.filter == BatteryFilter.ALL,
                    onClick = { onFilterChange(BatteryFilter.ALL) },
                )
                BatteryFilterChip(
                    label = stringResource(R.string.v2_battery_disable),
                    selected = state.filter == BatteryFilter.DISABLED,
                    onClick = { onFilterChange(BatteryFilter.DISABLED) },
                )
                BatteryFilterChip(
                    label = stringResource(R.string.v2_battery_smart),
                    selected = state.filter == BatteryFilter.SMART,
                    onClick = { onFilterChange(BatteryFilter.SMART) },
                )
                BatteryFilterChip(
                    label = stringResource(R.string.v2_battery_allow_short),
                    selected = state.filter == BatteryFilter.ALWAYS_ALLOW,
                    onClick = { onFilterChange(BatteryFilter.ALWAYS_ALLOW) },
                )
            }

            // System-components toggle (v2.1.4 A5/A8): compact
            // row with the state spelled out in words, so on/off
            // is unmistakable in every theme and the caption always
            // matches what the list shows.
            com.appcontrol.pro.ui.v2.components.SystemAppsToggleRow(
                showSystemApps = state.showSystemApps,
                systemComponentCount = systemComponentCount,
                onShowSystemChange = onShowSystemChange,
            )

            Box(modifier = Modifier.weight(1f)) {
                when {
                    state.loading -> BatteryLoadingState()
                    state.loadError != null -> Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.Center,
                    ) {
                        EmptyState(
                            icon = Icons.Rounded.ErrorOutline,
                            title = stringResource(R.string.v2_load_failed_title),
                            message = state.loadError.orEmpty(),
                            actionText = stringResource(R.string.v213_retry),
                            onAction = onRetry,
                        )
                    }
                    visibleApps.isEmpty() -> Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.Center,
                    ) {
                        // Honest empty state per cause (v2.1.3):
                        // hidden system matches offer the switch,
                        // unevaluable Tier-0 filters explain
                        // themselves, plain no-match offers reset.
                        val emptyKind = batteryEmptyKind(state)
                        EmptyState(
                            icon = Icons.Rounded.SearchOff,
                            title = stringResource(R.string.v2_no_apps_title),
                            message = stringResource(
                                when (emptyKind) {
                                    BatteryEmptyKind.HIDDEN_SYSTEM_MATCH ->
                                        R.string.v213_empty_hidden_system
                                    BatteryEmptyKind.NO_APPS ->
                                        R.string.v213_empty_no_apps
                                    BatteryEmptyKind.FILTER_MODE_UNREADABLE ->
                                        R.string.v214_empty_filter_unreadable
                                    BatteryEmptyKind.SEARCH_NO_MATCH ->
                                        if (state.filter != BatteryFilter.ALL) {
                                            R.string.v213_empty_filter_no_match
                                        } else {
                                            R.string.v2_no_apps_sub
                                        }
                                },
                            ),
                            actionText = when (emptyKind) {
                                BatteryEmptyKind.HIDDEN_SYSTEM_MATCH ->
                                    stringResource(R.string.v2_battery_show_system)
                                BatteryEmptyKind.FILTER_MODE_UNREADABLE ->
                                    stringResource(R.string.v2_filter_all)
                                BatteryEmptyKind.SEARCH_NO_MATCH -> when {
                                    state.filter != BatteryFilter.ALL ->
                                        stringResource(R.string.v2_filter_all)
                                    state.query.isNotEmpty() ->
                                        stringResource(R.string.v2_clear)
                                    else -> null
                                }
                                BatteryEmptyKind.NO_APPS -> null
                            },
                            onAction = when (emptyKind) {
                                BatteryEmptyKind.HIDDEN_SYSTEM_MATCH ->
                                    ({ onShowSystemChange(true) })
                                BatteryEmptyKind.FILTER_MODE_UNREADABLE ->
                                    ({ onFilterChange(BatteryFilter.ALL) })
                                BatteryEmptyKind.SEARCH_NO_MATCH -> when {
                                    state.filter != BatteryFilter.ALL ->
                                        ({ onFilterChange(BatteryFilter.ALL) })
                                    state.query.isNotEmpty() ->
                                        ({ onQueryChange("") })
                                    else -> null
                                }
                                BatteryEmptyKind.NO_APPS -> null
                            },
                        )
                    }
                    else -> LazyColumn(
                        contentPadding = PaddingValues(
                            start = listPadding.calculateStartPadding(
                                androidx.compose.ui.unit.LayoutDirection.Ltr,
                            ),
                            top = 2.dp,
                            end = listPadding.calculateEndPadding(
                                androidx.compose.ui.unit.LayoutDirection.Ltr,
                            ),
                            bottom = V2DesignTokens.ListBottomPadding,
                        ),
                        // Dense list (v2.1.4 A9): tight card
                        // spacing so 5-6 apps fit one screen.
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        if (state.offenders.isNotEmpty()) {
                            item(key = "offenders", contentType = "topUsage") {
                                TopUsageCard(
                                    title = stringResource(
                                        R.string.v2_offenders_battery_title,
                                    ),
                                    body = stringResource(
                                        R.string.v2_offenders_battery_body,
                                    ),
                                    offenders = state.offenders,
                                    modifier = Modifier.animateItem(),
                                )
                            }
                        }
                        stickyHeader(key = "table-header", contentType = "tableHeader") {
                            TableHeader()
                        }
                        itemsIndexed(
                            visibleApps,
                            key = { _, item -> item.packageName },
                            contentType = { _, _ -> "batteryApp" },
                        ) { _, item ->
                            BatteryAppRow(
                                item = item,
                                directControl = state.directControl,
                                enabled = !state.loading,
                                onModeChange = { mode ->
                                    onModeChange(item.packageName, mode)
                                },
                                onModeGuidance = { mode ->
                                    guidancePackage = item.packageName
                                    guidanceModeName = mode.name
                                },
                                onOpenSettings = {
                                    onOpenAppSettings(item.packageName)
                                },
                                modifier = Modifier.animateItem(),
                            )
                        }
                    }
                }
            }
        }

        // No-Shizuku mode guidance (v2.1.4): tapping a circle
        // explains the exact system choice for that mode, then
        // opens the app's battery page. On return the list
        // re-reads the real state (refreshOnResume), so the
        // circle reflects what the user actually set.
        val guidanceItem = guidancePackage?.let { pkg ->
            state.apps.firstOrNull { it.packageName == pkg }
        }
        val guidanceMode = guidanceModeName?.let { name ->
            runCatching { BatteryMode.valueOf(name) }.getOrNull()
        }
        if (guidanceItem != null && guidanceMode != null) {
            val modeLabel = stringResource(
                when (guidanceMode) {
                    BatteryMode.DISABLE -> R.string.v2_battery_disable
                    BatteryMode.SMART -> R.string.v2_battery_smart
                    BatteryMode.ALWAYS_ALLOW -> R.string.v2_battery_allow_short
                },
            )
            val steps = stringResource(
                when (guidanceMode) {
                    BatteryMode.DISABLE -> R.string.v214_battery_guide_disable
                    BatteryMode.SMART -> R.string.v214_battery_guide_smart
                    BatteryMode.ALWAYS_ALLOW -> R.string.v214_battery_guide_allow
                },
                guidanceItem.appName,
            )
            val lead = when (
                batteryGuidanceKind(
                    modeKnown = guidanceItem.modeKnown,
                    currentMode = guidanceItem.mode,
                    tappedMode = guidanceMode,
                )
            ) {
                BatteryGuidanceKind.ALREADY_SET -> stringResource(
                    R.string.v214_battery_guide_already,
                    guidanceItem.appName,
                    modeLabel,
                )
                BatteryGuidanceKind.UNREADABLE -> stringResource(
                    R.string.v214_battery_guide_unreadable,
                    guidanceItem.appName,
                )
                BatteryGuidanceKind.NORMAL -> null
            }
            val common = stringResource(R.string.v214_battery_guide_common)
            com.appcontrol.pro.ui.v2.components.V2ConfirmDialog(
                title = stringResource(
                    R.string.v214_battery_guide_title,
                    guidanceItem.appName,
                    modeLabel,
                ),
                body = listOfNotNull(lead, steps, common).joinToString("\n\n"),
                confirmLabel = stringResource(R.string.v2_battery_open_settings),
                onConfirm = {
                    val pkg = guidanceItem.packageName
                    guidancePackage = null
                    guidanceModeName = null
                    onOpenAppSettings(pkg)
                },
                onDismiss = {
                    guidancePackage = null
                    guidanceModeName = null
                },
            )
        }
    }
}

/** One mode filter chip: check + label when selected (48 dp touch). */
@Composable
private fun BatteryFilterChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = {
            Text(
                text = label,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
        },
        leadingIcon = if (selected) {
            {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    modifier = Modifier.size(V2DesignTokens.IconChip),
                )
            }
        } else {
            null
        },
        colors = FilterChipDefaults.filterChipColors(
            selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
            selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer,
            selectedLeadingIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
        ),
        modifier = Modifier.heightIn(min = V2DesignTokens.MinTouchTarget),
    )
}

/**
 * Compact "Show system apps" row (v2.1.4 A5): title + an
 * explicit On/Off state line with the exact component count,
 * and a Material switch. The whole row toggles (48 dp+ target).
 * The caption counts only core system components without a
 * home-screen icon — the apps this toggle actually hides;
 * OEM preinstalled apps with a launcher entry always list as
 * regular controllable apps, so list and caption agree.
 */


/** Centered glass loading card — same surface language as the dashboard. */
@Composable
private fun BatteryLoadingState(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter),
        contentAlignment = Alignment.Center,
    ) {
        GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
            Column(
                modifier = Modifier.padding(
                    horizontal = V2DesignTokens.Space2xl,
                    vertical = 28.dp,
                ),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                CircularProgressIndicator(
                    modifier = Modifier.size(36.dp),
                    strokeWidth = 3.5.dp,
                    color = MaterialTheme.colorScheme.primary,
                )
                Spacer(Modifier.height(14.dp))
                Text(
                    text = stringResource(R.string.v2_loading_apps),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.v2_loading_apps_sub),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/**
 * Sticky table header (v2.1.4): the three mode labels sit
 * exactly over the row circles because header and rows share
 * one inset ([batteryContentInset]) and one column geometry
 * ([BatteryTableGeometry]) — the LazyColumn content padding
 * already applied the screen gutter to both. There is no left
 * "Application" label competing for width (the v2.1.3 header
 * squeezed it to "A…"); app names head their own rows. Solid
 * surface so rows never slide under it.
 */
@Composable
private fun TableHeader() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = batteryContentInset(),
                    // Density fix (§A.9): slimmer sticky header;
                    // labels stay whole (same type tiers).
                    vertical = V2DesignTokens.SpaceXs,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Spacer(Modifier.weight(1f))
            // Result-icon slot in rows, kept in the header so the
            // mode labels stay over their circles.
            Spacer(Modifier.width(ResultSlotWidth))
            ColumnHeader(
                text = stringResource(R.string.v2_battery_disable),
                color = ScoreColors.criticalText(
                    com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark,
                ),
            )
            ColumnHeader(
                text = stringResource(R.string.v2_battery_smart),
                color = MaterialTheme.colorScheme.primary,
            )
            ColumnHeader(
                text = stringResource(R.string.v2_battery_allow_short),
                color = ScoreColors.excellentText(
                    com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark,
                ),
            )
        }
        HorizontalDivider(
            color = MaterialTheme.colorScheme.outline.copy(alpha = 0.5f),
        )
    }
}

@Composable
private fun ColumnHeader(text: String, color: Color) {
    val fontScale = androidx.compose.ui.platform.LocalDensity.current.fontScale
    Text(
        text = text,
        // Large font scales step down a type size so the labels
        // stay whole inside the fixed column instead of
        // ellipsizing (unit-tested threshold).
        style = when (BatteryTableGeometry.headerLabelTier(fontScale)) {
            0 -> MaterialTheme.typography.labelLarge
            1 -> MaterialTheme.typography.labelMedium
            else -> MaterialTheme.typography.labelSmall
        },
        fontWeight = FontWeight.Bold,
        color = color,
        textAlign = TextAlign.Center,
        maxLines = 1,
        softWrap = false,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier.requiredWidth(modeColumnWidth()),
    )
}

@Composable
private fun LegendRow(color: Color, title: String, body: String, textColor: Color = color) {
    Row(
        verticalAlignment = Alignment.Top,
        modifier = Modifier.padding(vertical = V2DesignTokens.SpaceXs),
    ) {
        Box(
            modifier = Modifier
                .padding(top = 5.dp)
                .size(10.dp)
                .clip(CircleShape)
                .background(color),
        )
        Spacer(Modifier.width(V2DesignTokens.SpaceMd))
        Column {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = textColor,
            )
            Text(
                text = body,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
private fun BatteryAppRow(
    item: BatteryAppItem,
    directControl: Boolean,
    enabled: Boolean,
    onModeChange: (BatteryMode) -> Unit,
    onModeGuidance: (BatteryMode) -> Unit,
    onOpenSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    // Two-tier row: icon + name/estimate get the full
    // card width on the first tier; the mode circles own the
    // second tier under the sticky header labels (v2.1.4: the
    // Tier-0 settings button no longer shares this row —
    // sharing it squeezed the Allow circle into an oval; the
    // settings jump now lives in the mode guidance dialog and
    // the card-body tap). Apps whose mode cannot be changed
    // show the reason instead of selectors.
    GlassCard(
        modifier = modifier
            .fillMaxWidth()
            .applyingPulse(active = item.applying, cornerRadius = com.appcontrol.pro.ui.v2.theme.innerGeometry().compactCardRadius),
        shape = MaterialTheme.shapes.large,
        // No-Shizuku: tapping the card body opens the battery
        // page directly; tapping a circle shows that mode's
        // guidance first. Unchangeable apps have no dead taps.
        onClick = if (directControl || !item.changeable) null else onOpenSettings,
    ) {
        Column(
            modifier = Modifier.padding(
                horizontal = batteryContentInset(),
                // Compact rows (v2.1.4 A9 density fix): 6 dp
                // vertical padding in every theme — the 48 dp
                // selector tier carries the touch rhythm, so
                // the padding above/below it can be tight
                // without shrinking any target. 5-6 apps fit
                // the first screen (§A.9).
                vertical = 6.dp,
            ),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIcon(
                    packageName = item.packageName,
                    appName = item.appName,
                    size = 28.dp,
                )
                Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = item.appName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    // Secondary line only with real per-app
                    // information (v2.1.4 A6): a measured estimate
                    // or the unreadable-state note. No filler.
                    // Density fix (§A.9): the bucket label stays
                    // on ONE line at ≥360 dp, and the battery %
                    // badge sits BESIDE the bucket on the same
                    // line (wrapping under it only when the pair
                    // cannot fit, e.g. 320 dp / font 1.3) instead
                    // of owning a separate tier in every row.
                    val bgPct = item.usageRank.batteryBgPercent
                    val fgPct = item.usageRank.batteryFgPercent
                    val showBadge = bgPct != null && fgPct != null &&
                        com.appcontrol.pro.ui.v2.state.batteryBadgeVisible(item.usageRank)
                    if (item.bucketInfo.isNotBlank() || showBadge) {
                        androidx.compose.foundation.layout.FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(
                                V2DesignTokens.SpaceSm,
                            ),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            if (item.bucketInfo.isNotBlank()) {
                                Text(
                                    text = item.bucketInfo,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    // One line at ≥360 dp; below
                                    // that, two lines so long
                                    // estimates wrap instead of
                                    // ellipsizing at 320 dp /
                                    // font-scale 1.3 (Worker L).
                                    maxLines = if (
                                        androidx.compose.ui.platform.LocalConfiguration
                                            .current.screenWidthDp >= 360
                                    ) {
                                        1
                                    } else {
                                        2
                                    },
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            // Battery % badge (v2.1.4): total
                            // with BG/FG split + averaging
                            // window; "≈" when estimated.
                            // Absent when no honest figure.
                            if (showBadge) {
                                com.appcontrol.pro.ui.v2.components.BatteryPercentBadge(
                                    bgPercent = bgPct!!,
                                    fgPercent = fgPct!!,
                                    estimated = item.usageRank.batteryEstimated,
                                    windowDays = item.usageRank.batteryWindowDays,
                                )
                            }
                        }
                    }
                }
                // Fixed result-icon slot: the header alignment and
                // circle columns never shift when a result appears.
                Box(
                    modifier = Modifier.width(ResultSlotWidth),
                    contentAlignment = Alignment.Center,
                ) {
                    val resultMotionScale = rememberMotionScale()
                    // AnimatedVisibility's RowScope overload cannot be
                    // called inside this Box; animate alpha/scale
                    // directly (same fade + pop feel, fixed slot).
                    val successAlpha by androidx.compose.animation.core.animateFloatAsState(
                        targetValue = if (directControl && item.lastResultSuccess == true) 1f else 0f,
                        animationSpec = motionTween(MotionTokens.DurationFast, resultMotionScale),
                        label = "batteryResultSuccess",
                    )
                    val failureAlpha by androidx.compose.animation.core.animateFloatAsState(
                        targetValue = if (directControl && item.lastResultSuccess == false) 1f else 0f,
                        animationSpec = motionTween(MotionTokens.DurationFast, resultMotionScale),
                        label = "batteryResultFailure",
                    )
                    if (successAlpha > 0f) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = stringResource(
                                R.string.v2_battery_applied_desc,
                            ),
                            tint = ScoreColors.excellentText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                            modifier = Modifier
                                .size(V2DesignTokens.IconSmall)
                                .graphicsLayer {
                                    alpha = successAlpha
                                    val s = 0.5f + 0.5f * successAlpha
                                    scaleX = s
                                    scaleY = s
                                },
                        )
                    }
                    if (failureAlpha > 0f) {
                        Icon(
                            imageVector = Icons.Rounded.ErrorOutline,
                            contentDescription = stringResource(
                                R.string.v2_battery_failed_desc,
                            ),
                            tint = ScoreColors.criticalText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                            modifier = Modifier
                                .size(V2DesignTokens.IconSmall)
                                .graphicsLayer {
                                    alpha = failureAlpha
                                    val s = 0.5f + 0.5f * failureAlpha
                                    scaleX = s
                                    scaleY = s
                                },
                        )
                    }
                }
            }

            if (item.changeable) {
                // Selector tier (v2.1.4): the circles own this row.
                // Only fixed geometry lives here — weighted spacer,
                // result slot, three required-width columns — so no
                // sibling can squeeze a circle out of shape, and the
                // columns line up with the sticky header by
                // construction (same inset, same constants).
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Spacer(Modifier.weight(1f))
                    Spacer(Modifier.width(ResultSlotWidth))
                    ModeCell(
                        mode = BatteryMode.DISABLE,
                        item = item,
                        enabled = enabled,
                        directControl = directControl,
                        selectedColor = ScoreColors.Critical,
                        checkColor = Color.White,
                        modeLabel = stringResource(R.string.v2_battery_disable),
                        onTap = {
                            when (
                                batteryTapAction(
                                    directControl = directControl,
                                    changeable = item.changeable,
                                    modeKnown = item.modeKnown,
                                    currentMode = item.mode,
                                    tappedMode = BatteryMode.DISABLE,
                                    applying = item.applying,
                                )
                            ) {
                                BatteryTapAction.APPLY -> onModeChange(BatteryMode.DISABLE)
                                BatteryTapAction.SHOW_GUIDANCE ->
                                    onModeGuidance(BatteryMode.DISABLE)
                                BatteryTapAction.IGNORE -> Unit
                            }
                        },
                    )
                    ModeCell(
                        mode = BatteryMode.SMART,
                        item = item,
                        enabled = enabled,
                        directControl = directControl,
                        selectedColor = MaterialTheme.colorScheme.primary,
                        checkColor = MaterialTheme.colorScheme.onPrimary,
                        modeLabel = stringResource(R.string.v2_battery_smart),
                        onTap = {
                            when (
                                batteryTapAction(
                                    directControl = directControl,
                                    changeable = item.changeable,
                                    modeKnown = item.modeKnown,
                                    currentMode = item.mode,
                                    tappedMode = BatteryMode.SMART,
                                    applying = item.applying,
                                )
                            ) {
                                BatteryTapAction.APPLY -> onModeChange(BatteryMode.SMART)
                                BatteryTapAction.SHOW_GUIDANCE ->
                                    onModeGuidance(BatteryMode.SMART)
                                BatteryTapAction.IGNORE -> Unit
                            }
                        },
                    )
                    ModeCell(
                        mode = BatteryMode.ALWAYS_ALLOW,
                        item = item,
                        enabled = enabled,
                        directControl = directControl,
                        selectedColor = ScoreColors.Excellent,
                        checkColor = MaterialTheme.colorScheme.onPrimary,
                        modeLabel = stringResource(R.string.v2_battery_allow_short),
                        onTap = {
                            when (
                                batteryTapAction(
                                    directControl = directControl,
                                    changeable = item.changeable,
                                    modeKnown = item.modeKnown,
                                    currentMode = item.mode,
                                    tappedMode = BatteryMode.ALWAYS_ALLOW,
                                    applying = item.applying,
                                )
                            ) {
                                BatteryTapAction.APPLY ->
                                    onModeChange(BatteryMode.ALWAYS_ALLOW)
                                BatteryTapAction.SHOW_GUIDANCE ->
                                    onModeGuidance(BatteryMode.ALWAYS_ALLOW)
                                BatteryTapAction.IGNORE -> Unit
                            }
                        },
                    )
                }

            } else {
                // Cannot be changed on this phone (v2.1.4): honest
                // reason in place of dead selectors.
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = V2DesignTokens.MinTouchTarget),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Info,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(V2DesignTokens.IconSmall),
                    )
                    Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                    Text(
                        text = stringResource(
                            when (item.unchangeableReason) {
                                com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.SYSTEM_UID ->
                                    R.string.v214_battery_unchangeable_system
                                com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.PERSISTENT ->
                                    R.string.v214_battery_unchangeable_persistent
                                com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.DEVICE_OWNER ->
                                    R.string.v214_battery_unchangeable_owner
                                com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.ROLE_HOLDER ->
                                    R.string.v214_battery_unchangeable_role
                                com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.FIXED_EXEMPTION ->
                                    R.string.v214_battery_unchangeable_exempt
                                com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.PACKAGE_MISSING,
                                null -> R.string.v214_battery_unchangeable_generic
                            },
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            // Unreadable-mode reason (v2.1.4 Worker L): its own
            // full-width line so the usage figure above stays
            // clean and the reason is never mistaken for data.
            if (item.stateReasonLabel != null) {
                Text(
                    text = item.stateReasonLabel,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(
                        start = 36.dp, // icon 28 + SpaceSm spacer
                        top = V2DesignTokens.SpaceXs,
                    ),
                )
            }

            if (directControl) {
                val messageMotionScale = rememberMotionScale()
                AnimatedVisibility(
                    visible = item.lastResultMessage != null,
                    enter = fadeIn(motionTween(MotionTokens.DurationStandard, messageMotionScale)) +
                        expandVertically(
                            motionSpringSize(messageMotionScale),
                        ),
                    exit = fadeOut(motionTween(MotionTokens.DurationFast, messageMotionScale)),
                ) {
                    Text(
                        text = item.lastResultMessage.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = if (item.lastResultSuccess == false) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.padding(
                            start = 36.dp, // icon 28 + SpaceSm spacer
                            top = V2DesignTokens.SpaceXs,
                        ),
                    )
                }
            }
        }
    }
}

/**
 * One mode selector cell (v2.1.4): the shared [V2RadioCircle]
 * in a required-width column, identical in both paths — Shizuku
 * taps apply, No-Shizuku taps show guidance (the selected circle
 * stays tappable there so its guidance is reachable). The
 * required width plus the radio's required square size make the
 * v2.1.3 oval distortion structurally impossible.
 */
@Composable
private fun ModeCell(
    mode: BatteryMode,
    item: BatteryAppItem,
    enabled: Boolean,
    directControl: Boolean,
    selectedColor: Color,
    checkColor: Color,
    modeLabel: String,
    onTap: () -> Unit,
) {
    Box(
        modifier = Modifier
            .requiredWidth(modeColumnWidth())
            .heightIn(min = V2DesignTokens.MinTouchTarget),
        contentAlignment = Alignment.Center,
    ) {
        val cellMotionScale = rememberMotionScale()
        // Selection rides in targetState: AnimatedContent does not
        // re-run its content lambda for captured-value changes
        // while targetState is unchanged, so a Tier-0 return
        // readback (mode changes, applying stays false) left the
        // circle showing the stale selection (D1 tier0 failure).
        // Keying the transition on (applying, selected) makes
        // the circle always reflect the real system mode.
        val cellSelected = item.modeKnown && item.mode == mode
        androidx.compose.animation.AnimatedContent(
            targetState = (item.applying && item.applyingMode == mode) to cellSelected,
            transitionSpec = {
                (fadeIn(motionTween(MotionTokens.DurationFast, cellMotionScale)) +
                    scaleIn(
                        animationSpec = motionSpring(MotionTokens.BouncySpring, cellMotionScale),
                        initialScale = 0.7f,
                    )) togetherWith
                    fadeOut(motionTween(MotionTokens.DurationFast, cellMotionScale))
            },
            label = "batteryModeCell",
        ) { (applying, selected) ->
            if (applying) {
                CircularProgressIndicator(
                    modifier = Modifier.size(22.dp),
                    strokeWidth = 2.5.dp,
                    color = selectedColor,
                )
            } else {
                V2RadioCircle(
                    selected = selected,
                    enabled = enabled,
                    allowReselect = !directControl,
                    description = stringResource(
                        R.string.v2_battery_mode_desc,
                        item.appName,
                        modeLabel,
                    ),
                    onClick = onTap,
                    selectedColor = selectedColor,
                    checkColor = checkColor,
                )
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210, heightDp = 1100)
@Composable
private fun BackgroundBatteryPreview() {
    AmarV2Theme {
        BackgroundBatteryScreen(
            state = BatteryUiState(
                shizukuStatus = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
                directControl = true,
                apps = listOf(
                    BatteryAppItem(
                        "com.example.chat", "Example Chat", mode = BatteryMode.SMART,
                        bucketInfo = "≈ 25 min foreground-service time today",
                    ),
                    BatteryAppItem(
                        "com.example.shop", "Shop Deals", mode = BatteryMode.DISABLE,
                        bucketInfo = "≈ 8 min rough estimate · 3.2 MB background data",
                        lastResultSuccess = true,
                        lastResultMessage = "Verified: background run ignored.",
                    ),
                    BatteryAppItem(
                        "com.example.music", "Music Player", mode = BatteryMode.ALWAYS_ALLOW,
                        bucketInfo = "≈ 42 min awake in the last 24 hours",
                    ),
                    BatteryAppItem(
                        "com.example.sync", "Sync Service", mode = BatteryMode.SMART,
                        bucketInfo = "",
                        applying = true,
                        applyingMode = BatteryMode.DISABLE,
                    ),
                ),
            ),
            onBack = {},
            onQueryChange = {},
            onFilterChange = {},
            onShowSystemChange = {},
            onModeChange = { _, _ -> },
            onOpenAppSettings = {},
            onRetry = {},
            onShizukuDownload = {},
            onShizukuStart = {},
            onShizukuAuthorize = {},
        )
    }
}
