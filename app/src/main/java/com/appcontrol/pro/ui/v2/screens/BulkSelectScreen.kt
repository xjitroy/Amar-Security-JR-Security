package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.components.AnimatedSuccessCheck
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EmptyState
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.MintButton
import com.appcontrol.pro.ui.v2.BulkDirection
import com.appcontrol.pro.ui.v2.components.ShizukuConnectionBar
import com.appcontrol.pro.ui.v2.components.StateChip
import com.appcontrol.pro.ui.v2.components.TierChip
import com.appcontrol.pro.ui.v2.components.V2AppRow
import com.appcontrol.pro.ui.v2.components.V2Checkbox
import com.appcontrol.pro.ui.v2.components.V2ConfirmDialog
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.V2SearchField
import com.appcontrol.pro.ui.v2.components.V2SwitchRow
import com.appcontrol.pro.ui.v2.components.applyingPulse
import com.appcontrol.pro.ui.v2.components.rememberAnimatedInt
import com.appcontrol.pro.ui.v2.components.v2ListPadding
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkPhase
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.ui.v2.state.OffenderUi
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionSpringSize
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Shared bulk-select pattern behind Notification Control and Background Data:
 * search → select apps → sticky confirm bar → confirm dialog → sequential
 * apply with progress → per-app verified results. Parameterized by copy so
 * both screens stay pixel-identical in behavior.
 *
 * v2.1.3 list-first rebuild: the app list owns the screen height;
 * explanations collapse into a "How it works" section (collapsed by
 * default); obscure system components stay hidden until "Show system
 * apps" is on; the confirm bar appears only with a selection, so
 * "Open settings for 0" can never show.
 */
@Composable
fun BulkSelectScreen(
    title: String,
    subtitle: String,
    /** Collapsible "How it works" body for this control. */
    helpText: String,
    state: BulkUiState,
    stateLabel: (BulkAppState) -> String,
    stateIsActive: (BulkAppState) -> Boolean,
    confirmButtonLabel: (Int) -> String,
    confirmDialogTitle: (Int) -> String,
    confirmDialogBody: String,
    onBack: () -> Unit,
    onQueryChange: (String) -> Unit,
    onShowSystemChange: (Boolean) -> Unit,
    onToggleApp: (String) -> Unit,
    onSelectAllVisible: () -> Unit,
    onClearSelection: () -> Unit,
    onConfirmApply: () -> Unit,
    onRetry: () -> Unit,
    onDismissResults: () -> Unit,
    onRestoreOne: (String) -> Unit,
    /** Tier-0 walkthrough: open this app's system settings page. */
    onOpenAppSettings: (String) -> Unit,
    /** Tier-0 walkthrough: tick/untick an app as done. */
    onToggleWalkthroughDone: (String) -> Unit,
    /**
     * Guided-path guidance naming the exact toggle on the settings
     * page this control opens (v2.1.4). Null → the generic body.
     */
    walkthroughBody: String? = null,
    /** Guided-path guidance for the restore direction (v2.1.4). */
    restoreWalkthroughBody: String? = null,
    /** Reversible selection (v2.1.4): mode toggle + restore copy. */
    onDirectionChange: (BulkDirection) -> Unit = {},
    applyModeLabel: String = "",
    restoreModeLabel: String = "",
    restoreConfirmButtonLabel: (Int) -> String = confirmButtonLabel,
    restoreConfirmDialogTitle: (Int) -> String = confirmDialogTitle,
    restoreConfirmDialogBody: String = confirmDialogBody,
    /** Results-screen undo: runs the opposite direction. */
    onUndoOne: (String) -> Unit = onRestoreOne,
    /** Dismiss the transient action-failure banner. */
    onDismissActionError: () -> Unit = {},
    /**
     * Daily-metric badge icon for this control (bell for
     * notifications, signal bars for data; v2.1.4). Null → rows
     * show no badge even when a figure was measured.
     */
    metricBadgeIcon: androidx.compose.ui.graphics.vector.ImageVector? = null,
    /** Top-offenders heading for this control (notifications / data). */
    offendersTitle: String = "",
    onShizukuDownload: () -> Unit,
    onShizukuStart: () -> Unit,
    onShizukuAuthorize: () -> Unit,
    /** Connected-state bar action (opens Shizuku to manage). */
    onShizukuManage: () -> Unit = onShizukuStart,
    modifier: Modifier = Modifier,
) {
    var showConfirm by remember { mutableStateOf(false) }
    val selecting = state.phase == BulkPhase.SELECTING
    val confirmBar: (@Composable () -> Unit)? =
        if (selecting && confirmBarVisible(state.selectedCount)) {
            {
                ConfirmBarContent(
                    selectedCount = state.selectedCount,
                    buttonLabel = if (state.directControl) {
                        if (state.direction == BulkDirection.APPLY) {
                            confirmButtonLabel(state.selectedCount)
                        } else {
                            restoreConfirmButtonLabel(state.selectedCount)
                        }
                    } else {
                        stringResource(
                            R.string.v2_bulk_open_settings_fmt,
                            state.selectedCount,
                        )
                    },
                    onConfirmClick = { showConfirm = true },
                )
            }
        } else {
            null
        }

    V2ScreenScaffold(
        modifier = modifier,
        title = title,
        subtitle = subtitle,
        onBack = onBack,
        bottomBar = confirmBar,
    ) { listPadding ->
        val phaseMotionScale = rememberMotionScale()
        AnimatedContent(
            targetState = state.phase,
            transitionSpec = {
                (fadeIn(motionTween(MotionTokens.DurationStandard, phaseMotionScale)) +
                    scaleIn(
                        animationSpec = motionSpring(
                            MotionTokens.GentleSpring,
                            phaseMotionScale,
                        ),
                        initialScale = 0.985f,
                    )) togetherWith
                    fadeOut(motionTween(MotionTokens.DurationFast, phaseMotionScale))
            },
            label = "bulkPhase",
            modifier = Modifier.fillMaxSize(),
        ) { phase ->
            when (phase) {
                BulkPhase.WALKTHROUGH -> WalkthroughContent(
                    state = state,
                    walkthroughBody = if (state.direction == BulkDirection.APPLY) {
                        walkthroughBody
                            ?: stringResource(R.string.v2_bulk_walkthrough_body)
                    } else {
                        restoreWalkthroughBody
                            ?: walkthroughBody
                            ?: stringResource(R.string.v2_bulk_walkthrough_body)
                    },
                    onOpenAppSettings = onOpenAppSettings,
                    onToggleWalkthroughDone = onToggleWalkthroughDone,
                    onFinish = onDismissResults,
                    modifier = Modifier.fillMaxSize(),
                )
                BulkPhase.RESULTS -> ResultsContent(
                    state = state,
                    onDismissResults = onDismissResults,
                    onRestoreOne = onUndoOne,
                    modifier = Modifier.fillMaxSize(),
                )
                BulkPhase.APPLYING -> ApplyingContent(
                    state = state,
                    modifier = Modifier.fillMaxSize(),
                )
                BulkPhase.SELECTING -> SelectingContent(
                    state = state,
                    helpText = helpText,
                    stateLabel = stateLabel,
                    stateIsActive = stateIsActive,
                    offendersTitle = offendersTitle,
                    listPadding = listPadding,
                    onQueryChange = onQueryChange,
                    onShowSystemChange = onShowSystemChange,
                    onToggleApp = onToggleApp,
                    onSelectAllVisible = onSelectAllVisible,
                    onClearSelection = onClearSelection,
                    onDirectionChange = onDirectionChange,
                    applyModeLabel = applyModeLabel,
                    restoreModeLabel = restoreModeLabel,
                    onRestoreOne = onRestoreOne,
                    onOpenAppSettings = onOpenAppSettings,
                    onDismissActionError = onDismissActionError,
                    onRetry = onRetry,
                    onShizukuDownload = onShizukuDownload,
                    onShizukuStart = onShizukuStart,
                    onShizukuAuthorize = onShizukuAuthorize,
                    onShizukuManage = onShizukuManage,
                    metricBadgeIcon = metricBadgeIcon,
                    modifier = Modifier.fillMaxSize(),
                )
            }
        }
    }

    if (showConfirm) {
        V2ConfirmDialog(
            title = if (state.directControl) {
                if (state.direction == BulkDirection.APPLY) {
                    confirmDialogTitle(state.selectedCount)
                } else {
                    restoreConfirmDialogTitle(state.selectedCount)
                }
            } else {
                stringResource(R.string.v2_bulk_walkthrough_title)
            },
            body = if (state.directControl) {
                if (state.direction == BulkDirection.APPLY) {
                    confirmDialogBody
                } else {
                    restoreConfirmDialogBody
                }
            } else if (state.direction == BulkDirection.APPLY) {
                walkthroughBody ?: stringResource(R.string.v2_bulk_walkthrough_body)
            } else {
                restoreWalkthroughBody
                    ?: walkthroughBody
                    ?: stringResource(R.string.v2_bulk_walkthrough_body)
            },
            confirmLabel = stringResource(
                if (state.directControl) {
                    R.string.v2_confirm_apply
                } else {
                    R.string.v2_open
                },
            ),
            onConfirm = {
                showConfirm = false
                onConfirmApply()
            },
            onDismiss = { showConfirm = false },
        )
    }
}

/** The sticky confirm bar exists only with a non-empty selection. */
fun confirmBarVisible(selectedCount: Int): Boolean = selectedCount > 0

/**
 * Confirm-bar layout (v2.1.4): below 360 dp the count label and the
 * confirm button stack vertically. Side by side, a long Bengali
 * button label ("১২টির জন্য বন্ধ করুন") squeezed the weighted count
 * text into a one-character ellipsis stub at 320 dp.
 */
fun confirmBarStacked(widthDp: Int): Boolean = widthDp < 360

/** Why the bulk list is empty (drives the honest empty-state copy). */
enum class BulkEmptyKind { NO_APPS, SEARCH_NO_MATCH, HIDDEN_SYSTEM_MATCH }

fun bulkEmptyKind(
    query: String,
    apps: List<BulkAppItem>,
    showSystemApps: Boolean,
): BulkEmptyKind {
    if (apps.isEmpty()) return BulkEmptyKind.NO_APPS
    val q = query.trim().lowercase()
    val hiddenMatch = !showSystemApps && apps.any { item ->
        item.isSystemApp &&
            (q.isEmpty() || item.appName.lowercase().contains(q) ||
                item.packageName.lowercase().contains(q))
    }
    return if (hiddenMatch) BulkEmptyKind.HIDDEN_SYSTEM_MATCH else BulkEmptyKind.SEARCH_NO_MATCH
}

// ---------------------------------------------------------------------------
// Selecting
// ---------------------------------------------------------------------------

/**
 * Two-option direction selector (v2.1.4 reversible
 * selection): equal-width radio segments, >= 48 dp targets,
 * labels wrap to two lines instead of truncating at 320 dp /
 * font-scale 1.3.
 */
@Composable
private fun DirectionToggle(
    direction: BulkDirection,
    applyLabel: String,
    restoreLabel: String,
    onDirectionChange: (BulkDirection) -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        listOf(
            BulkDirection.APPLY to applyLabel,
            BulkDirection.RESTORE to restoreLabel,
        ).forEach { (option, label) ->
            val selected = direction == option
            val interaction = remember(option) { MutableInteractionSource() }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = V2DesignTokens.MinTouchTarget)
                    .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape())
                    .background(
                        if (selected) {
                            MaterialTheme.colorScheme.primaryContainer
                        } else {
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
                        },
                    )
                    .selectable(
                        selected = selected,
                        interactionSource = interaction,
                        indication = null,
                        role = Role.RadioButton,
                        onClick = { onDirectionChange(option) },
                    )
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = if (selected) {
                        MaterialTheme.colorScheme.onPrimaryContainer
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun SelectingContent(
    state: BulkUiState,
    helpText: String,
    stateLabel: (BulkAppState) -> String,
    stateIsActive: (BulkAppState) -> Boolean,
    offendersTitle: String,
    listPadding: PaddingValues,
    onQueryChange: (String) -> Unit,
    onShowSystemChange: (Boolean) -> Unit,
    onToggleApp: (String) -> Unit,
    onSelectAllVisible: () -> Unit,
    onClearSelection: () -> Unit,
    onDirectionChange: (BulkDirection) -> Unit,
    applyModeLabel: String,
    restoreModeLabel: String,
    onRestoreOne: (String) -> Unit,
    onOpenAppSettings: (String) -> Unit,
    onDismissActionError: () -> Unit,
    onRetry: () -> Unit,
    onShizukuDownload: () -> Unit,
    onShizukuStart: () -> Unit,
    onShizukuAuthorize: () -> Unit,
    onShizukuManage: () -> Unit,
    metricBadgeIcon: androidx.compose.ui.graphics.vector.ImageVector? = null,
    modifier: Modifier = Modifier,
) {
    var helpExpanded by rememberSaveable { mutableStateOf(false) }
    val visibleApps = remember(state.apps, state.query, state.showSystemApps) {
        state.visibleApps
    }
    val allVisibleSelected = remember(state.apps, state.query, state.showSystemApps) {
        state.allVisibleSelected
    }
    val selectedCount = state.selectedCount

    Column(modifier = modifier) {
        // Active control path + collapsible help toggle (one compact line).
        Row(
            modifier = Modifier.padding(
                horizontal = V2DesignTokens.ScreenGutter,
                // Density fix (§A.9): the 48 dp info button sets
                // this row's height; trim padding around it.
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
                        R.string.v2_tier_no_shizuku_desc
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                // Two lines: the path description wraps instead of
                // ellipsizing at 320 dp / font-scale 1.3 (v2.1.4).
                maxLines = 2,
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
                strong = true,
                contentPadding = V2DesignTokens.CardPaddingCompact,
            ) {
                Column {
                    Text(
                        text = stringResource(R.string.v213_how_it_works),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(V2DesignTokens.SpaceXs))
                    Text(
                        text = helpText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(V2DesignTokens.SpaceXs))
                    // Ranking explanation lives in help (checker
                    // B-4): list-first chrome stays minimal.
                    Text(
                        text = stringResource(R.string.v214_ranking_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // Shared connection bar (Worker L): fixed-height slot
        // for Connecting progress / Connected / settled states,
        // so the list never jumps as Shizuku state changes.
        ShizukuConnectionBar(
            status = state.shizukuStatus,
            onDownload = onShizukuDownload,
            onStart = onShizukuStart,
            onAuthorize = onShizukuAuthorize,
            onManage = onShizukuManage,
            modifier = Modifier.padding(
                horizontal = V2DesignTokens.ScreenGutter,
                // Density fix (§A.9): less chrome above the list.
                vertical = V2DesignTokens.SpaceXs,
            ),
        )

        // Reversible selection (v2.1.4): explicit direction
        // toggle — Jit always sees which way the confirm action
        // will apply. Switching clears the selection (VM).
        DirectionToggle(
            direction = state.direction,
            applyLabel = applyModeLabel,
            restoreLabel = restoreModeLabel,
            onDirectionChange = onDirectionChange,
            modifier = Modifier.padding(
                horizontal = V2DesignTokens.ScreenGutter,
                vertical = V2DesignTokens.SpaceXs,
            ),
        )
        // Transient action failure (restore / deep link): visible,
        // dismissible, never a silent no-op (v2.1.4).
        state.actionError?.let { actionError ->
            GlassCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        horizontal = V2DesignTokens.ScreenGutter,
                        vertical = V2DesignTokens.SpaceSm,
                    ),
                strong = true,
                contentPadding = V2DesignTokens.CardPaddingCompact,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.ErrorOutline,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(V2DesignTokens.IconMedium),
                    )
                    Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                    Text(
                        text = actionError,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                    val dismissInteraction = remember { MutableInteractionSource() }
                    TextButton(
                        onClick = onDismissActionError,
                        interactionSource = dismissInteraction,
                        modifier = Modifier
                            .heightIn(min = V2DesignTokens.MinTouchTarget)
                            .pressScale(interactionSource = dismissInteraction),
                    ) {
                        Text(
                            stringResource(R.string.v211_close),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }

        EntranceItem(index = 1, modifier = Modifier.fillMaxWidth()) {
            V2SearchField(
                value = state.query,
                onValueChange = onQueryChange,
                modifier = Modifier.padding(
                    horizontal = V2DesignTokens.ScreenGutter,
                    vertical = V2DesignTokens.SpaceXs,
                ),
            )
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = V2DesignTokens.ScreenGutter),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = androidx.compose.ui.res.pluralStringResource(
                    R.plurals.v2_selected_count,
                    selectedCount,
                    rememberAnimatedInt(selectedCount),
                ),
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = if (selectedCount > 0) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                modifier = Modifier.weight(1f),
            )
            val selectAllInteraction = remember { MutableInteractionSource() }
            TextButton(
                // ViewModel select-all only selects; "Select none" routes to
                // clear-selection so the toggle always does what it says.
                // Selection works in both tiers; only the apply path differs.
                onClick = if (allVisibleSelected) onClearSelection else onSelectAllVisible,
                interactionSource = selectAllInteraction,
                modifier = Modifier
                    .heightIn(min = V2DesignTokens.MinTouchTarget)
                    .pressScale(interactionSource = selectAllInteraction),
            ) {
                val selectMotionScale = rememberMotionScale()
                AnimatedContent(
                    targetState = allVisibleSelected,
                    transitionSpec = {
                        fadeIn(motionTween(MotionTokens.DurationFast, selectMotionScale)) togetherWith
                            fadeOut(motionTween(MotionTokens.DurationFast, selectMotionScale))
                    },
                    label = "selectAllLabel",
                ) { allSelected ->
                    Text(
                        stringResource(
                            if (allSelected) R.string.v2_select_none else R.string.v2_select_all,
                        ),
                        maxLines = 1,
                        softWrap = false,
                    )
                }
            }
            AnimatedVisibility(
                visible = selectedCount > 0,
                enter = fadeIn(motionTween(MotionTokens.DurationFast, rememberMotionScale())) +
                    scaleIn(
                        animationSpec = motionSpring(
                            MotionTokens.BouncySpring,
                            rememberMotionScale(),
                        ),
                        initialScale = 0.8f,
                    ),
                exit = fadeOut(motionTween(MotionTokens.DurationFast, rememberMotionScale())),
            ) {
                val clearInteraction = remember { MutableInteractionSource() }
                TextButton(
                    onClick = onClearSelection,
                    interactionSource = clearInteraction,
                    modifier = Modifier
                        .heightIn(min = V2DesignTokens.MinTouchTarget)
                        .pressScale(interactionSource = clearInteraction),
                ) {
                    Text(stringResource(R.string.v2_clear), maxLines = 1, softWrap = false)
                }
            }
        }

        // Shared toggle (checker B-1): explicit On/Off word +
        // hidden/shown counts, same as Background Apps.
        com.appcontrol.pro.ui.v2.components.SystemAppsToggleRow(
            showSystemApps = state.showSystemApps,
            systemComponentCount = state.apps.count { it.isSystemApp },
            onShowSystemChange = onShowSystemChange,
        )

        Box(modifier = Modifier.weight(1f)) {
            when {
                state.loading -> LoadingAppsState()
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
                    val emptyKind = bulkEmptyKind(state.query, state.apps, state.showSystemApps)
                    EmptyState(
                        icon = Icons.Rounded.SearchOff,
                        title = stringResource(R.string.v2_no_apps_title),
                        message = stringResource(
                            when (emptyKind) {
                                BulkEmptyKind.HIDDEN_SYSTEM_MATCH ->
                                    R.string.v213_empty_hidden_system
                                BulkEmptyKind.NO_APPS ->
                                    R.string.v213_empty_no_apps
                                BulkEmptyKind.SEARCH_NO_MATCH ->
                                    R.string.v2_no_apps_sub
                            },
                        ),
                        actionText = when {
                            emptyKind == BulkEmptyKind.HIDDEN_SYSTEM_MATCH ->
                                stringResource(R.string.v2_battery_show_system)
                            state.query.isNotEmpty() -> stringResource(R.string.v2_clear)
                            else -> null
                        },
                        onAction = when {
                            emptyKind == BulkEmptyKind.HIDDEN_SYSTEM_MATCH ->
                                ({ onShowSystemChange(true) })
                            state.query.isNotEmpty() -> ({ onQueryChange("") })
                            else -> null
                        },
                    )
                }
                else -> LazyColumn(
                    // Density fix (§A.9): the list starts right
                    // under the chrome (4 dp top) with tight 8 dp
                    // card spacing, so more apps fit the first
                    // screen; side/bottom padding unchanged.
                    contentPadding = PaddingValues(
                        start = listPadding.calculateStartPadding(
                            androidx.compose.ui.unit.LayoutDirection.Ltr,
                        ),
                        top = V2DesignTokens.SpaceXs,
                        end = listPadding.calculateEndPadding(
                            androidx.compose.ui.unit.LayoutDirection.Ltr,
                        ),
                        bottom = listPadding.calculateBottomPadding(),
                    ),
                    verticalArrangement = Arrangement.spacedBy(V2DesignTokens.SpaceSm),
                    modifier = Modifier.fillMaxSize(),
                ) {
                    if (state.offenders.isNotEmpty()) {
                        item(key = "offenders", contentType = "topUsage") {
                            TopUsageCard(
                                title = offendersTitle,
                                body = null,
                                offenders = state.offenders,
                                modifier = Modifier.animateItem(),
                            )
                        }
                    }
                    items(
                        visibleApps,
                        key = { it.packageName },
                        contentType = { "bulkApp" },
                    ) { item ->
                        BulkAppRow(
                            item = item,
                            stateLabel = stateLabel(item.state),
                            stateActive = stateIsActive(item.state),
                            directControl = state.directControl,
                            direction = state.direction,
                            metricBadgeIcon = metricBadgeIcon,
                            restoring = state.restoringPackage == item.packageName,
                            onToggle = { onToggleApp(item.packageName) },
                            onRestore = { onRestoreOne(item.packageName) },
                            onOpenSettings = { onOpenAppSettings(item.packageName) },
                            modifier = Modifier.animateItem(),
                        )
                    }
                }
            }
        }
    }
}

/**
 * Top-usage card (v2.1.3 rebuild): rank + icon + app name on its own
 * line, basis as the secondary line, short metric right-aligned in a
 * capped column — long metric text can never squeeze or overlap the
 * app name (the shared OffendersCard's unbounded metric column did).
 */
@Composable
internal fun TopUsageCard(
    title: String,
    body: String?,
    offenders: List<OffenderUi>,
    modifier: Modifier = Modifier,
) {
    if (offenders.isEmpty()) return
    GlassCard(
        modifier = modifier.fillMaxWidth(),
        // Density fix (§A.9): the offenders card is chrome
        // above the app list — compact padding/title/rows so
        // it stops pushing apps off the first screen. All
        // text stays whole (same maxLines rules).
        contentPadding = 12.dp,
    ) {
        Column {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (body != null) {
                Spacer(Modifier.height(V2DesignTokens.SpaceXs))
                Text(
                    text = body,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(V2DesignTokens.SpaceXs))
            offenders.forEachIndexed { index, offender ->
                if (index > 0) {
                    HorizontalDivider(
                        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
                    )
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = V2DesignTokens.SpaceXs),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "${index + 1}",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.width(28.dp),
                    )
                    AppIcon(
                        packageName = offender.packageName,
                        appName = offender.label,
                        size = V2DesignTokens.AppIconSizeSmall,
                    )
                    Spacer(Modifier.width(V2DesignTokens.SpaceMd))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = offender.label,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        val basis = listOf(offender.secondaryLabel, offender.trendLabel)
                            .filter { it.isNotBlank() }.joinToString(" · ")
                        if (basis.isNotBlank()) {
                            Text(
                                text = basis,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                    Column(
                        horizontalAlignment = Alignment.End,
                        modifier = Modifier.widthIn(min = 56.dp, max = 112.dp),
                    ) {
                        Text(
                            text = offender.primaryMetricLabel,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.End,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (offender.isEstimate) {
                            Text(
                                text = stringResource(R.string.v2_offenders_estimate),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                softWrap = false,
                            )
                        }
                    }
                }
            }
        }
    }
}

/** Centered glass loading card — same surface language as the dashboard. */
@Composable
private fun LoadingAppsState(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = V2DesignTokens.ScreenGutter),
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

@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
private fun BulkAppRow(
    item: BulkAppItem,
    stateLabel: String,
    stateActive: Boolean,
    directControl: Boolean,
    direction: BulkDirection,
    metricBadgeIcon: androidx.compose.ui.graphics.vector.ImageVector? = null,
    restoring: Boolean,
    onToggle: () -> Unit,
    onRestore: () -> Unit,
    onOpenSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    // Action availability (v2.1.4): an already-applied row cannot be
    // selected for a no-op apply; it offers Restore instead — one tap
    // with readback under Shizuku, the exact settings page without it.
    // One-tap Restore lives on already-applied rows in APPLY
    // mode; in RESTORE mode those rows are selectable and the
    // bulk confirm applies the restore (v2.1.4 reversible).
    val restoreAction: (() -> Unit)? = when {
        direction != BulkDirection.APPLY -> null
        !item.canRestore -> null
        directControl -> onRestore
        else -> onOpenSettings
    }
    // No raw package names on user surfaces (checker B-2):
    // a row without a reason or measured detail shows no
    // subtitle rather than a technical identifier.
    val subtitle = listOfNotNull(item.ineligibleReason, item.detailLabel)
        .joinToString(" · ")
        .ifBlank { null }
    V2AppRow(
        appName = item.appName,
        // Dense rhythm (§A.9): bulk lists are long control
        // lists — compact padding, 48 dp checkbox untouched.
        compact = true,
        subtitle = subtitle,
        // Three lines (v2.1.4): "Background data: 34 MB today ·
        // State needs Shizuku" ellipsized to "State needs Shizu…"
        // at 320 dp / font-scale 1.3 beside the trailing chip.
        subtitleMaxLines = 3,
        selected = item.selected,
        enabled = item.eligible || restoreAction != null,
        onClick = when {
            item.eligible -> onToggle
            restoreAction != null && !restoring -> restoreAction
            else -> null
        },
        leading = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                V2Checkbox(
                    checked = item.selected,
                    onCheckedChange = if (item.eligible) ({ onToggle() }) else null,
                    enabled = item.eligible,
                    description = stringResource(
                        R.string.v2_bulk_select_app_fmt,
                        item.appName,
                    ),
                )
                AppIcon(
                    packageName = item.packageName,
                    appName = item.appName,
                    // Small icon: checkbox + icon + chip must leave the
                    // name column readable on narrow phones.
                    size = 32.dp,
                )
            }
        },
        // State chip on its own line under the subtitle (v2.1.4):
        // in the trailing slot it squeezed the name/subtitle
        // column until "State needs Shizuku" ellipsized at
        // 320 dp / font-scale 1.3. The chip stays visible on
        // restore rows too: the state is the reason Restore is
        // offered.
        belowSubtitleContent = {
            // Daily-metric badge + state chip share one wrapping
            // line (v2.1.4): the tiny badge ("42/day",
            // "18.0 MB/day") never squeezes the name column, and
            // at 320 dp / font-scale 1.3 the state chip wraps
            // under it instead of ellipsizing either label.
            androidx.compose.foundation.layout.FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                val badgeLabel = item.metricBadgeLabel
                if (badgeLabel != null && metricBadgeIcon != null) {
                    com.appcontrol.pro.ui.v2.components.MetricBadge(
                        icon = metricBadgeIcon,
                        label = badgeLabel,
                        contentDescription = item.metricBadgeDesc ?: badgeLabel,
                    )
                }
                StateChip(
                    label = stateLabel,
                    active = stateActive,
                    modifier = Modifier.widthIn(max = 160.dp),
                )
            }
        },
        // Restore lives under the row, full width (v2.1.4): in the
        // trailing slot its label (BN "ফিরিয়ে আনুন" + icon) left
        // the name column ~14 dp at 320 dp / font-scale 1.3. The
        // whole row also taps through to the same action.
        bottomContent = if (restoreAction != null) {
            {
                val restoreInteraction = remember { MutableInteractionSource() }
                OutlinedButton(
                    onClick = restoreAction,
                    enabled = !restoring,
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                    interactionSource = restoreInteraction,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = V2DesignTokens.MinTouchTarget)
                        .pressScale(
                            haptic = !restoring,
                            interactionSource = restoreInteraction,
                        ),
                ) {
                    if (restoring) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.width(6.dp))
                    } else {
                        Icon(
                            Icons.Rounded.OpenInNew,
                            contentDescription = null,
                            modifier = Modifier.size(V2DesignTokens.IconSmall),
                        )
                        Spacer(Modifier.width(5.dp))
                    }
                    Text(
                        text = stringResource(
                            if (directControl) R.string.v2_restore else R.string.v2_open,
                        ),
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        } else {
            null
        },
        modifier = modifier,
    )
}

// ---------------------------------------------------------------------------
// Tier-0 walkthrough (guided system-settings path, no Shizuku)
// ---------------------------------------------------------------------------

/**
 * No-Shizuku mode: Android only lets the user flip these switches in system
 * settings, so each selected app gets an "Open" button (deep link to its
 * settings page) and a Done tick. Honest copy up top; finishing returns to
 * the list, where the ViewModel re-reads real state.
 */
@Composable
private fun WalkthroughContent(
    state: BulkUiState,
    walkthroughBody: String,
    onOpenAppSettings: (String) -> Unit,
    onToggleWalkthroughDone: (String) -> Unit,
    onFinish: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val selectedApps = remember(state.apps) { state.apps.filter { it.selected } }
    val doneCount = selectedApps.count { it.packageName in state.walkthroughDone }

    Column(modifier = modifier) {
        EntranceItem(
            index = 0,
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = V2DesignTokens.ScreenGutter,
                    vertical = V2DesignTokens.SpaceSm,
                ),
        ) {
            GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
                Column(modifier = Modifier.padding(V2DesignTokens.CardPaddingCompact)) {
                    TierChip(directControl = false)
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = stringResource(R.string.v2_bulk_walkthrough_title),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = walkthroughBody,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = stringResource(
                            R.string.v2_bulk_walkthrough_progress_fmt,
                            rememberAnimatedInt(doneCount),
                            selectedApps.size,
                        ),
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(Modifier.height(8.dp))
                    val walkthroughMotionScale = rememberMotionScale()
                    val walkthroughFraction by animateFloatAsState(
                        targetValue = if (selectedApps.isNotEmpty()) {
                            doneCount.toFloat() / selectedApps.size.toFloat()
                        } else {
                            0f
                        },
                        animationSpec = motionTween(
                            MotionTokens.DurationStandard,
                            walkthroughMotionScale,
                        ),
                        label = "walkthroughProgress",
                    )
                    LinearProgressIndicator(
                        progress = { walkthroughFraction },
                        color = MaterialTheme.colorScheme.primary,
                        trackColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.18f),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp)
                            .clip(RoundedCornerShape(50)),
                    )
                }
            }
        }

        LazyColumn(
            contentPadding = v2ListPadding(top = V2DesignTokens.SpaceXs),
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
            modifier = Modifier.weight(1f),
        ) {
            items(selectedApps, key = { it.packageName }, contentType = { "walkthroughApp" }) { item ->
                WalkthroughRow(
                    item = item,
                    done = item.packageName in state.walkthroughDone,
                    onOpen = { onOpenAppSettings(item.packageName) },
                    onToggleDone = { onToggleWalkthroughDone(item.packageName) },
                    modifier = Modifier.animateItem(),
                )
            }
        }

        MintButton(
            text = stringResource(R.string.v2_done),
            onClick = onFinish,
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                    vertical = V2DesignTokens.SpaceMd,
                ),
        )
    }
}

@Composable
private fun WalkthroughRow(
    item: BulkAppItem,
    done: Boolean,
    onOpen: () -> Unit,
    onToggleDone: () -> Unit,
    modifier: Modifier = Modifier,
) {
    V2AppRow(
        appName = item.appName,
        subtitle = item.detailLabel ?: item.packageName,
        // Three lines (v2.1.4): the Tier-0 detail ("… · State
        // needs Shizuku") ellipsized beside the trailing Open
        // button at 320 dp / font-scale 1.3.
        subtitleMaxLines = 3,
        selected = done,
        // Row tap opens the same settings page as the Open button;
        // the checkbox still toggles Done on its own tap target.
        onClick = onOpen,
        leading = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                V2Checkbox(
                    checked = done,
                    onCheckedChange = { onToggleDone() },
                    description = stringResource(
                        R.string.v2_bulk_mark_done_fmt,
                        item.appName,
                    ),
                )
                AppIcon(
                    packageName = item.packageName,
                    appName = item.appName,
                    size = V2DesignTokens.AppIconSizeSmall,
                )
            }
        },
        // Open lives under the row, full width (v2.1.4): in the
        // trailing slot it squeezed the detail column until
        // "State needs Shizuku" ellipsized. Row tap opens too.
        bottomContent = {
            val openInteraction = remember { MutableInteractionSource() }
            OutlinedButton(
                onClick = onOpen,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                interactionSource = openInteraction,
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = V2DesignTokens.MinTouchTarget)
                    .pressScale(interactionSource = openInteraction),
            ) {
                Icon(
                    Icons.Rounded.OpenInNew,
                    contentDescription = null,
                    modifier = Modifier.size(V2DesignTokens.IconSmall),
                )
                Spacer(Modifier.width(5.dp))
                Text(
                    stringResource(R.string.v2_open),
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        },
        modifier = modifier,
    )
}

// ---------------------------------------------------------------------------
// Applying + results
// ---------------------------------------------------------------------------

@Composable
private fun ApplyingContent(state: BulkUiState, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(
                horizontal = V2DesignTokens.ScreenGutter,
                vertical = V2DesignTokens.SpaceLg,
            ),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        EntranceItem(index = 0, modifier = Modifier.fillMaxWidth()) {
            GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
                Column(
                    modifier = Modifier.padding(
                        horizontal = V2DesignTokens.SpaceXl,
                        vertical = V2DesignTokens.SpaceXl,
                    ),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = stringResource(R.string.v2_applying_title),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.v2_applying_sub),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(20.dp))
                    val applyMotionScale = rememberMotionScale()
                    val targetFraction = if (state.applyTotal > 0) {
                        state.applyDone.toFloat() / state.applyTotal.toFloat()
                    } else {
                        0f
                    }
                    val fraction by animateFloatAsState(
                        targetValue = targetFraction,
                        animationSpec = motionTween(MotionTokens.DurationStandard, applyMotionScale),
                        label = "applyProgress",
                    )
                    LinearProgressIndicator(
                        progress = { fraction },
                        color = MaterialTheme.colorScheme.primary,
                        trackColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.18f),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp)
                            .clip(RoundedCornerShape(50)),
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = stringResource(
                            R.string.v2_applying_progress_fmt,
                            rememberAnimatedInt(state.applyDone),
                            state.applyTotal,
                        ),
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    AnimatedContent(
                        targetState = state.applyingPackage,
                        transitionSpec = {
                            fadeIn(motionTween(MotionTokens.DurationStandard, applyMotionScale)) togetherWith
                                fadeOut(motionTween(MotionTokens.DurationFast, applyMotionScale))
                        },
                        label = "applyingPackage",
                    ) { pkg ->
                        if (pkg != null) {
                            val name = state.apps.firstOrNull { it.packageName == pkg }?.appName ?: pkg
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Spacer(Modifier.height(6.dp))
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier
                                        .applyingPulse(active = true, cornerRadius = 50.dp)
                                        .padding(horizontal = 14.dp, vertical = 6.dp),
                                ) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(16.dp),
                                        strokeWidth = 2.dp,
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        text = name,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        if (state.results.isNotEmpty()) {
            Spacer(Modifier.height(V2DesignTokens.SpaceLg))
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            ) {
                items(state.results, key = { it.packageName }, contentType = { "bulkResult" }) { result ->
                    ResultRow(
                        appName = result.appName,
                        success = result.success,
                        message = result.message,
                        modifier = Modifier.animateItem(),
                    )
                }
            }
        }
    }
}

@Composable
private fun ResultsContent(
    state: BulkUiState,
    onDismissResults: () -> Unit,
    onRestoreOne: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val successCount = state.results.count { it.success }
    val allSucceeded = state.results.isNotEmpty() && successCount == state.results.size
    Column(modifier = modifier) {
        EntranceItem(
            index = 0,
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = V2DesignTokens.ScreenGutter,
                    vertical = V2DesignTokens.SpaceSm,
                ),
        ) {
            GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
                Column(
                    modifier = Modifier.padding(
                        horizontal = V2DesignTokens.SpaceXl,
                        vertical = V2DesignTokens.SpaceXl,
                    ),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    if (allSucceeded) {
                        AnimatedSuccessCheck(
                            size = 48.dp,
                            color = ScoreColors.excellentText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .clip(CircleShape)
                                .background(ScoreColors.Critical.copy(alpha = 0.16f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ErrorOutline,
                                contentDescription = null,
                                tint = ScoreColors.criticalText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                                modifier = Modifier.size(26.dp),
                            )
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = stringResource(R.string.v2_results_title),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(
                            R.string.v2_results_summary_fmt,
                            rememberAnimatedInt(successCount),
                            state.results.size,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        LazyColumn(
            contentPadding = v2ListPadding(top = V2DesignTokens.SpaceXs),
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
            modifier = Modifier.weight(1f),
        ) {
            items(state.results, key = { it.packageName }, contentType = { "bulkResult" }) { result ->
                ResultRow(
                    appName = result.appName,
                    success = result.success,
                    message = result.message,
                    onRestore = if (result.success && !result.restored) {
                        { onRestoreOne(result.packageName) }
                    } else {
                        null
                    },
                    modifier = Modifier.animateItem(),
                )
            }
        }
        MintButton(
            text = stringResource(R.string.v2_done),
            onClick = onDismissResults,
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                    vertical = V2DesignTokens.SpaceMd,
                ),
        )
    }
}

@Composable
private fun ResultRow(
    appName: String,
    success: Boolean,
    message: String,
    onRestore: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    GlassCard(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(
                horizontal = V2DesignTokens.CardPaddingCompact,
                vertical = 14.dp,
            ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (success) {
                AnimatedSuccessCheck(
                    size = 34.dp,
                    color = ScoreColors.excellentText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                )
            } else {
                val resultMotionScale = rememberMotionScale()
                var errorEntered by remember { mutableStateOf(resultMotionScale == 0f) }
                androidx.compose.runtime.LaunchedEffect(resultMotionScale) {
                    if (resultMotionScale != 0f) errorEntered = true
                }
                val errorScale by animateFloatAsState(
                    targetValue = if (errorEntered) 1f else 0.6f,
                    animationSpec = motionSpring(MotionTokens.BouncySpring, resultMotionScale),
                    label = "resultErrorPop",
                )
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .graphicsLayer {
                            scaleX = errorScale
                            scaleY = errorScale
                        }
                        .clip(CircleShape)
                        .background(ScoreColors.Critical.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ErrorOutline,
                        contentDescription = null,
                        tint = ScoreColors.criticalText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                        modifier = Modifier.size(20.dp),
                    )
                }
            }
            Spacer(Modifier.width(V2DesignTokens.SpaceMd))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = appName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (onRestore != null) {
                Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                val restoreInteraction = remember { MutableInteractionSource() }
                TextButton(
                    onClick = onRestore,
                    interactionSource = restoreInteraction,
                    modifier = Modifier
                        .heightIn(min = V2DesignTokens.MinTouchTarget)
                        .pressScale(interactionSource = restoreInteraction),
                ) {
                    Text(
                        stringResource(R.string.v2_undo),
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sticky confirm bar content (inside V2ScreenScaffold's V2BottomBar)
// ---------------------------------------------------------------------------

@Composable
private fun ConfirmBarContent(
    selectedCount: Int,
    buttonLabel: String,
    onConfirmClick: () -> Unit,
) {
    val countText = androidx.compose.ui.res.pluralStringResource(
        R.plurals.v2_selected_count,
        selectedCount,
        rememberAnimatedInt(selectedCount),
    )
    androidx.compose.foundation.layout.BoxWithConstraints(
        modifier = Modifier.fillMaxWidth(),
    ) {
        if (confirmBarStacked(maxWidth.value.toInt())) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(V2DesignTokens.IconSmall),
                    )
                    Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                    Text(
                        text = countText,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.height(V2DesignTokens.SpaceSm))
                ConfirmBarButton(
                    buttonLabel = buttonLabel,
                    onConfirmClick = onConfirmClick,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(V2DesignTokens.IconSmall),
                )
                Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                Text(
                    text = countText,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(V2DesignTokens.SpaceMd))
                ConfirmBarButton(
                    buttonLabel = buttonLabel,
                    onConfirmClick = onConfirmClick,
                )
            }
        }
    }
}

@Composable
private fun ConfirmBarButton(
    buttonLabel: String,
    onConfirmClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val confirmInteraction = remember { MutableInteractionSource() }
    Button(
        onClick = onConfirmClick,
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
        interactionSource = confirmInteraction,
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
        ),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
        modifier = modifier
            .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
            .pressScale(haptic = true, interactionSource = confirmInteraction),
    ) {
        val confirmMotionScale = rememberMotionScale()
        AnimatedContent(
            targetState = buttonLabel,
            transitionSpec = {
                fadeIn(motionTween(MotionTokens.DurationFast, confirmMotionScale)) togetherWith
                    fadeOut(motionTween(MotionTokens.DurationFast, confirmMotionScale))
            },
            label = "confirmBarLabel",
        ) { label ->
            Text(
                label,
                fontWeight = FontWeight.Bold,
                // Two lines: long Bengali labels wrap inside the
                // button instead of ellipsizing (v2.1.4).
                maxLines = 2,
                textAlign = TextAlign.Center,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
            )
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF101715, heightDp = 900)
@Composable
private fun BulkSelectPreview() {
    AmarV2Theme {
        BulkSelectScreen(
            title = "Notification Control",
            subtitle = "Select apps, then turn notifications OFF",
            helpText = "Choose apps, then confirm to turn their notifications off.",
            state = BulkUiState(
                shizukuStatus = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
                apps = listOf(
                    BulkAppItem("com.example.chat", "Example Chat", state = BulkAppState.ENABLED, selected = true),
                    BulkAppItem("com.example.shop", "Shop Deals", state = BulkAppState.ENABLED),
                    BulkAppItem("com.example.bank", "Bank", state = BulkAppState.DISABLED),
                ),
            ),
            stateLabel = { if (it == BulkAppState.ENABLED) "On" else "Off" },
            stateIsActive = { it == BulkAppState.ENABLED },
            confirmButtonLabel = { "Turn OFF for $it" },
            confirmDialogTitle = { "Turn OFF notifications for $it apps?" },
            confirmDialogBody = "Each app is verified after the change.",
            onBack = {},
            onQueryChange = {},
            onShowSystemChange = {},
            onToggleApp = {},
            onSelectAllVisible = {},
            onClearSelection = {},
            onConfirmApply = {},
            onRetry = {},
            onDismissResults = {},
            onRestoreOne = {},
            onOpenAppSettings = {},
            onToggleWalkthroughDone = {},
            onShizukuDownload = {},
            onShizukuStart = {},
            onShizukuAuthorize = {},
        )
    }
}
