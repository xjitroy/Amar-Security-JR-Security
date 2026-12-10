package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.toggleable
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
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Repeat
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.AnimatedSuccessCheck
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.V2Checkbox
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.rememberAnimatedInt
import com.appcontrol.pro.ui.v2.state.PermanentDeleteUiState
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import com.appcontrol.pro.v2.permanentdelete.SanitizationReport
import com.appcontrol.pro.v2.permanentdelete.WipeMode
import com.appcontrol.pro.v2.permanentdelete.WipePhase
import com.appcontrol.pro.v2.permanentdelete.WipeProgress

// Wipe accents use theme roles (v2.1.3): error for the destructive
// CTA/progress, secondary for the storage "used" segment — the old
// hardcoded reds/slate ignored light/dark and dynamic color.

/**
 * Permanent Delete screen (v2.1, design refs 07/08/09/10 adapted to the
 * v2 dark-mint glass language).
 *
 * Layout: header ("Previously deleted data only") → prominent
 * existing-files-safe notice → live storage bar → Deep/Advanced radio
 * cards (Deep default; no 1-pass mode) → overwrite-passes count → three
 * guarantees → red Start Secure Wipe. While running: the seven flow
 * steps with live GB/pass/recheck progress and Cancel. After finishing:
 * the sanitization report card with coverage proof. The confirmation
 * popup (Important Notice + agreement checkbox) gates every start.
 */
@Composable
fun PermanentDeleteScreen(
    state: PermanentDeleteUiState,
    onBack: () -> Unit,
    onModeSelect: (WipeMode) -> Unit,
    onStartTap: () -> Unit,
    onDismissConfirm: () -> Unit,
    onConfirmStart: () -> Unit,
    onCancelWipe: () -> Unit,
    onDismissReport: () -> Unit,
    modifier: Modifier = Modifier,
) {
    V2ScreenScaffold(
        modifier = modifier,
        title = stringResource(R.string.pd_title),
        subtitle = stringResource(R.string.pd_subtitle),
        onBack = onBack,
    ) { listPadding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = listPadding,
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
        ) {

            item(key = "hero", contentType = "pdHero") {
                EntranceItem(index = 1) { HeroCard() }
            }

            // v2.1.8 (Jit): short "How it works", collapsed by
            // default, expandable on tap.
            item(key = "how-it-works", contentType = "pdHow") {
                EntranceItem(index = 2) { HowItWorksCard() }
            }

            item(key = "storage", contentType = "pdStorage") {
                EntranceItem(index = 2) { StorageCard(state = state) }
            }

            item(key = "modes", contentType = "pdModes") {
                EntranceItem(index = 3) {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        ModeCard(
                            mode = WipeMode.DEEP,
                            selected = state.selectedMode == WipeMode.DEEP,
                            enabled = !state.running,
                            onClick = { onModeSelect(WipeMode.DEEP) },
                        )
                        ModeCard(
                            mode = WipeMode.ADVANCED,
                            selected = state.selectedMode == WipeMode.ADVANCED,
                            enabled = !state.running,
                            onClick = { onModeSelect(WipeMode.ADVANCED) },
                        )
                    }
                }
            }

            item(key = "passes-guarantees", contentType = "pdGuarantees") {
                EntranceItem(index = 4) { PassesAndGuaranteesCard(state = state) }
            }

            state.error?.let { error ->
                item(key = "error", contentType = "pdError") {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .animateItem()
                            .fillMaxWidth()
                            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                            .background(MaterialTheme.colorScheme.error.copy(alpha = 0.10f))
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = error,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }

            if (state.running) {
                item(key = "progress", contentType = "pdProgress") {
                    EntranceItem(index = 5, modifier = Modifier.animateItem()) {
                        ProgressCard(
                            progress = state.progress,
                            onCancelWipe = onCancelWipe,
                        )
                    }
                }
            } else if (state.report != null) {
                val report = state.report
                item(key = "report", contentType = "pdReport") {
                    EntranceItem(index = 5, modifier = Modifier.animateItem()) {
                        ReportCard(report = report, onDismissReport = onDismissReport)
                    }
                }
            } else {
                item(key = "start", contentType = "pdStart") {
                    EntranceItem(index = 5, modifier = Modifier.animateItem()) {
                        StartWipeButton(onClick = onStartTap)
                    }
                }
            }

            item(key = "footer-note", contentType = "pdFooter") {
                Text(
                    text = stringResource(R.string.pd_reserved_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                )
            }
        }
    }

    if (state.showConfirm) {
        ConfirmWipeDialog(
            batteryLowWarning = state.batteryLowWarning,
            onConfirm = onConfirmStart,
            onDismiss = onDismissConfirm,
        )
    }
}

// ---------------------------------------------------------------------------
// Hero + storage
// ---------------------------------------------------------------------------

@Composable
private fun HeroCard() {
    GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(52.dp)
                        .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                        .background(
                            Brush.linearGradient(listOf(MaterialTheme.colorScheme.error, MaterialTheme.colorScheme.errorContainer)),
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onError,
                        modifier = Modifier.size(28.dp),
                    )
                }
                Spacer(Modifier.width(14.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.pd_existing_files_safe),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Text(
                text = stringResource(R.string.pd_targets_unused),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(10.dp))
            // v2.1.8 (Jit): the two clarity lines, plain and
            // prominent — current files safe; already-deleted
            // data erased forever, never recoverable.
            Text(
                text = stringResource(R.string.v218_pd_safe_line),
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.v218_pd_erased_line),
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}

/**
 * v2.1.8 (Jit): "How it works" — four short points, COLLAPSED
 * by default; tap the header (chevron) to expand/collapse.
 */
@Composable
private fun HowItWorksCard() {
    var expanded by remember { mutableStateOf(false) }
    val motionScale = rememberMotionScale()
    val chevronRotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "pdHowChevron",
    )
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().rowShape())
                    .testTag("pd_how_it_works")
                    .clickable { expanded = !expanded }
                    .semantics { role = Role.Button }
                    .padding(vertical = 6.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Info,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.v218_pd_how_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    imageVector = Icons.Rounded.KeyboardArrowDown,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .size(24.dp)
                        .graphicsLayer { rotationZ = chevronRotation },
                )
            }
            AnimatedVisibility(
                visible = expanded,
                enter = fadeIn(motionTween(MotionTokens.DurationStandard, motionScale)),
                exit = fadeOut(motionTween(MotionTokens.DurationFast, motionScale)),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("pd_how_points")
                        .padding(start = 4.dp, end = 4.dp, bottom = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    HowPoint(stringResource(R.string.v218_pd_how_1))
                    HowPoint(stringResource(R.string.v218_pd_how_2))
                    HowPoint(stringResource(R.string.v218_pd_how_3))
                    HowPoint(stringResource(R.string.v218_pd_how_4))
                }
            }
        }
    }
}

@Composable
private fun HowPoint(text: String) {
    Row(verticalAlignment = Alignment.Top) {
        Box(
            modifier = Modifier
                .padding(top = 7.dp)
                .size(6.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun StorageCard(state: PermanentDeleteUiState) {
    val motionScale = rememberMotionScale()
    // State read only inside drawBehind (v2.1.2): the delegated
    // value fed fillMaxWidth(fraction), relayouting the card on
    // every frame of the bar animation.
    val usedFractionState = animateFloatAsState(
        targetValue = state.usedFraction,
        animationSpec = motionTween(MotionTokens.DurationSlow, motionScale),
        label = "pdStorageBar",
    )
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = stringResource(R.string.pd_storage_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = formatStorage(state.totalBytes),
                style = MaterialTheme.typography.displaySmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(12.dp))
            // Storage bar: secondary = used, mint-green = free (mockup 07).
            val usedColor = MaterialTheme.colorScheme.secondary
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(14.dp)
                    .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape())
                    .background(ScoreColors.Good.copy(alpha = 0.85f))
                    .drawBehind {
                        val fraction = usedFractionState.value.coerceIn(0f, 1f)
                        if (fraction > 0f) {
                            drawRoundRect(
                                color = usedColor,
                                size = androidx.compose.ui.geometry.Size(
                                    size.width * fraction,
                                    size.height,
                                ),
                                cornerRadius = androidx.compose.ui.geometry.CornerRadius(
                                    size.height / 2f,
                                ),
                            )
                        }
                    },
            )
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(usedColor),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.pd_used_fmt, formatStorage(state.usedBytes)),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(ScoreColors.Good),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.pd_free_fmt, formatStorage(state.freeBytes)),
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold,
                    color = ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Mode selection
// ---------------------------------------------------------------------------

@Composable
private fun ModeCard(
    mode: WipeMode,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val tokens = LocalGlassTokens.current
    val motionScale = rememberMotionScale()
    val primary = MaterialTheme.colorScheme.primary
    val borderColor by animateColorAsState(
        targetValue = if (selected) primary else tokens.border,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "pdModeBorder",
    )
    val containerColor by animateColorAsState(
        targetValue = if (selected) {
            primary.copy(alpha = if (tokens.isDark) 0.10f else 0.08f)
        } else {
            tokens.surface
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "pdModeFill",
    )
    val name = stringResource(
        if (mode == WipeMode.DEEP) R.string.pd_mode_deep else R.string.pd_mode_advanced,
    )
    val description = stringResource(
        if (mode == WipeMode.DEEP) R.string.pd_mode_deep_desc else R.string.pd_mode_advanced_desc,
    )
    val passesLabel = androidx.compose.ui.res.pluralStringResource(
        R.plurals.pd_passes, mode.passes, mode.passes,
    )
    val interaction = remember { MutableInteractionSource() }
    val cardShape = MaterialTheme.shapes.large
    val radioFill by animateColorAsState(
        targetValue = if (selected) primary else Color.Transparent,
        animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
        label = "pdModeRadioFill",
    )
    val radioScale by animateFloatAsState(
        targetValue = if (selected) 1f else 0.92f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "pdModeRadioScale",
    )
    val contentAlpha = if (enabled) 1f else 0.55f
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 76.dp)
            .clip(cardShape)
            .background(containerColor)
            .border(
                width = if (selected) 2.dp else 1.dp,
                color = borderColor,
                shape = cardShape,
            )
            .semantics(mergeDescendants = true) {
                role = Role.RadioButton
                this.selected = selected
                contentDescription = "$name, $passesLabel. $description"
            }
            .pressScale(scale = 0.98f, haptic = enabled, interactionSource = interaction)
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled && !selected,
                onClick = onClick,
            )
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // Radio mark matches V2RadioCircle: empty ring when unselected,
        // filled disc with a check when selected (mockup 10).
        Box(
            modifier = Modifier.size(48.dp),
            contentAlignment = Alignment.Center,
        ) {
            Box(
                modifier = Modifier
                    // requiredSize: the disc stays round even if a
                    // parent ever coerces the touch box (v2.1.4).
                    .requiredSize(27.dp)
                    .graphicsLayer {
                        scaleX = radioScale
                        scaleY = radioScale
                        alpha = contentAlpha
                    }
                    .clip(CircleShape)
                    .background(radioFill)
                    .border(
                        width = 1.8.dp,
                        color = if (selected) {
                            primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f)
                        },
                        shape = CircleShape,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                if (selected) {
                    Icon(
                        imageVector = Icons.Rounded.Check,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        }
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = name,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = contentAlpha),
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = contentAlpha),
            )
        }
        Spacer(Modifier.width(12.dp))
        Box(
            modifier = Modifier
                .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape())
                .background(
                    if (selected) {
                        primary.copy(alpha = 0.16f)
                    } else {
                        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
                    },
                )
                .padding(horizontal = 10.dp, vertical = 5.dp),
        ) {
            Text(
                text = passesLabel,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = if (selected) {
                    primary
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                maxLines = 1,
                softWrap = false,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun PassesAndGuaranteesCard(state: PermanentDeleteUiState) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.pd_overwrite_passes),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = rememberAnimatedInt(state.selectedMode.passes).toString(),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Spacer(Modifier.height(12.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
            Spacer(Modifier.height(8.dp))
            GuaranteeRow(text = stringResource(R.string.pd_guarantee_preserve))
            GuaranteeRow(text = stringResource(R.string.pd_guarantee_cleanup))
            GuaranteeRow(text = stringResource(R.string.pd_guarantee_dynamic))
        }
    }
}

@Composable
private fun GuaranteeRow(text: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.CheckCircle,
            contentDescription = null,
            tint = ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun StartWipeButton(onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    Button(
        onClick = onClick,
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
        interactionSource = interaction,
        elevation = ButtonDefaults.buttonElevation(
            defaultElevation = 4.dp,
            pressedElevation = 8.dp,
        ),
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.error,
            contentColor = MaterialTheme.colorScheme.onError,
        ),
        modifier = Modifier
            .fillMaxWidth()
            // heightIn, not fixed height (v2.1.4): wrapped Bengali
            // labels at font-scale 1.3 must grow the button instead
            // of clipping. Same for the 52 dp buttons below.
            .heightIn(min = 56.dp)
            .pressScale(scale = MotionTokens.PressScaleStrong, interactionSource = interaction),
    ) {
        Icon(
            imageVector = Icons.Rounded.Shield,
            contentDescription = null,
            modifier = Modifier.size(21.dp),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = stringResource(R.string.pd_start_wipe),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
    }
}

// ---------------------------------------------------------------------------
// Progress (seven flow steps)
// ---------------------------------------------------------------------------

private data class PhaseStep(val phase: WipePhase, val icon: ImageVector)

private val PHASE_STEPS = listOf(
    PhaseStep(WipePhase.STORAGE_ANALYSIS, Icons.Rounded.Storage),
    PhaseStep(WipePhase.FILE_PROTECTION, Icons.Rounded.Lock),
    PhaseStep(WipePhase.OVERWRITING, Icons.Rounded.Layers),
    PhaseStep(WipePhase.RECHECK, Icons.Rounded.Refresh),
    PhaseStep(WipePhase.MULTIPLE_PASSES, Icons.Rounded.Repeat),
    PhaseStep(WipePhase.CLEANUP, Icons.Rounded.Delete),
    PhaseStep(WipePhase.REPORT, Icons.Rounded.CheckCircle),
)

@Composable
private fun phaseLabel(phase: WipePhase): String = stringResource(
    when (phase) {
        WipePhase.STORAGE_ANALYSIS -> R.string.pd_phase_analysis
        WipePhase.FILE_PROTECTION -> R.string.pd_phase_protection
        WipePhase.OVERWRITING -> R.string.pd_phase_overwriting
        WipePhase.RECHECK -> R.string.pd_phase_recheck
        WipePhase.MULTIPLE_PASSES -> R.string.pd_phase_passes
        WipePhase.CLEANUP -> R.string.pd_phase_cleanup
        WipePhase.REPORT -> R.string.pd_phase_report
    },
)

@Composable
private fun ProgressCard(progress: WipeProgress?, onCancelWipe: () -> Unit) {
    GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
        Column(modifier = Modifier.padding(18.dp)) {
            Text(
                text = stringResource(R.string.pd_progress_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(12.dp))
            if (progress != null) {
                PHASE_STEPS.forEach { step ->
                    val done = step.phase.ordinal < progress.phase.ordinal ||
                        (progress.pass > 1 &&
                            (step.phase == WipePhase.RECHECK ||
                                step.phase == WipePhase.MULTIPLE_PASSES))
                    val active = step.phase == progress.phase
                    PhaseStepRow(
                        icon = step.icon,
                        label = phaseLabel(step.phase),
                        done = done && !active,
                        active = active,
                    )
                }
                Spacer(Modifier.height(12.dp))
                val motionScale = rememberMotionScale()
                val passFraction by animateFloatAsState(
                    targetValue = (progress.passCoveragePercent / 100.0).toFloat()
                        .coerceIn(0f, 1f),
                    animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
                    label = "pdPassProgress",
                )
                LinearProgressIndicator(
                    progress = { passFraction },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape()),
                    color = MaterialTheme.colorScheme.error,
                    trackColor = MaterialTheme.colorScheme.surfaceVariant,
                )
                Spacer(Modifier.height(12.dp))
                Text(
                    text = stringResource(
                        R.string.pd_progress_written_fmt,
                        formatStorage(progress.bytesWrittenTotal),
                    ),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = stringResource(
                        R.string.pd_progress_pass_fmt,
                        progress.pass,
                        progress.totalPasses,
                    ) + " · " + stringResource(
                        R.string.pd_progress_recheck_fmt,
                        progress.recheckLoop,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = stringResource(
                        R.string.pd_progress_coverage_fmt,
                        formatPercent(progress.passCoveragePercent),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.pd_running_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(14.dp))
            val cancelInteraction = remember { MutableInteractionSource() }
            OutlinedButton(
                onClick = onCancelWipe,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                interactionSource = cancelInteraction,
                border = BorderStroke(1.5.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.7f)),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.06f),
                    contentColor = MaterialTheme.colorScheme.error,
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .pressScale(interactionSource = cancelInteraction),
            ) {
                Text(
                    text = stringResource(R.string.pd_cancel_wipe),
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun PhaseStepRow(icon: ImageVector, label: String, done: Boolean, active: Boolean) {
    val color = when {
        active -> MaterialTheme.colorScheme.error
        done -> ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark)
        else -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().rowShape())
            .background(
                if (active) MaterialTheme.colorScheme.error.copy(alpha = 0.08f) else Color.Transparent,
            )
            .padding(horizontal = 10.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = if (done) Icons.Rounded.CheckCircle else icon,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = if (active) FontWeight.Bold else FontWeight.Normal,
            color = if (active || done) {
                MaterialTheme.colorScheme.onSurface
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Sanitization report
// ---------------------------------------------------------------------------

@Composable
private fun ReportCard(report: SanitizationReport, onDismissReport: () -> Unit) {
    GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AnimatedSuccessCheck(
                    size = 44.dp,
                    color = if (report.cancelled) ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark) else ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                )
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(
                        text = stringResource(
                            if (report.cancelled) {
                                R.string.pd_report_cancelled_title
                            } else {
                                R.string.pd_report_title
                            },
                        ),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = stringResource(
                            R.string.pd_report_mode_fmt,
                            stringResource(
                                if (report.mode == WipeMode.DEEP) {
                                    R.string.pd_mode_deep
                                } else {
                                    R.string.pd_mode_advanced
                                },
                            ),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(14.dp))
            ReportRow(
                label = stringResource(R.string.pd_report_written),
                value = formatStorage(report.totalBytesWritten),
            )
            ReportRow(
                label = stringResource(R.string.pd_report_passes),
                value = "${report.passesCompleted} / ${report.mode.passes}",
            )
            ReportRow(
                label = stringResource(R.string.pd_report_rechecks),
                value = report.totalRecheckLoops.toString(),
            )
            ReportRow(
                label = stringResource(R.string.pd_report_duration),
                value = formatDuration(report.durationMs),
            )
            ReportRow(
                label = stringResource(R.string.pd_report_coverage),
                value = formatPercent(report.overallCoveragePercent) + "%",
            )
            Spacer(Modifier.height(10.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                report.passes.forEach { pass ->
                    Text(
                        text = stringResource(
                            R.string.pd_report_pass_coverage_fmt,
                            pass.pass,
                            formatPercent(pass.coveragePercent),
                            formatStorage(pass.bytesWritten),
                            formatStorage(pass.usableAtStart),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.pd_coverage_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = stringResource(R.string.pd_report_limit),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (report.cancelled) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stringResource(R.string.pd_report_cancelled_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                )
            }
            report.warnings.forEach { warning ->
                Spacer(Modifier.height(6.dp))
                Text(
                    text = warning,
                    style = MaterialTheme.typography.bodySmall,
                    color = ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                )
            }
            Spacer(Modifier.height(14.dp))
            val doneInteraction = remember { MutableInteractionSource() }
            Button(
                onClick = onDismissReport,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                interactionSource = doneInteraction,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .pressScale(interactionSource = doneInteraction),
            ) {
                Text(
                    text = stringResource(R.string.pd_report_done),
                    fontWeight = FontWeight.Bold,
                )
            }
        }
    }
}

@Composable
private fun ReportRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

// ---------------------------------------------------------------------------
// Confirmation popup (design ref 09)
// ---------------------------------------------------------------------------

@Composable
private fun ConfirmWipeDialog(
    batteryLowWarning: Boolean,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    val motionScale = rememberMotionScale()
    var entered by remember { mutableStateOf(false) }
    androidx.compose.runtime.LaunchedEffect(Unit) { entered = true }
    var agreed by remember { mutableStateOf(false) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        AnimatedVisibility(
            visible = entered,
            enter = fadeIn(motionTween(MotionTokens.DurationFast, motionScale)) +
                scaleIn(
                    animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
                    initialScale = 0.92f,
                ),
            exit = fadeOut(motionTween(MotionTokens.DurationFast, motionScale)) +
                scaleOut(
                    animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
                    targetScale = 0.96f,
                ),
        ) {
            Surface(
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().dialogShape(),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp),
            ) {
                Column(
                    modifier = Modifier
                        .verticalScroll(rememberScrollState())
                        .padding(24.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(56.dp)
                            .clip(CircleShape)
                            .background(ScoreColors.Warning.copy(alpha = 0.18f))
                            .align(Alignment.CenterHorizontally),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                            modifier = Modifier.size(30.dp),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = stringResource(R.string.pd_confirm_title),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.align(Alignment.CenterHorizontally),
                    )
                    Text(
                        text = stringResource(R.string.pd_confirm_subtitle),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.align(Alignment.CenterHorizontally),
                    )
                    Spacer(Modifier.height(16.dp))
                    NoticeRow(text = stringResource(R.string.pd_notice_slow_warm))
                    NoticeRow(text = stringResource(R.string.pd_notice_battery))
                    NoticeRow(text = stringResource(R.string.pd_notice_time))
                    NoticeRow(text = stringResource(R.string.pd_notice_flash))
                    if (batteryLowWarning) {
                        Spacer(Modifier.height(8.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = stringResource(R.string.pd_battery_low_warning),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                    Spacer(Modifier.height(16.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
                    Spacer(Modifier.height(14.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = stringResource(R.string.pd_notice_files_title),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.pd_notice_files_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    // v2.1.8 (Jit): both clarity lines in the
                    // confirmation too — current files safe;
                    // already-deleted data gone forever.
                    Text(
                        text = stringResource(R.string.v218_pd_safe_line),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(R.string.v218_pd_erased_line),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(16.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
                    Spacer(Modifier.height(10.dp))
                    val agreeInteraction = remember { MutableInteractionSource() }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                            .pressScale(scale = 0.99f, interactionSource = agreeInteraction)
                            // Single toggleable node (v2.1.4): the row
                            // owns the checkbox semantics and the
                            // V2Checkbox below is visual-only, instead
                            // of a clickable row wrapping a second
                            // toggleable checkbox node.
                            .toggleable(
                                value = agreed,
                                interactionSource = agreeInteraction,
                                indication = null,
                                role = Role.Checkbox,
                                onValueChange = { agreed = it },
                            )
                            .padding(end = 8.dp),
                    ) {
                        V2Checkbox(
                            checked = agreed,
                            onCheckedChange = null,
                            description = stringResource(R.string.pd_agree_label),
                        )
                        Text(
                            text = stringResource(R.string.pd_agree_label),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        val cancelInteraction = remember { MutableInteractionSource() }
                        OutlinedButton(
                            onClick = onDismiss,
                            shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                            interactionSource = cancelInteraction,
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 52.dp)
                                .pressScale(interactionSource = cancelInteraction),
                        ) {
                            Text(
                                text = stringResource(R.string.v2_cancel),
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        val acceptInteraction = remember { MutableInteractionSource() }
                        Button(
                            onClick = onConfirm,
                            enabled = agreed,
                            shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                            interactionSource = acceptInteraction,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError,
                                disabledContainerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.28f),
                                disabledContentColor = MaterialTheme.colorScheme.onError.copy(alpha = 0.78f),
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 52.dp)
                                .pressScale(
                                    haptic = agreed,
                                    interactionSource = acceptInteraction,
                                ),
                        ) {
                            Text(
                                text = stringResource(R.string.pd_accept_start),
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun NoticeRow(text: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
    ) {
        Icon(
            imageVector = Icons.Rounded.Info,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/** "128 GB" / "60.4 GB" / "640 MB" storage label. */
internal fun formatStorage(bytes: Long): String = when {
    bytes >= 100_000_000_000L -> "%.0f GB".format(bytes / 1e9)
    bytes >= 1_000_000_000L -> "%.1f GB".format(bytes / 1e9)
    bytes >= 1_000_000L -> "%.0f MB".format(bytes / 1e6)
    bytes >= 1_000L -> "%.0f KB".format(bytes / 1e3)
    else -> "$bytes B"
}

internal fun formatPercent(percent: Double): String = "%.1f".format(percent)

internal fun formatDuration(durationMs: Long): String {
    val totalSeconds = durationMs / 1000
    val hours = totalSeconds / 3600
    val minutes = (totalSeconds % 3600) / 60
    val seconds = totalSeconds % 60
    return if (hours > 0) {
        "%d:%02d:%02d".format(hours, minutes, seconds)
    } else {
        "%d:%02d".format(minutes, seconds)
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210, heightDp = 1400)
@Composable
private fun PermanentDeletePreview() {
    AmarV2Theme {
        PermanentDeleteScreen(
            state = PermanentDeleteUiState(
                totalBytes = 128_000_000_000L,
                freeBytes = 60_000_000_000L,
            ),
            onBack = {},
            onModeSelect = {},
            onStartTap = {},
            onDismissConfirm = {},
            onConfirmStart = {},
            onCancelWipe = {},
            onDismissReport = {},
        )
    }
}
