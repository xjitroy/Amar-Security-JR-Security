package com.appcontrol.pro.ui.v2.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Button
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Shared animated building blocks for the v2 motion system: selection
 * morphs (checkbox), success check draw-ins, animated counters, applying
 * pulses and the animated confirm dialog. Every animation here honors the
 * system motion scale (see Motion.kt) and only animates transforms,
 * alpha and Canvas draw state — never layout.
 */

// ---------------------------------------------------------------------------
// Animated checkbox (Bulk lists + walkthrough)
// ---------------------------------------------------------------------------

/**
 * Animated replacement for the Material checkbox: 48 dp toggle target,
 * rounded box whose fill/border crossfade, and a check that draws itself
 * in with a bouncy spring. Semantics stay [Role.Checkbox] via [toggleable],
 * identical click behavior to the stock control.
 */
@Composable
fun V2Checkbox(
    checked: Boolean,
    onCheckedChange: ((Boolean) -> Unit)?,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    description: String? = null,
) {
    val motionScale = rememberMotionScale()
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    val primary = MaterialTheme.colorScheme.primary
    val onPrimary = MaterialTheme.colorScheme.onPrimary
    // Draw-scope color reads only (v2.1.3, see V2RadioCircle): bulk
    // lists hold dozens of checkboxes and must not recompose rows
    // per animation frame.
    val borderColorState = animateColorAsState(
        targetValue = when {
            checked -> primary
            enabled -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f)
            else -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.3f)
        },
        animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
        label = "checkboxBorder",
    )
    val fillColorState = animateColorAsState(
        targetValue = if (checked) primary else Color.Transparent,
        animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
        label = "checkboxFill",
    )
    val checkProgress by animateFloatAsState(
        targetValue = if (checked) 1f else 0f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "checkboxCheck",
    )
    val boxScale by animateFloatAsState(
        targetValue = if (checked) 1f else 0.94f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "checkboxScale",
    )

    // One interaction source feeds both the press scale and the
    // toggleable, so the scale tracks the real press state.
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .size(V2DesignTokens.MinTouchTarget)
            .then(
                if (description != null) {
                    Modifier.semantics {
                        contentDescription = description
                        // Disabled visual-only checkbox (v2.1.4): a
                        // bulk row that cannot be selected still
                        // exposes checkbox state + disabled, so
                        // assistive tech and tests see a real
                        // disabled control instead of a bare label.
                        // Enabled visual-only use (Permanent Delete's
                        // agree row) stays semantics-free here: its
                        // row owns the single toggleable node.
                        if (onCheckedChange == null && !enabled) {
                            role = Role.Checkbox
                            toggleableState = ToggleableState(checked)
                            disabled()
                        }
                    }
                } else {
                    Modifier
                },
            )
            .then(
                // Visual-only mode (v2.1.3): with no callback the
                // checkbox is a pure indicator inside a row that
                // owns the toggle (e.g. Permanent Delete's agree
                // row). Omitting toggleable entirely — instead of
                // a disabled toggleable — removes the duplicate
                // disabled semantics node, and no press feedback
                // runs for a control that cannot be pressed.
                if (onCheckedChange != null) {
                    Modifier
                        .pressScale(
                            scale = MotionTokens.PressScaleIcon,
                            haptic = enabled,
                            interactionSource = interaction,
                        )
                        .toggleable(
                            value = checked,
                            enabled = enabled,
                            interactionSource = interaction,
                            indication = null,
                            role = Role.Checkbox,
                            onValueChange = onCheckedChange,
                        )
                } else {
                    Modifier
                },
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                // requiredSize (v2.1.4): the drawn box keeps its
                // square shape even if a parent coerces the 48 dp
                // touch box — the same squeeze that ovalized the
                // Background Apps radio. SHARED COMPONENT: bulk
                // lists and Permanent Delete use this checkbox.
                .requiredSize(24.dp)
                .graphicsLayer {
                    scaleX = boxScale
                    scaleY = boxScale
                }
                .drawBehind {
                    // Halo control corner (9 dp).
                    val corner = androidx.compose.ui.geometry.CornerRadius(
                        geometry.checkboxCorner.toPx(),
                    )
                    drawRoundRect(
                        color = fillColorState.value, cornerRadius = corner,
                    )
                    val stroke = V2DesignTokens.BorderEmphasis.toPx()
                    drawRoundRect(
                        color = borderColorState.value,
                        topLeft = Offset(stroke / 2f, stroke / 2f),
                        size = Size(size.width - stroke, size.height - stroke),
                        cornerRadius = corner,
                        style = Stroke(width = stroke),
                    )
                    if (checked) {
                        // Halo: inner ring echo inside the box.
                        val inset = 3.5.dp.toPx()
                        drawRoundRect(
                            color = onPrimary.copy(alpha = 0.45f),
                            topLeft = Offset(inset, inset),
                            size = Size(size.width - inset * 2, size.height - inset * 2),
                            cornerRadius = androidx.compose.ui.geometry.CornerRadius(
                                (geometry.checkboxCorner - 2.dp).coerceAtLeast(2.dp).toPx(),
                            ),
                            style = Stroke(width = 1.dp.toPx()),
                        )
                    }
                },
            contentAlignment = Alignment.Center,
        ) {
            // Canvas always composed; progress read in draw scope only
            // (v2.1.2: reading it in composition recomposed the row on
            // every frame of the check spring).
            Canvas(modifier = Modifier.size(15.dp)) {
                if (checkProgress > 0.01f) {
                    drawCheckPath(
                        progress = checkProgress.coerceIn(0f, 1f),
                        color = onPrimary,
                        strokeWidth = 2.4.dp.toPx(),
                    )
                }
            }
        }
    }
}

/** Draws a check mark proportionally to [progress] (0..1). */
internal fun androidx.compose.ui.graphics.drawscope.DrawScope.drawCheckPath(
    progress: Float,
    color: Color,
    strokeWidth: Float,
) {
    val w = size.width
    val h = size.height
    // Check geometry: short leg down-right, long leg up-right.
    val start = Offset(w * 0.14f, h * 0.54f)
    val mid = Offset(w * 0.40f, h * 0.80f)
    val end = Offset(w * 0.86f, h * 0.20f)
    val firstLeg = 0.38f
    val path = Path()
    path.moveTo(start.x, start.y)
    if (progress <= firstLeg) {
        val t = progress / firstLeg
        path.lineTo(
            start.x + (mid.x - start.x) * t,
            start.y + (mid.y - start.y) * t,
        )
    } else {
        path.lineTo(mid.x, mid.y)
        val t = (progress - firstLeg) / (1f - firstLeg)
        path.lineTo(
            mid.x + (end.x - mid.x) * t,
            mid.y + (end.y - mid.y) * t,
        )
    }
    drawPath(
        path = path,
        color = color,
        style = Stroke(width = strokeWidth, cap = StrokeCap.Round, join = StrokeJoin.Round),
    )
}

// ---------------------------------------------------------------------------
// Success check draw-in (NoDangersCard, result rows)
// ---------------------------------------------------------------------------

/**
 * Animated success badge: ring sweeps in, then the check draws itself.
 * Plays once on first composition; reduced motion shows it instantly.
 */
@Composable
fun AnimatedSuccessCheck(
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
    color: Color = MaterialTheme.colorScheme.primary,
    backgroundAlpha: Float = 0.16f,
) {
    val motionScale = rememberMotionScale()
    // Reduced motion starts entered so the badge never flashes empty.
    var entered by remember { mutableStateOf(motionScale == 0f) }
    LaunchedEffect(Unit) { entered = true }
    val ringProgress by animateFloatAsState(
        targetValue = if (entered) 1f else 0f,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "successRing",
    )
    val checkProgress by animateFloatAsState(
        targetValue = if (entered) 1f else 0f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "successCheck",
    )
    val scale by animateFloatAsState(
        targetValue = if (entered) 1f else 0.7f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "successScale",
    )

    Box(
        modifier = modifier
            .size(size)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
                alpha = ringProgress.coerceIn(0f, 1f)
            }
            .clip(CircleShape)
            .background(color.copy(alpha = backgroundAlpha)),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(size * 0.62f)) {
            val stroke = 2.6.dp.toPx()
            val inset = stroke
            drawArc(
                color = color,
                startAngle = -90f,
                sweepAngle = 360f * ringProgress.coerceIn(0f, 1f),
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = Size(this.size.width - inset * 2, this.size.height - inset * 2),
                style = Stroke(width = stroke, cap = StrokeCap.Round),
            )
            if (checkProgress > 0.05f) {
                val checkSize = this.size.width * 0.52f
                val originX = (this.size.width - checkSize) / 2f
                val originY = (this.size.height - checkSize) / 2f
                val start = Offset(originX + checkSize * 0.14f, originY + checkSize * 0.54f)
                val mid = Offset(originX + checkSize * 0.40f, originY + checkSize * 0.80f)
                val end = Offset(originX + checkSize * 0.86f, originY + checkSize * 0.20f)
                val progress = checkProgress.coerceIn(0f, 1f)
                val firstLeg = 0.38f
                val path = Path()
                path.moveTo(start.x, start.y)
                if (progress <= firstLeg) {
                    val t = progress / firstLeg
                    path.lineTo(start.x + (mid.x - start.x) * t, start.y + (mid.y - start.y) * t)
                } else {
                    path.lineTo(mid.x, mid.y)
                    val t = (progress - firstLeg) / (1f - firstLeg)
                    path.lineTo(mid.x + (end.x - mid.x) * t, mid.y + (end.y - mid.y) * t)
                }
                drawPath(
                    path = path,
                    color = color,
                    style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round),
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Animated counters
// ---------------------------------------------------------------------------

/**
 * Integer counter that animates between values (counts on tiles, stats,
 * selection totals). Reduced motion jumps straight to the value.
 */
@Composable
fun AnimatedCount(
    value: Int,
    style: TextStyle,
    color: Color,
    modifier: Modifier = Modifier,
    fontWeight: FontWeight? = null,
) {
    val motionScale = rememberMotionScale()
    val animated by animateIntAsState(
        targetValue = value,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "animatedCount",
    )
    Text(
        text = animated.toString(),
        style = style,
        color = color,
        fontWeight = fontWeight,
        modifier = modifier,
    )
}

/** Returns the animated int for embedding in formatted strings. */
@Composable
fun rememberAnimatedInt(value: Int): Int {
    val motionScale = rememberMotionScale()
    val animated by animateIntAsState(
        targetValue = value,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "rememberAnimatedInt",
    )
    return animated
}

// ---------------------------------------------------------------------------
// Applying pulse (row highlight while an apply is in flight)
// ---------------------------------------------------------------------------

/**
 * Soft background pulse drawn behind a row while [active] (applying /
 * acting states). Draw-phase only — no recomposition per frame — and
 * fully static under reduced motion.
 */
@Composable
fun Modifier.applyingPulse(
    active: Boolean,
    color: Color = MaterialTheme.colorScheme.primary,
    cornerRadius: Dp? = null,
): Modifier {
    val resolvedCorner = cornerRadius
        ?: com.appcontrol.pro.ui.v2.theme.innerGeometry().rowRadius
    val motionScale = rememberMotionScale()
    // LOOP-9 (Checker 1 r3 jstack): the infinite pulse must never be
    // constructed at motion scale 0 — a 0ms infinite repeat is a frame
    // storm that keeps the composition from ever idling (render tests
    // spin in runUntilIdle; on device it would burn CPU under reduced
    // motion). Same nullable-state pattern as ShizukuButton: the
    // transition exists only while active AND motion is enabled; the
    // alpha state is read only inside drawBehind.
    val alphaState: androidx.compose.runtime.State<Float>? =
        if (active && motionScale != 0f) {
            val transition = rememberInfiniteTransition(label = "applyingPulse")
            transition.animateFloat(
                initialValue = 0.05f,
                targetValue = 0.14f,
                animationSpec = infiniteRepeatable(
                    animation = tween(
                        durationMillis = com.appcontrol.pro.ui.v2.theme.motionInfiniteDuration(
                            MotionTokens.DurationScanPulse, motionScale,
                        ),
                        easing = MotionTokens.StandardEasing,
                    ),
                    repeatMode = RepeatMode.Reverse,
                ),
                label = "applyingPulseAlpha",
            )
        } else {
            null
        }
    if (!active) return this
    return this.drawBehind {
        drawRoundRect(
            color = color.copy(alpha = alphaState?.value ?: 0.10f),
            cornerRadius = androidx.compose.ui.geometry.CornerRadius(resolvedCorner.toPx()),
        )
    }
}

// ---------------------------------------------------------------------------
// Animated confirm dialog (bulk confirm)
// ---------------------------------------------------------------------------

/**
 * Confirm dialog with a scale+fade entrance (the stock AlertDialog has
 * no enter transition). Layout and behavior mirror the previous
 * AlertDialog exactly: title, body, confirm + cancel, dismiss on
 * outside tap / back. Reduced motion shows it instantly.
 */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
fun V2ConfirmDialog(
    title: String,
    body: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    /** True for delete/remove confirmations: confirm turns error-red. */
    destructive: Boolean = false,
) {
    val motionScale = rememberMotionScale()
    var entered by remember { mutableStateOf(motionScale == 0f) }
    LaunchedEffect(Unit) { entered = true }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        AnimatedVisibility(
            visible = entered,
            // Dialog window is edge-to-edge too: keep the card
            // inside the safe area on short/landscape screens.
            modifier = Modifier.windowInsetsPadding(WindowInsets.safeDrawing),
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
                    .padding(horizontal = V2DesignTokens.Space2xl)
                    // Dialogs cap at a readable measure on tablets /
                    // landscape instead of stretching full width.
                    .widthIn(max = 480.dp),
            ) {
                Column(
                    modifier = Modifier
                        .padding(V2DesignTokens.Space2xl)
                        .verticalScroll(rememberScrollState()),
                ) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(V2DesignTokens.SpaceSm))
                    Text(
                        text = body,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(V2DesignTokens.Space2xl))
                    // FlowRow: long Bengali confirm labels wrap
                    // under Cancel at 320 dp / font-scale 1.3
                    // instead of clipping either button.
                    androidx.compose.foundation.layout.FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = androidx.compose.foundation.layout.Arrangement.End,
                        verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(
                            V2DesignTokens.SpaceSm,
                        ),
                    ) {
                        val cancelInteraction = remember { MutableInteractionSource() }
                        TextButton(
                            onClick = onDismiss,
                            interactionSource = cancelInteraction,
                            modifier = Modifier.pressScale(interactionSource = cancelInteraction),
                        ) {
                            Text(
                                text = stringResource(R.string.v2_cancel),
                                maxLines = 1,
                                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                            )
                        }
                        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                        if (destructive) {
                            V2DestructiveButton(
                                text = confirmLabel,
                                onClick = onConfirm,
                            )
                        } else {
                            val confirmInteraction = remember { MutableInteractionSource() }
                            Button(
                                onClick = onConfirm,
                                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                                interactionSource = confirmInteraction,
                                modifier = Modifier.pressScale(interactionSource = confirmInteraction),
                            ) {
                                Text(
                                    text = confirmLabel,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
