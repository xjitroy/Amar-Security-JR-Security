package com.appcontrol.pro.ui.v2.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.theme.AdvancedPalette
import com.appcontrol.pro.ui.v2.theme.BrandDark
import com.appcontrol.pro.ui.v2.theme.BrandMint
import com.appcontrol.pro.ui.v2.theme.LocalDesignTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ToolPalette
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Halo dashboard components, built on the shared
 * design tokens. Performance contract (same as the rest of v2):
 * animated values are read only in draw/layer lambdas, gradients
 * are built with drawWithCache / remember, shadows are static,
 * and press feedback is the shared graphicsLayer [pressScale]
 * (0.96, off under reduced motion). Touch targets stay ≥ 48 dp
 * even where the visual element is smaller (40 dp icon buttons).
 */

// ---------------------------------------------------------------------------
// Score ring (198 dp prototype geometry)
// ---------------------------------------------------------------------------

/**
 * The Halo/Orbit score ring: radial disc, outer hairline, 15 dp
 * track and a gradient arc with round caps. Center stack: shield
 * icon, big score/percent, state word, sub line — all real data:
 * idle shows the security score, scanning shows the live percent,
 * complete shows score + band. The arc gradient shifts by band
 * (green/amber/red in-theme; red only for malware-driven low
 * scores, see [com.appcontrol.pro.ui.v2.theme.DesignTokens.arcForScore]).
 */
@Composable
fun DesignScoreRing(
    score: Int?,
    scanning: Boolean,
    progressFraction: Float?,
    malwareDeduction: Int = 0,
    modifier: Modifier = Modifier,
    size: Dp = 198.dp,
) {
    val tokens = LocalDesignTokens.current
    val motionScale = rememberMotionScale()
    val reducedMotion = motionScale == 0f
    val clamped = score?.coerceIn(1, 100)

    var entered by remember { mutableStateOf(reducedMotion) }
    LaunchedEffect(Unit) { entered = true }

    val scoreFractionState = animateFloatAsState(
        targetValue = if (entered) (clamped ?: 0) / 100f else 0f,
        animationSpec = motionTween(
            MotionTokens.DurationScoreSweep, motionScale, MotionTokens.EmphasizedEasing,
        ),
        label = "designScoreSweep",
    )
    val progressState = animateFloatAsState(
        targetValue = progressFraction?.coerceIn(0f, 1f) ?: 0f,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "designScanProgress",
    )
    val animatedScore by animateIntAsState(
        targetValue = if (entered) (clamped ?: 0) else 0,
        animationSpec = motionTween(
            MotionTokens.DurationScoreSweep, motionScale, MotionTokens.EmphasizedEasing,
        ),
        label = "designScoreCount",
    )

    // Band gradient crossfades on band change; brushes are built
    // from the animated colors (ring-only recomposition).
    val (arcStartTarget, arcEndTarget) = if (scanning) {
        tokens.arcBlue
    } else {
        tokens.arcForScore(clamped, malwareDeduction)
    }
    val arcStart by animateColorAsState(
        targetValue = arcStartTarget,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "designArcStart",
    )
    val arcEnd by animateColorAsState(
        targetValue = arcEndTarget,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "designArcEnd",
    )
    val arcBrush = remember(arcStart, arcEnd) {
        Brush.linearGradient(colors = listOf(arcStart, arcEnd))
    }

    // Indeterminate scanning shimmer (totals not known yet). The
    // angle state is read only inside the Canvas draw lambda.
    val shimmerState: androidx.compose.runtime.State<Float>? =
        if (scanning && progressFraction == null && !reducedMotion) {
            val transition = rememberInfiniteTransition(label = "designScanShimmer")
            transition.animateFloat(
                initialValue = 0f,
                targetValue = 360f,
                animationSpec = infiniteRepeatable(
                    animation = tween(
                        durationMillis = com.appcontrol.pro.ui.v2.theme.motionInfiniteDuration(
                            MotionTokens.DurationScanShimmer, motionScale,
                        ),
                        easing = LinearEasing,
                    ),
                    repeatMode = RepeatMode.Restart,
                ),
                label = "designShimmerAngle",
            )
        } else {
            null
        }

    val bandLabel = when {
        scanning -> stringResource(R.string.v2_score_scanning)
        clamped == null -> stringResource(R.string.v2_score_not_scanned)
        clamped >= 90 -> stringResource(R.string.v2_score_excellent)
        clamped >= 75 -> stringResource(R.string.v2_score_good)
        clamped >= 50 -> stringResource(R.string.v2_score_fair)
        else -> stringResource(R.string.v2_score_at_risk)
    }
    val description = when {
        scanning -> stringResource(R.string.v2_score_desc_scanning)
        clamped == null -> stringResource(R.string.v2_score_desc_none)
        else -> stringResource(R.string.v2_score_desc, clamped, bandLabel)
    }
    val bigText = when {
        scanning && progressFraction != null ->
            "${(progressFraction * 100).toInt()}%"
        clamped != null -> animatedScore.toString()
        else -> "—"
    }
    val subText = when {
        scanning -> stringResource(R.string.v213e_ring_checking_sub)
        clamped != null -> stringResource(R.string.v2_score_out_of)
        else -> stringResource(R.string.v2_score_tap_hint)
    }

    Box(
        modifier = modifier
            .size(size)
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center,
    ) {
        // Radial disc with a static soft shadow (drawn once per
        // layout, never animated).
        Box(
            modifier = Modifier
                .fillMaxSize()
                .shadow(elevation = 6.dp, shape = CircleShape, clip = false)
                .drawWithCache {
                    val discBrush = Brush.radialGradient(
                        colorStops = arrayOf(
                            0.56f to tokens.ringDiscInner,
                            0.58f to tokens.ringDiscMid,
                            0.70f to tokens.ringDiscOuter,
                            1.0f to tokens.ringDiscOuter,
                        ),
                        center = androidx.compose.ui.geometry.Offset(
                            this.size.width / 2f, this.size.height / 2f,
                        ),
                        radius = minOf(this.size.width, this.size.height) / 2f,
                    )
                    onDrawBehind { drawCircle(brush = discBrush) }
                },
        )
        Canvas(modifier = Modifier.fillMaxSize()) {
            val stroke = 15.dp.toPx()
            val center = Offset(this.size.width / 2f, this.size.height / 2f)
            val arcRadius = this.size.minDimension / 2f - stroke / 2f - 7.dp.toPx()
            val arcSize = Size(arcRadius * 2f, arcRadius * 2f)
            val topLeft = Offset(center.x - arcRadius, center.y - arcRadius)

            // Outer hairline circle.
            drawCircle(
                color = tokens.ringHairline,
                radius = this.size.minDimension / 2f - 2.dp.toPx(),
                center = center,
                style = Stroke(width = 1.dp.toPx()),
            )
            // Track.
            drawArc(
                color = tokens.ringTrack,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round),
            )
            when {
                scanning && progressFraction != null -> drawArc(
                    brush = arcBrush,
                    startAngle = -90f,
                    sweepAngle = 360f * progressState.value.coerceIn(0f, 1f),
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
                scanning -> drawArc(
                    brush = arcBrush,
                    startAngle = (shimmerState?.value ?: 0f) - 90f,
                    sweepAngle = 270f,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
                clamped != null -> drawArc(
                    brush = arcBrush,
                    startAngle = -90f,
                    sweepAngle = 360f * scoreFractionState.value.coerceIn(0f, 1f),
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
            }
        }
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(horizontal = 24.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = null,
                tint = tokens.ringCenterIcon,
                modifier = Modifier.size(24.dp),
            )
            Spacer(Modifier.height(5.dp))
            Text(
                text = bigText,
                style = TextStyle(
                    fontSize = 38.sp,
                    lineHeight = 40.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-2).sp,
                ),
                color = tokens.ringCenterNumber,
                textAlign = TextAlign.Center,
                maxLines = 1,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = bandLabel,
                style = TextStyle(fontSize = 13.sp, lineHeight = 16.sp),
                fontWeight = FontWeight.Bold,
                color = tokens.textPrimary,
                textAlign = TextAlign.Center,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = subText,
                style = TextStyle(fontSize = 10.sp, lineHeight = 13.sp),
                color = tokens.textMuted,
                textAlign = TextAlign.Center,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Header round icon button (40 dp visual, 48 dp touch)
// ---------------------------------------------------------------------------

@Composable
fun DesignIconButton(
    icon: ImageVector,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    visualSize: Dp = 40.dp,
) {
    val tokens = LocalDesignTokens.current
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .size(48.dp)
            .pressScale(
                scale = MotionTokens.PressScaleStrong,
                interactionSource = interaction,
            )
            .clickable(
                interactionSource = interaction,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            )
            .semantics { this.contentDescription = contentDescription },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .size(visualSize)
                .clip(CircleShape)
                .then(
                    // Halo double-ring medallion.
                    Modifier
                        .background(tokens.iconButtonBg)
                        .border(1.dp, tokens.iconButtonBorder, CircleShape)
                        .drawWithCache {
                            onDrawBehind {
                                drawCircle(
                                    color = tokens.accent.copy(alpha = 0.30f),
                                    radius = size.minDimension / 2f - 4.dp.toPx(),
                                    style = Stroke(width = 1.5.dp.toPx()),
                                )
                            }
                        },
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = tokens.iconButtonIcon,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Tabs (Threats / Non-threats / History)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Threats summary (notice) card
// ---------------------------------------------------------------------------

@Composable
fun DesignSummaryCard(
    icon: ImageVector,
    circleColor: Color,
    iconColor: Color,
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
) {
    val tokens = LocalDesignTokens.current
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = modifier
            .then(
                if (onClick != null) {
                    Modifier.semantics(mergeDescendants = true) {}
                } else {
                    Modifier
                },
            )
            .fillMaxWidth()
            .heightIn(min = 60.dp)
            .clip(tokens.inner.innerPanelShape())
            .background(tokens.noticeBg)
            .border(1.dp, tokens.noticeBorder, tokens.inner.innerPanelShape())
            .then(
                if (onClick != null) {
                    Modifier
                        .pressScale(
                            scale = MotionTokens.PressScaleStrong,
                            interactionSource = interaction,
                        )
                        .clickable(
                            interactionSource = interaction,
                            indication = null,
                            role = Role.Button,
                            onClick = onClick,
                        )
                } else {
                    Modifier
                },
            )
            .padding(horizontal = 12.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(33.dp)
                .clip(CircleShape)
                .background(circleColor),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = iconColor,
                modifier = Modifier.size(18.dp),
            )
        }
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = TextStyle(fontSize = 12.sp, lineHeight = 15.sp),
                fontWeight = FontWeight.Bold,
                color = tokens.textPrimary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(3.dp))
            Text(
                text = subtitle,
                style = TextStyle(fontSize = 10.sp, lineHeight = 13.sp),
                color = tokens.textMuted,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (onClick != null) {
            Spacer(Modifier.width(6.dp))
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = tokens.noticeChevron,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Section header + DB line
// ---------------------------------------------------------------------------

@Composable
fun DesignSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    trailing: String? = null,
) {
    val tokens = LocalDesignTokens.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // Halo ring header accent (same language as inner screens).
        Canvas(modifier = Modifier.size(16.dp)) {
            val r = size.minDimension / 2f
            drawCircle(
                color = tokens.accent.copy(alpha = 0.35f),
                radius = r - 1.dp.toPx(),
                style = Stroke(width = 1.5.dp.toPx()),
            )
            drawCircle(
                color = tokens.accent,
                radius = r * 0.45f,
                style = Stroke(width = 1.5.dp.toPx()),
            )
        }
        Spacer(Modifier.width(7.dp))
        Text(
            text = title,
            style = TextStyle(
                fontSize = 15.sp, lineHeight = 18.sp, letterSpacing = (-0.3).sp,
            ),
            fontWeight = FontWeight.Bold,
            color = tokens.textPrimary,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        if (trailing != null) {
            Text(
                text = trailing,
                style = TextStyle(fontSize = 10.sp, lineHeight = 13.sp),
                color = tokens.textMuted,
                maxLines = 1,
            )
        }
    }
}

@Composable
fun DesignDbLine(
    text: String,
    updating: Boolean,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalDesignTokens.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        Icon(
            imageVector = Icons.Rounded.Shield,
            contentDescription = null,
            tint = tokens.dbIcon,
            modifier = Modifier.size(13.dp),
        )
        Spacer(Modifier.width(6.dp))
        Text(
            text = text,
            style = TextStyle(fontSize = 10.sp, lineHeight = 13.sp),
            color = tokens.textMuted,
            textAlign = TextAlign.Center,
        )
        if (updating) {
            Spacer(Modifier.width(6.dp))
            CircularProgressIndicator(
                modifier = Modifier.size(12.dp),
                strokeWidth = 2.dp,
                color = tokens.dbIcon,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Device-control tool orbs + cells
// ---------------------------------------------------------------------------

/**
 * One tool orb: Halo double-ring disc — outer surface, tint
 * ring band, inner radial circle — drawn in one cached pass.
 */
@Composable
fun DesignToolOrb(
    palette: ToolPalette,
    icon: ImageVector,
    size: Dp,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalDesignTokens.current
    val iconSize = (size * 0.34f).coerceAtLeast(24.dp)
    Box(
        modifier = modifier
            .size(size)
            .shadow(elevation = 4.dp, shape = CircleShape, clip = false)
            .drawWithCache {
                val r = minOf(this.size.width, this.size.height) / 2f
                val c = androidx.compose.ui.geometry.Offset(
                    this.size.width / 2f, this.size.height / 2f,
                )
                val outerFill = if (tokens.isDark) {
                    palette.tint
                } else {
                    Color.White.copy(alpha = 0.78f)
                }
                val ringColor = if (tokens.isDark) {
                    palette.main.copy(alpha = 0.35f)
                } else {
                    palette.tint
                }
                val innerBrush = Brush.radialGradient(
                    colors = if (tokens.isDark) {
                        listOf(palette.deep, palette.tint)
                    } else {
                        listOf(Color.White, palette.tint)
                        },
                        center = Offset(c.x - r * 0.18f, c.y - r * 0.25f),
                        radius = r * 0.72f,
                    )
                    onDrawBehind {
                        drawCircle(color = outerFill, radius = r, center = c)
                        drawCircle(
                            color = palette.deep,
                            radius = r - 0.5.dp.toPx(),
                            center = c,
                            style = Stroke(width = 1.dp.toPx()),
                        )
                        // Tint ring band (prototype inset rings:
                        // white 7 / tint 9 / white 16).
                        drawCircle(
                            color = ringColor,
                            radius = r - 8.dp.toPx(),
                            center = c,
                            style = Stroke(width = 2.dp.toPx()),
                        )
                        drawCircle(brush = innerBrush, radius = r * 0.67f, center = c)
                    }
            },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = palette.main,
            modifier = Modifier.size(iconSize),
        )
    }
}

/**
 * One device-control cell: orb + name + subtitle + live status
 * tag. The whole cell is the touch target (orb ≥ 64 dp keeps it
 * well above 48 dp); names ellipsize at two lines so font-scale
 * 1.3 never overlaps.
 */
@Composable
fun DesignToolCell(
    palette: ToolPalette,
    icon: ImageVector,
    name: String,
    subtitle: String,
    tag: String,
    orbSize: Dp,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    compact: Boolean = false,
) {
    val tokens = LocalDesignTokens.current
    val interaction = remember { MutableInteractionSource() }
    Column(
        modifier = modifier
            .semantics(mergeDescendants = true) {}
            .pressScale(
                scale = MotionTokens.PressScaleStrong,
                interactionSource = interaction,
            )
            .clickable(
                interactionSource = interaction,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            )
            .padding(vertical = 4.dp, horizontal = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        DesignToolOrb(palette = palette, icon = icon, size = orbSize)
        Text(
            text = name,
            style = TextStyle(
                fontSize = if (compact) 10.sp else 12.sp,
                lineHeight = 15.sp,
                letterSpacing = (-0.15).sp,
            ),
            fontWeight = FontWeight.SemiBold,
            color = tokens.textPrimary,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = subtitle,
            style = TextStyle(fontSize = 9.sp, lineHeight = 12.sp),
            color = tokens.textMuted,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        // Status tag: Halo pill on the tint wash. Text uses
        // the AA-safe palette hue.
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            modifier = Modifier
                .clip(RoundedCornerShape(20.dp))
                .background(palette.tint)
                .padding(horizontal = 8.dp, vertical = 4.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(5.dp)
                    .clip(CircleShape)
                    .background(palette.main),
            )
            Spacer(Modifier.width(3.dp))
            Text(
                text = tag,
                style = TextStyle(fontSize = 9.sp, lineHeight = 12.sp),
                fontWeight = FontWeight.SemiBold,
                color = palette.text,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Advanced tools (Permanent Delete / Global VPN)
// ---------------------------------------------------------------------------

@Composable
fun DesignAdvancedCard(
    palette: AdvancedPalette,
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalDesignTokens.current
    val interaction = remember { MutableInteractionSource() }
    val gradientBrush = remember(palette.gradientStart, palette.gradientEnd) {
        Brush.linearGradient(
            colors = listOf(palette.gradientStart, palette.gradientEnd),
            start = Offset.Zero,
            end = Offset(400f, 400f),
        )
    }
    Column(
        modifier = modifier
            .semantics(mergeDescendants = true) {}
            .heightIn(min = 120.dp)
            .clip(tokens.inner.cardShape())
            .background(gradientBrush)
            .border(1.dp, palette.border, tokens.inner.cardShape())
            .pressScale(
                scale = MotionTokens.PressScaleStrong,
                interactionSource = interaction,
            )
            .clickable(
                interactionSource = interaction,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            )
            .padding(horizontal = 10.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            modifier = Modifier
                .size(51.dp)
                .clip(CircleShape)
                .background(palette.orbTint)
                .border(1.dp, Color.White.copy(alpha = if (tokens.isDark) 0.12f else 0.9f), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = palette.main,
                modifier = Modifier.size(25.dp),
            )
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = title,
            style = TextStyle(fontSize = 11.sp, lineHeight = 14.sp),
            fontWeight = FontWeight.Bold,
            color = palette.title,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(3.dp))
        Text(
            text = subtitle,
            style = TextStyle(fontSize = 9.sp, lineHeight = 12.sp),
            color = palette.subtitle,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
