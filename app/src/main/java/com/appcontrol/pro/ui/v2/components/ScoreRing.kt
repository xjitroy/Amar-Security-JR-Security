package com.appcontrol.pro.ui.v2.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreCaptionStyle
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.ScoreNumberStyle
import com.appcontrol.pro.ui.v2.theme.ScorePlaceholderStyle
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Circular security-score ring (1–100), styled after the 7 Dec 2026 mockup:
 * a thick mint arc with rounded caps over a dark inner disc, wrapped by a
 * thin outer orbit ring. Center stack: big score number, "OUT OF 100",
 * "Security score", then the band word (Excellent/Good/Fair/At risk) in the
 * band color. Healthy scores (>= 75) render mint; lower bands keep amber/red
 * so danger stays visible at a glance.
 *
 * - Animated sweep + count-up when a new score arrives.
 * - Scanning state: rotating shimmer arc + "Scanning…" center text.
 * - Before the first scan ([score] == null): quiet track, "—" and a
 *   "Tap Smart Scan to check" prompt. The number is always the real
 *   computed score from state — never illustrative.
 */
@Composable
fun ScoreRing(
    score: Int?,
    scanning: Boolean,
    modifier: Modifier = Modifier,
    size: Dp = 248.dp,
    /**
     * Determinate scan progress 0–1 (v2.1.2): while scanning with
     * known per-app totals the ring fills by real progress; null
     * keeps the indeterminate shimmer.
     */
    progressFraction: Float? = null,
) {
    val clamped = score?.coerceIn(1, 100)
    val motionScale = rememberMotionScale()
    val reducedMotion = motionScale == 0f

    // First-composition draw-in: start from empty, then sweep to the score.
    var entered by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { entered = true }

    val sweepSpec = motionTween<Float>(
        MotionTokens.DurationScoreSweep,
        motionScale,
        MotionTokens.EmphasizedEasing,
    )
    val animatedFraction by animateFloatAsState(
        targetValue = if (entered) (clamped ?: 0) / 100f else 0f,
        animationSpec = sweepSpec,
        label = "scoreSweep",
    )
    val animatedScore by animateIntAsState(
        targetValue = if (entered) (clamped ?: 0) else 0,
        animationSpec = motionTween(
            MotionTokens.DurationScoreSweep,
            motionScale,
            MotionTokens.EmphasizedEasing,
        ),
        label = "scoreCountUp",
    )
    // Determinate scan progress sweeps smoothly between per-app counts.
    val animatedProgress by animateFloatAsState(
        targetValue = progressFraction?.coerceIn(0f, 1f) ?: 0f,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "scanProgressSweep",
    )

    // Band color crossfades smoothly when the score crosses a band.
    // The arc uses the vivid hue; the band *word* uses the AA-safe
    // text variant so it stays readable on the light disc.
    val isDarkTheme = LocalGlassTokens.current.isDark
    val targetRingColor = clamped?.let { ScoreColors.forScore(it) }
        ?: MaterialTheme.colorScheme.primary
    val ringColor by animateColorAsState(
        targetValue = targetRingColor,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "scoreBandColor",
    )
    val bandTextColor by animateColorAsState(
        targetValue = clamped?.let { ScoreColors.forScoreText(it, isDarkTheme) }
            ?: MaterialTheme.colorScheme.primary,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "scoreBandTextColor",
    )

    // Scanning shimmer + pulse run only while scanning and only when the
    // user has not disabled animations system-wide. The animated values
    // stay in State holders and are read only inside draw/layer
    // lambdas (v2.1.2: the previous var-pattern read them in
    // composition, recomposing the whole ring on every frame of the
    // scan shimmer).
    val shimmerState: androidx.compose.runtime.State<Float>?
    val pulseState: androidx.compose.runtime.State<Float>?
    val scanScaleState: androidx.compose.runtime.State<Float>?
    if (scanning && !reducedMotion) {
        val transition = rememberInfiniteTransition(label = "scanShimmer")
        shimmerState = transition.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = com.appcontrol.pro.ui.v2.theme.motionInfiniteDuration(MotionTokens.DurationScanShimmer, motionScale),
                    easing = LinearEasing,
                ),
                repeatMode = RepeatMode.Restart,
            ),
            label = "shimmerAngle",
        )
        pulseState = transition.animateFloat(
            // Floor stays at 0.7 so the "Scanning…" text never fades
            // below readable contrast mid-pulse.
            initialValue = 0.7f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = com.appcontrol.pro.ui.v2.theme.motionInfiniteDuration(MotionTokens.DurationScanPulse, motionScale),
                    easing = MotionTokens.StandardEasing,
                ),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "scanPulse",
        )
        scanScaleState = transition.animateFloat(
            initialValue = 1f,
            targetValue = 1.02f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = com.appcontrol.pro.ui.v2.theme.motionInfiniteDuration(MotionTokens.DurationScanPulse, motionScale),
                    easing = MotionTokens.StandardEasing,
                ),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "scanScale",
        )
    } else {
        shimmerState = null
        pulseState = null
        scanScaleState = null
    }

    val tokens = LocalGlassTokens.current
    val trackColor = if (tokens.isDark) ScoreColors.TrackDark else ScoreColors.TrackLight
    val discColor = if (tokens.isDark) ScoreColors.DiscDark else MaterialTheme.colorScheme.surface
    val orbitColor = ringColor.copy(alpha = 0.28f)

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

    // Sweep brushes remembered by color: allocating them inside the
    // Canvas draw lambda created garbage on every drawn frame.
    val progressBrush = remember(ringColor) {
        Brush.sweepGradient(
            colors = listOf(ringColor.copy(alpha = 0.80f), ringColor, ringColor),
        )
    }
    val shimmerBrush = remember(ringColor) {
        Brush.sweepGradient(
            colors = listOf(
                Color.Transparent,
                ringColor.copy(alpha = 0.25f),
                ringColor,
                Color.Transparent,
            ),
        )
    }

    Box(
        modifier = modifier
            .size(size)
            .graphicsLayer {
                // Gentle breathing scale while scanning (draw-phase only).
                val s = scanScaleState?.value ?: 1f
                scaleX = s
                scaleY = s
            }
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center,
    ) {
        // Static layer (Worker M): disc + orbit + track redraw
        // only when size/colors change — never per shimmer frame.
        Canvas(modifier = Modifier.size(size)) {
            val stroke = 20.dp.toPx()
            val inset = stroke / 2f + 10.dp.toPx()
            val arcSize = Size(this.size.width - inset * 2, this.size.height - inset * 2)
            val topLeft = Offset(inset, inset)
            val center = Offset(this.size.width / 2f, this.size.height / 2f)

            // Inner disc (dark teal well the number sits in).
            drawCircle(
                color = discColor,
                radius = (arcSize.width / 2f) - stroke / 2f + 2.dp.toPx(),
                center = center,
            )

            // Thin outer orbit ring.
            drawCircle(
                color = orbitColor,
                radius = this.size.width / 2f - 3.dp.toPx(),
                center = center,
                style = Stroke(width = 2.dp.toPx()),
            )

            // Track
            drawArc(
                color = trackColor,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round),
            )
        }

        // Animated layer: only the arc redraws per frame.
        Canvas(modifier = Modifier.size(size)) {
            val stroke = 20.dp.toPx()
            val inset = stroke / 2f + 10.dp.toPx()
            val arcSize = Size(this.size.width - inset * 2, this.size.height - inset * 2)
            val topLeft = Offset(inset, inset)

            if (scanning && progressFraction != null) {
                // Determinate progress arc: fills by checked/total apps.
                drawArc(
                    color = ringColor.copy(alpha = 0.20f),
                    startAngle = -90f,
                    sweepAngle = 360f * animatedProgress,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke * 1.9f, cap = StrokeCap.Round),
                )
                drawArc(
                    brush = progressBrush,
                    startAngle = -90f,
                    sweepAngle = 360f * animatedProgress,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
            } else if (scanning) {
                // Rotating shimmer arc with a fading tail.
                drawArc(
                    brush = shimmerBrush,
                    startAngle = (shimmerState?.value ?: 0f) - 90f,
                    sweepAngle = 300f,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
            } else if (clamped != null) {
                // Soft glow under the progress arc.
                drawArc(
                    color = ringColor.copy(alpha = 0.20f),
                    startAngle = -90f,
                    sweepAngle = 360f * animatedFraction,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke * 1.9f, cap = StrokeCap.Round),
                )
                drawArc(
                    brush = progressBrush,
                    startAngle = -90f,
                    sweepAngle = 360f * animatedFraction,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
            }
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.graphicsLayer { alpha = if (scanning) (pulseState?.value ?: 1f) else 1f },
        ) {
            when {
                scanning -> {
                    Text(
                        text = stringResource(R.string.v2_score_scanning),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(R.string.v2_score_scanning_sub),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                    )
                    if (progressFraction != null) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "${(animatedProgress * 100).toInt()}%",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
                clamped != null -> {
                    Text(
                        text = animatedScore.toString(),
                        style = ScoreNumberStyle,
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = stringResource(R.string.v2_score_out_of_caps),
                        style = ScoreCaptionStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.v2_score_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = bandLabel,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = bandTextColor,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
                else -> {
                    Text(
                        text = "—",
                        style = ScorePlaceholderStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = stringResource(R.string.v2_score_out_of_caps),
                        style = ScoreCaptionStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.v2_score_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = stringResource(R.string.v2_score_tap_hint),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210)
@Composable
private fun ScoreRingPreview() {
    AmarV2Theme {
        ScoreRing(score = 82, scanning = false)
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210)
@Composable
private fun ScoreRingEmptyPreview() {
    AmarV2Theme {
        ScoreRing(score = null, scanning = false)
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210)
@Composable
private fun ScoreRingScanningPreview() {
    AmarV2Theme {
        ScoreRing(score = null, scanning = true)
    }
}
