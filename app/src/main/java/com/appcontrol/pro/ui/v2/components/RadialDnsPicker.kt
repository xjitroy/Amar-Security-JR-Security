package com.appcontrol.pro.ui.v2.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.state.DnsOption
import com.appcontrol.pro.ui.v2.state.DnsPurpose
import com.appcontrol.pro.ui.v2.state.DnsUiState
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.cos
import kotlin.math.sin

/**
 * Private DNS radial picker — mockup orbit design.
 *
 * A center "DNS / Private DNS" disc with four provider satellites on a dashed
 * orbit ring: AdGuard (top), Family (right), Quad9 (bottom), Cloudflare
 * (left). Satellites spring in with a stagger on entry (transform-only, no
 * relayout) and are always visible/tappable on the DNS screen. The selected
 * satellite fills mint; the one being applied shows a spinner. Automatic is
 * not a satellite — it lives in the pill row under the orbit (DnsScreen).
 *
 * Selection reports the option id through [onSelect]; the caller applies it
 * via Shizuku and feeds the result back through [DnsUiState].
 */
@Composable
fun DnsRadialPicker(
    state: DnsUiState,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val satellites = remember(state.options) {
        state.options.filter { it.purpose != DnsPurpose.AUTOMATIC }
    }
    val density = LocalDensity.current
    val orbitColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.35f)
    val linkColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.30f)
    val linkActiveColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.85f)

    val motionScale = rememberMotionScale()
    val reducedMotion = motionScale == 0f

    // One Animatable per satellite → staggered spring-in without relayout.
    // Reduced motion places every satellite instantly at its orbit slot.
    val progress = remember(satellites.size) {
        List(satellites.size) { Animatable(if (reducedMotion) 1f else 0f) }
    }
    val centerProgress = remember { Animatable(if (reducedMotion) 1f else 0f) }
    val orbitAlpha = remember { Animatable(if (reducedMotion) 1f else 0f) }
    LaunchedEffect(satellites.size, reducedMotion) {
        if (reducedMotion) return@LaunchedEffect
        launch {
            centerProgress.animateTo(1f, motionSpring(MotionTokens.BouncySpring, motionScale))
        }
        launch {
            orbitAlpha.animateTo(
                1f,
                tween(
                    durationMillis = motionDuration(MotionTokens.DurationSlow, motionScale),
                    easing = MotionTokens.StandardEasing,
                ),
            )
        }
        progress.forEachIndexed { index, animatable ->
            launch {
                delay(motionDuration(index * MotionTokens.StaggerStepMs, motionScale).toLong())
                animatable.animateTo(
                    targetValue = 1f,
                    animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
                )
            }
        }
    }

    // Responsive orbit (v2.1.3): the picker was fixed at 332 dp,
    // which overflowed/clipped on ~360 dp-wide phones once card +
    // screen padding were subtracted. It now scales to the
    // available width (capped at the 332 dp design size) with the
    // orbit radius, satellites and center disc in proportion;
    // satellites stay well above the 48 dp touch minimum.
    //
    // v2.1.4 geometry: radius and center disc are derived from the
    // picker size so the satellite ring always fits inside the box
    // and the center disc never overlaps a satellite's inner edge
    // (the old centerSize floor of 112 dp broke proportion below
    // ~270 dp picker width and the disc, composed last, stole taps
    // from the satellites).
    BoxWithConstraints(
        modifier = modifier,
        contentAlignment = Alignment.Center,
    ) {
        val pickerSize = minOf(maxWidth, 332.dp)
        val scale = pickerSize.value / 332f
        val satelliteSize = (96.dp * scale).coerceIn(56.dp, 96.dp)
        val radius = ((pickerSize - satelliteSize) / 2 - 2.dp)
            .coerceAtLeast(40.dp)
        val radiusPx = with(density) { radius.toPx() }
        val centerSize = minOf(
            136.dp * scale,
            (radius - satelliteSize / 2 - 4.dp) * 2,
        ).coerceAtLeast(84.dp)

        Box(
            modifier = Modifier.size(pickerSize),
            contentAlignment = Alignment.Center,
        ) {
        // Dashed orbit ring + connector spokes (fade in with the entry).
        Canvas(
            modifier = Modifier
                .size(pickerSize)
                .graphicsLayer { alpha = orbitAlpha.value.coerceIn(0f, 1f) },
        ) {
            val center = Offset(size.width / 2f, size.height / 2f)
            drawCircle(
                color = orbitColor,
                radius = radiusPx,
                center = center,
                style = androidx.compose.ui.graphics.drawscope.Stroke(
                    width = 1.5.dp.toPx(),
                    // Dashes in dp so the orbit rhythm is density-stable.
                    pathEffect = PathEffect.dashPathEffect(
                        floatArrayOf(4.dp.toPx(), 4.dp.toPx()),
                    ),
                ),
            )
            satellites.forEachIndexed { index, option ->
                val angleRad = Math.toRadians(angleFor(option.purpose))
                val reach = progress[index].value.coerceIn(0f, 1f)
                val end = Offset(
                    x = center.x + (cos(angleRad) * radiusPx * reach).toFloat(),
                    y = center.y + (sin(angleRad) * radiusPx * reach).toFloat(),
                )
                val isActive = option.id == state.active.id && state.customHostname == null
                drawLine(
                    color = if (isActive) linkActiveColor else linkColor,
                    start = center,
                    end = end,
                    strokeWidth = 2.dp.toPx(),
                )
            }
        }

        // Satellites.
        satellites.forEachIndexed { index, option ->
            val angleRad = Math.toRadians(angleFor(option.purpose))
            val animatable = progress[index]
            DnsSatellite(
                option = option,
                isActive = option.id == state.active.id && state.customHostname == null,
                isApplying = state.applyingId == option.id,
                enabled = !state.isApplying,
                size = satelliteSize,
                modifier = Modifier.graphicsLayer {
                    val value = animatable.value
                    translationX = (cos(angleRad) * radiusPx * value).toFloat()
                    translationY = (sin(angleRad) * radiusPx * value).toFloat()
                    scaleX = 0.45f + 0.55f * value
                    scaleY = 0.45f + 0.55f * value
                    alpha = value.coerceIn(0f, 1f)
                },
                onClick = { onSelect(option.id) },
            )
        }

        // Center disc (springs in first, satellites orbit out after it).
        Box(
            modifier = Modifier.graphicsLayer {
                val value = centerProgress.value
                scaleX = 0.7f + 0.3f * value
                scaleY = 0.7f + 0.3f * value
                alpha = value.coerceIn(0f, 1f)
            },
        ) {
            DnsCenterDisc(state = state, size = centerSize)
        }
        }
    }
}

private fun angleFor(purpose: DnsPurpose): Double = when (purpose) {
    DnsPurpose.AD_BLOCKER -> -90.0 // top
    DnsPurpose.FAMILY -> 0.0 // right
    DnsPurpose.SECURE -> 90.0 // bottom
    DnsPurpose.PRIVACY -> 180.0 // left
    DnsPurpose.AUTOMATIC -> -90.0 // never a satellite
}

@Composable
private fun DnsCenterDisc(
    state: DnsUiState,
    size: androidx.compose.ui.unit.Dp = 136.dp,
) {
    val tokens = LocalGlassTokens.current
    val motionScale = rememberMotionScale()
    // Same disc language as the score ring: the Halo design
    // ring disc, so the picker harmonizes with the blue system.
    val designTokens = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current
    val discColor = designTokens.ringDiscInner
    val primaryRingColor = MaterialTheme.colorScheme.primary
    val currentName = state.customHostname ?: dnsDisplayName(state.active)
    val description = stringResource(R.string.v2_dns_center_desc, currentName)
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(discColor)
            .border(
                V2DesignTokens.BorderEmphasis,
                MaterialTheme.colorScheme.primary.copy(alpha = 0.6f),
                CircleShape,
            )
            .drawBehind {
                drawCircle(
                    color = primaryRingColor.copy(alpha = 0.30f),
                    radius = this.size.minDimension / 2f - 7.dp.toPx(),
                    style = androidx.compose.ui.graphics.drawscope.Stroke(
                        width = 1.5.dp.toPx(),
                    ),
                )
            }
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(horizontal = 12.dp),
        ) {
            AutoFitText(
                text = stringResource(R.string.v2_dns_title),
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.primary,
                textAlign = TextAlign.Center,
                maxWidth = size - 24.dp,
                minFontSize = 16.sp,
            )
            Text(
                text = stringResource(R.string.v2_dns_card_title),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                // Two lines: the disc subtitle wraps instead of
                // ellipsizing at narrow widths / font-scale 1.3.
                maxLines = 2,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
            )
            androidx.compose.animation.AnimatedVisibility(
                visible = state.isApplying,
                enter = androidx.compose.animation.fadeIn(
                    motionTween(MotionTokens.DurationFast, motionScale),
                ) + androidx.compose.animation.scaleIn(
                    animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
                    initialScale = 0.6f,
                ),
                exit = androidx.compose.animation.fadeOut(
                    motionTween(MotionTokens.DurationFast, motionScale),
                ),
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(Modifier.height(6.dp))
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.5.dp,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }
    }
}

@Composable
private fun DnsSatellite(
    option: DnsOption,
    isActive: Boolean,
    isApplying: Boolean,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    size: androidx.compose.ui.unit.Dp = 96.dp,
    onClick: () -> Unit,
) {
    val tokens = LocalGlassTokens.current
    val tint = CardTints.dns()
    val name = dnsDisplayName(option)
    val description = stringResource(
        R.string.v2_dns_bubble_desc,
        dnsPurposeDesc(option),
        name,
    )
    val motionScale = rememberMotionScale()
    val primary = MaterialTheme.colorScheme.primary
    val containerColor by animateColorAsState(
        targetValue = if (isActive) primary else tint.container,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "satelliteFill",
    )
    val borderColor by animateColorAsState(
        targetValue = if (isActive) primary else tokens.border,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "satelliteBorder",
    )
    val textColor by animateColorAsState(
        targetValue = if (isActive) {
            MaterialTheme.colorScheme.onPrimary
        } else {
            MaterialTheme.colorScheme.onSurface
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "satelliteText",
    )
    val selectionScale by animateFloatAsState(
        targetValue = if (isActive) 1.08f else 1f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "satelliteSelectionScale",
    )
    // Selected satellite carries a soft mint glow. v2.1.4 (Role 6
    // optimization): the glow fades in once and then holds still —
    // the previous infinite "breathing" transition scheduled a new
    // frame forever on an idle DNS screen (continuous rendering for
    // a static state). A finite state animation settles and the
    // frame clock stops. The state is read only inside drawBehind,
    // so even the fade never recomposes the satellite.
    val glowState = animateFloatAsState(
        targetValue = if (isActive) 0.22f else 0f,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "satelliteGlowAlpha",
    )
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .size(size)
            .graphicsLayer {
                scaleX = selectionScale
                scaleY = selectionScale
            }
            .drawBehind {
                val glowAlpha = glowState.value
                if (glowAlpha > 0f) {
                    drawCircle(
                        color = primary.copy(alpha = glowAlpha),
                        radius = this.size.minDimension * 0.62f,
                    )
                }
                // Halo badge dressing: ring band on the active
                // satellite.
                val r = this.size.minDimension / 2f
                if (isActive) {
                    drawCircle(
                        color = primary.copy(alpha = 0.35f),
                        radius = r - 6.dp.toPx(),
                        style = androidx.compose.ui.graphics.drawscope.Stroke(
                            width = 2.dp.toPx(),
                        ),
                    )
                }
            }
            .pressScale(scale = MotionTokens.PressScaleStrong, haptic = enabled, interactionSource = interaction)
            .clip(CircleShape)
            .background(containerColor)
            .border(
                width = if (isActive) V2DesignTokens.BorderEmphasis else V2DesignTokens.BorderHairline,
                color = borderColor,
                shape = CircleShape,
            )
            .semantics {
                role = Role.RadioButton
                selected = isActive
                contentDescription = description
            }
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled && !isActive,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(horizontal = 6.dp),
        ) {
            if (isApplying) {
                CircularProgressIndicator(
                    modifier = Modifier.size(20.dp),
                    strokeWidth = 2.5.dp,
                    color = if (isActive) {
                        MaterialTheme.colorScheme.onPrimary
                    } else {
                        MaterialTheme.colorScheme.primary
                    },
                )
                Spacer(Modifier.height(3.dp))
            }
            // Auto-fit: "Cloudflare" at labelLarge ellipsized inside
            // the fixed circle at 320 dp / font-scale 1.3 (v2.1.4).
            // The label sits at the circle's center height, so it
            // may use nearly the full chord (size - 12 dp); the
            // 8 sp floor keeps the longest name whole even in the
            // smallest satellite.
            AutoFitText(
                text = name,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = textColor,
                textAlign = TextAlign.Center,
                maxWidth = size - 12.dp,
                minFontSize = 8.sp,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// DNS labels (shared by DnsScreen + dashboard tile)
// ---------------------------------------------------------------------------

/** Short provider name shown on satellites/pills: AdGuard, Family, Quad9… */
@Composable
fun dnsDisplayName(option: DnsOption): String = stringResource(
    when (option.purpose) {
        DnsPurpose.AD_BLOCKER -> R.string.v2_dns_name_adguard
        DnsPurpose.FAMILY -> R.string.v2_dns_name_family
        DnsPurpose.SECURE -> R.string.v2_dns_name_quad9
        DnsPurpose.PRIVACY -> R.string.v2_dns_name_cloudflare
        DnsPurpose.AUTOMATIC -> R.string.v2_dns_purpose_automatic
    },
)

/** One-line purpose: "Ad blocking", "Family filter", "Malware protection"… */
@Composable
fun dnsPurposeDesc(option: DnsOption): String = stringResource(
    when (option.purpose) {
        DnsPurpose.AD_BLOCKER -> R.string.v2_dns_desc_adblock
        DnsPurpose.FAMILY -> R.string.v2_dns_desc_family
        DnsPurpose.SECURE -> R.string.v2_dns_desc_secure
        DnsPurpose.PRIVACY -> R.string.v2_dns_desc_privacy
        DnsPurpose.AUTOMATIC -> R.string.v2_dns_automatic_desc
    },
)

/** Legacy purpose label (Ad-Blocker / Family / Privacy / Secure / Automatic). */
@Composable
fun purposeLabel(purpose: DnsPurpose): String = stringResource(
    when (purpose) {
        DnsPurpose.AD_BLOCKER -> R.string.v2_dns_purpose_adblock
        DnsPurpose.FAMILY -> R.string.v2_dns_purpose_family
        DnsPurpose.PRIVACY -> R.string.v2_dns_purpose_privacy
        DnsPurpose.SECURE -> R.string.v2_dns_purpose_secure
        DnsPurpose.AUTOMATIC -> R.string.v2_dns_purpose_automatic
    },
)

@Preview(showBackground = true, backgroundColor = 0xFF0B1210)
@Composable
private fun DnsRadialPickerPreview() {
    AmarV2Theme {
        GlassBackdrop {
            DnsRadialPicker(
                state = DnsUiState(),
                onSelect = {},
                modifier = Modifier.padding(16.dp),
            )
        }
    }
}
