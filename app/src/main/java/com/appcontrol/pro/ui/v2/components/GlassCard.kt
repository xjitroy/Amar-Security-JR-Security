package com.appcontrol.pro.ui.v2.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.pressTilt
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import kotlinx.coroutines.delay

/**
 * Screen-entrance gate provided by [GlassBackdrop]: false during the
 * first moments after a screen appears (the entrance window), true
 * afterwards. [EntranceItem] only plays its stagger while the gate is
 * closed, so items composed later — while scrolling — appear instantly
 * instead of fading/sliding in mid-scroll (v2.1.2 scroll-smoothness
 * fix). Null (no backdrop ancestor) means "no entrance window": items
 * render plainly.
 */
val LocalEntranceGate = compositionLocalOf<State<Boolean>?> { null }

/**
 * Frosted-glass card — the one card surface for the whole v2 UI.
 *
 * Radius family (see `V2DesignTokens`): default
 * [MaterialTheme.shapes.extraLarge] (32 dp) for hero/standard cards,
 * `shapes.large` (28 dp) for compact cards, `shapes.medium` (20 dp)
 * for inner panels. Content padding: pass [contentPadding] (18 dp
 * standard / 16 compact / 20 hero) instead of padding ad-hoc inside
 * the content, so every card breathes the same way.
 *
 * The frosted look is a translucent fill + hairline border + a soft
 * radial glow washed from the top-start corner, all drawn in one
 * draw pass (v2.1.2: the previous per-card RenderEffect blur forced
 * an offscreen blur render of every visible card on every frame and
 * was the main scroll-stutter source; blurring an already-soft
 * radial gradient changed nothing visually). Press feedback is a
 * spring scale driven purely by graphicsLayer, so it never triggers
 * relayout. Clickable cards expose [Role.Button] semantics.
 */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    /**
     * Card corner. Null (default) resolves to the Halo card
     * radius ([InnerGeometry.cardRadius], 24 dp). Pass an
     * explicit shape only for signature surfaces (threat
     * boxes, dashboard tiles).
     */
    shape: Shape? = null,
    strong: Boolean = false,
    /**
     * Optional soft color wash (see `CardTints` in the theme). When set, the
     * card fill becomes this color (translucent so the backdrop glow
     * still layers through and the card reads as tinted glass, not an
     * opaque colored slab) instead of the neutral glass fill.
     */
    tint: Color? = null,
    onClick: (() -> Unit)? = null,
    /** False dims the card and blocks clicks/press feedback. */
    enabled: Boolean = true,
    /** Accessibility role of a clickable card (Button default). */
    role: Role = Role.Button,
    /**
     * Uniform inner padding for [content]. Null (default) keeps the
     * historical behavior — content pads itself. Prefer
     * `V2DesignTokens.CardPadding` (18 dp) for new cards.
     */
    contentPadding: Dp? = null,
    content: @Composable BoxScope.() -> Unit,
) {
    val tokens = LocalGlassTokens.current
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    val resolvedShape = shape ?: geometry.cardShape()
    val interaction = remember { MutableInteractionSource() }
    val clickableEnabled = onClick != null && enabled

    val fill = when {
        tint != null -> tint.copy(alpha = if (tokens.isDark) 0.80f else 0.90f)
        strong -> tokens.surfaceStrong
        else -> tokens.surface
    }
    // Brushes are remembered: recreating gradient brushes on every
    // recomposition allocated per card per frame during scroll.
    // Halo border language: a solid design hairline.
    val borderBrush = remember(tokens.border) {
        Brush.linearGradient(
            colors = listOf(tokens.border, tokens.border),
            start = Offset(0f, 0f),
            end = Offset(0f, Float.POSITIVE_INFINITY),
        )
    }
    val glowRadiusPx = with(androidx.compose.ui.platform.LocalDensity.current) { 260.dp.toPx() }
    val glowBrush = remember(tokens.glow, glowRadiusPx) {
        Brush.radialGradient(
            colors = listOf(tokens.glow, Color.Transparent),
            center = Offset.Zero,
            radius = glowRadiusPx,
        )
    }

    Box(
        modifier = modifier
            .then(
                if (clickableEnabled) {
                    // Press scale + subtle tilt, graphicsLayer-only.
                    Modifier.pressTilt(interactionSource = interaction)
                } else {
                    Modifier
                },
            )
            .then(
                if (onClick != null && !enabled) {
                    Modifier.graphicsLayer { alpha = 0.55f }
                } else {
                    Modifier
                },
            )
            .then(
                // Static Halo shadow (soft/wide). Static
                // elevation only — never animated, so scroll
                // stays 60 fps.
                if (geometry.shadowElevation > 0.dp) {
                    Modifier.shadow(
                        elevation = geometry.shadowElevation,
                        shape = resolvedShape,
                        clip = false,
                        ambientColor = geometry.shadowColor,
                        spotColor = geometry.shadowColor,
                    )
                } else {
                    Modifier
                },
            )
            .clip(resolvedShape)
            .background(fill)
            .drawBehind { drawRect(brush = glowBrush) }
            .border(width = V2DesignTokens.BorderHairline, brush = borderBrush, shape = resolvedShape)
            .then(
                if (onClick != null) {
                    Modifier.clickable(
                        interactionSource = interaction,
                        // Bounded ripple clipped to the card shape:
                        // press-only draw cost, standard touch +
                        // focus feedback alongside the press tilt.
                        indication = ripple(),
                        enabled = enabled,
                        role = role,
                        onClick = onClick,
                    )
                } else {
                    Modifier
                },
            ),
    ) {
        if (contentPadding != null) {
            // Standard paddings follow the Halo spacing rhythm.
            // Custom values pass through untouched.
            val resolvedPadding = when (contentPadding) {
                V2DesignTokens.CardPadding -> geometry.cardPadding
                V2DesignTokens.CardPaddingCompact -> geometry.cardPaddingCompact
                V2DesignTokens.CardPaddingHero -> geometry.cardPadding + 2.dp
                else -> contentPadding
            }
            Box(modifier = Modifier.padding(resolvedPadding)) {
                content()
            }
        } else {
            content()
        }
    }
}

/**
 * Ambient backdrop every v2 screen sits on: brand background plus two soft
 * radial glows (teal top-start, cool blue bottom-end), drawn in a single
 * draw pass sized from the draw scope (v2.1.2: replaces two extra
 * full-screen layers + an onSizeChanged recomposition). Also provides
 * the [LocalEntranceGate] that bounds entrance animations to the
 * screen's first moments.
 *
 * Full-screen contract (v2.1.3): the background/glows bleed edge to
 * edge under the transparent system bars, while [content] is inset
 * by `safeDrawing ∪ ime` (status bar, navigation/gesture bar,
 * display cutout, keyboard). Screens therefore never render under
 * the status bar or gesture bar, lists receive exactly the remaining
 * height, and scrolled rows clip at the safe viewport edge instead
 * of sliding under the status icons. The insets are consumed here —
 * children must NOT add their own statusBarsPadding /
 * navigationBarsPadding (that would double-pad). Sticky bottom bars
 * placed inside the content sit above the gesture bar automatically.
 * Dialogs and bottom sheets live in their own windows and keep
 * their own inset handling.
 */
@Composable
fun GlassBackdrop(
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit,
) {
    val tokens = LocalGlassTokens.current
    val glow = tokens.glow
    // Halo page: the prototype's 155° blue gradient, drawn in
    // the same single drawWithCache pass.
    val pageGradient = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current.pageGradient

    // Entrance window: open after the longest stagger + one standard
    // duration, so every initially-visible item can finish entering;
    // items composed after that (scrolling) skip the entrance.
    val motionScale = rememberMotionScale()
    val entranceGate = remember { mutableStateOf(motionScale == 0f) }
    LaunchedEffect(motionScale) {
        if (motionScale != 0f && !entranceGate.value) {
            delay(
                motionDuration(
                    MotionTokens.StaggerBaseMs +
                        MotionTokens.StaggerMaxIndex * MotionTokens.StaggerStepMs +
                        MotionTokens.DurationStandard,
                    motionScale,
                ).toLong(),
            )
            entranceGate.value = true
        }
    }

    CompositionLocalProvider(LocalEntranceGate provides entranceGate) {
        Box(
            // drawWithCache: gradient brushes are built once per
            // size/color change, not re-allocated on every drawn
            // frame behind a scrolling list.
            modifier = modifier.drawWithCache {
                val radius = maxOf(size.width, size.height) * 0.75f
                val glowBrush = Brush.radialGradient(
                    colors = listOf(glow, Color.Transparent),
                    center = Offset.Zero,
                    radius = radius,
                )
                // 155° CSS gradient ≈ top-left light falling to the
                // bottom-right; offsets sized from the draw scope.
                val pageBrush = Brush.linearGradient(
                    colors = pageGradient,
                    start = Offset(x = size.width * 0.12f, y = 0f),
                    end = Offset(x = size.width * 0.88f, y = size.height),
                )
                onDrawBehind {
                    drawRect(brush = pageBrush)
                    drawRect(brush = glowBrush)
                }
            },
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(WindowInsets.safeDrawing)
                    .imePadding(),
            ) {
                content()
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF101715)
@Composable
private fun GlassCardPreview() {
    AmarV2Theme {
        GlassBackdrop {
            GlassCard(
                modifier = Modifier.padding(V2DesignTokens.ScreenPadding),
                onClick = {},
                contentPadding = V2DesignTokens.CardPaddingHero,
            ) {
                Text(
                    text = "Glass card — tap me",
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}
