package com.appcontrol.pro.ui.v2.theme

import android.provider.Settings
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.PressInteraction
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.changedToDown
import androidx.compose.ui.input.pointer.changedToUp
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import kotlin.math.roundToInt

/**
 * Amar Security v2 motion system (7 Dec 2026 premium-motion pass).
 *
 * One token set drives every animation in the v2 UI so press feedback,
 * entrances, screen transitions and state morphs feel like one product:
 * springy-but-controlled presses, fast fades for micro-interactions,
 * standard 300 ms state changes and slower 500 ms hero moves.
 *
 * Reduced motion: the system animator duration scale
 * ([Settings.Global.ANIMATOR_DURATION_SCALE]) is read once by
 * [AmarV2Theme] and provided through [LocalMotionScale]. A scale of 0
 * (animations off in system settings) collapses every duration to an
 * instant [snap] and disables all infinite animations; any other scale
 * multiplies durations. Every animation in v2 consults
 * [rememberMotionScale] / [motionDuration] / [motionTween] /
 * [motionSpring] — nothing hard-codes a raw duration any more.
 *
 * Performance rule: animations only touch [graphicsLayer] transforms,
 * alpha and draw-phase state — never layout sizes inside lists — so the
 * whole system stays at 60 fps on mid-range hardware.
 */
object MotionTokens {
    /** Micro-interactions: press release, chip crossfades. */
    const val DurationFast = 150

    /** Default state changes: selection morphs, label crossfades. */
    const val DurationStandard = 300

    /** Hero moves: score sweep, screen transitions, radial entry. */
    const val DurationSlow = 500

    /** Score ring sweep + count-up (hero, deliberately unhurried). */
    const val DurationScoreSweep = 1250

    /** Gentle "breathing" pulse for CRITICAL severity chips. */
    const val DurationCriticalPulse = 1600

    /** Rotating shimmer arc while scanning. */
    const val DurationScanShimmer = 1400

    /** Alpha/scale breathing while scanning or applying. */
    const val DurationScanPulse = 900

    /** Selected-satellite glow breathing (DNS picker). */
    const val DurationGlowPulse = 1500

    /** Connecting status-dot pulse (Shizuku button). */
    const val DurationDotPulse = 700

    /** Entrance stagger: first item delay, per-item step, and the cap
     *  so long lists never queue seconds of delay. */
    const val StaggerBaseMs = 40
    const val StaggerStepMs = 55
    const val StaggerMaxIndex = 8

    /** Press feedback spring — snappy with a hint of overshoot. */
    val PressSpring: SpringSpec<Float> = spring(
        dampingRatio = 0.62f,
        stiffness = 540f,
    )

    /** Gentle spring for entrances, tilts and layout-adjacent moves. */
    val GentleSpring: SpringSpec<Float> = spring(
        dampingRatio = Spring.DampingRatioNoBouncy,
        stiffness = Spring.StiffnessMediumLow,
    )

    /** Bouncy spring for selection pops and satellite entry. */
    val BouncySpring: SpringSpec<Float> = spring(
        dampingRatio = Spring.DampingRatioMediumBouncy,
        stiffness = Spring.StiffnessMediumLow,
    )

    /** Emphasized easing (Material 3 emphasized curve). */
    val EmphasizedEasing: Easing = CubicBezierEasing(0.2f, 0f, 0f, 1f)

    /** Standard easing for fades and crossfades. */
    val StandardEasing: Easing = FastOutSlowInEasing

    /** Press scale for ordinary buttons / rows. */
    const val PressScale = 0.97f

    /** Stronger press scale for the Smart Scan pill and round buttons. */
    const val PressScaleStrong = 0.96f

    /** Press scale for cards (large surfaces move less). */
    const val PressScaleCard = 0.985f

    /** Press scale for icon buttons and small round controls
     *  (back button, Shizuku button, radio circles, checkboxes). */
    const val PressScaleIcon = 0.90f

    /** Maximum card tilt in degrees while pressed. */
    const val CardTiltDegrees = 2.2f
}

/** System animator scale provided by [AmarV2Theme]; null = not provided. */
val LocalMotionScale = compositionLocalOf<Float?> { null }

/** Reads the system animator duration scale (1f when unavailable). */
fun readAnimatorDurationScale(context: android.content.Context): Float =
    runCatching {
        Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE,
            1f,
        )
    }.getOrDefault(1f)

/**
 * The current motion scale: 0f means the user turned animations off
 * system-wide, 1f is normal, other values speed up / slow down.
 * Read once per theme composition (remembered), never polled.
 */
@Composable
fun rememberMotionScale(): Float {
    LocalMotionScale.current?.let { return it }
    val context = LocalContext.current
    return remember(context) { readAnimatorDurationScale(context) }
}

/** True when the user disabled animations system-wide. */
@Composable
fun rememberReducedMotion(): Boolean = rememberMotionScale() == 0f

/** Scales [baseMs] by the system animator scale; 0 scale → 0 (instant). */
fun motionDuration(baseMs: Int, scale: Float): Int =
    if (scale == 0f) 0 else (baseMs * scale).roundToInt().coerceAtLeast(1)

/** Composable overload consulting the provided motion scale. */
@Composable
fun motionDuration(baseMs: Int): Int = motionDuration(baseMs, rememberMotionScale())

/**
 * Duration for INFINITE-repeat animations only. A 0ms infinite repeat
 * never idles (LOOP-9 frame storm), so this never returns 0: at scale
 * 0 it falls back to the unscaled [baseMs]. Callers must still gate
 * construction of the infinite transition on `motionScale != 0f`
 * (static value under reduced motion) — this helper is the
 * belt-and-braces guard so a missed gate degrades to a normal-rate
 * pulse instead of a 0ms storm. Finite animations keep using
 * [motionDuration] / [motionTween], where 0 means instant.
 */
fun motionInfiniteDuration(baseMs: Int, scale: Float): Int =
    if (scale == 0f) baseMs.coerceAtLeast(1)
    else (baseMs * scale).roundToInt().coerceAtLeast(1)

/**
 * A tween honoring reduced motion: instant [snap] at scale 0, otherwise
 * [baseMs] multiplied by the system scale.
 */
fun <T> motionTween(
    baseMs: Int,
    scale: Float,
    easing: Easing = MotionTokens.StandardEasing,
): FiniteAnimationSpec<T> =
    if (scale == 0f) snap() else tween(durationMillis = motionDuration(baseMs, scale), easing = easing)

/** A spring honoring reduced motion: instant [snap] at scale 0. */
fun <T> motionSpring(spec: SpringSpec<T>, scale: Float): FiniteAnimationSpec<T> =
    if (scale == 0f) snap() else spec

/** Press spring honoring reduced motion. */
fun pressSpec(scale: Float): FiniteAnimationSpec<Float> =
    motionSpring(MotionTokens.PressSpring, scale)

/** Gentle spring typed for slide (IntOffset) animations. */
fun motionSpringOffset(scale: Float): FiniteAnimationSpec<androidx.compose.ui.unit.IntOffset> =
    motionSpring(
        androidx.compose.animation.core.spring(
            dampingRatio = MotionTokens.GentleSpring.dampingRatio,
            stiffness = MotionTokens.GentleSpring.stiffness,
        ),
        scale,
    )

/** Gentle spring typed for expand/shrink (IntSize) animations. */
fun motionSpringSize(scale: Float): FiniteAnimationSpec<androidx.compose.ui.unit.IntSize> =
    motionSpring(
        androidx.compose.animation.core.spring(
            dampingRatio = MotionTokens.GentleSpring.dampingRatio,
            stiffness = MotionTokens.GentleSpring.stiffness,
        ),
        scale,
    )

// ---------------------------------------------------------------------------
// Press feedback
// ---------------------------------------------------------------------------

/**
 * Premium press feedback for every interactive element: spring scale-down
 * while pressed plus a light haptic tick on press-down.
 *
 * Pass the same [interactionSource] the underlying Button / clickable /
 * chip uses so the scale tracks the real press state. When no source is
 * passed, one is created and fed by a non-consuming Initial-pass pointer
 * observer, so the modifier also works drop-in on any element.
 *
 * The scale is applied through [graphicsLayer] only — no relayout, no
 * ripple changes, 60 fps safe.
 */
@Composable
fun Modifier.pressScale(
    scale: Float = MotionTokens.PressScale,
    haptic: Boolean = true,
    interactionSource: MutableInteractionSource? = null,
): Modifier {
    val ownSource = remember { MutableInteractionSource() }
    val source = interactionSource ?: ownSource
    val pressed by source.collectIsPressedAsState()
    val motionScale = rememberMotionScale()
    val haptics = LocalHapticFeedback.current

    LaunchedEffect(pressed) {
        if (pressed && haptic) {
            haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        }
    }

    // Reduced motion: no transform at all, matching pressTilt (a
    // snapped scale is still a transform); the haptic tick remains.
    val animatedScale by animateFloatAsState(
        targetValue = if (pressed && motionScale != 0f) scale else 1f,
        animationSpec = pressSpec(motionScale),
        label = "pressScale",
    )

    var result: Modifier = this.graphicsLayer {
        scaleX = animatedScale
        scaleY = animatedScale
    }
    if (interactionSource == null) {
        result = result.observePresses(source)
    }
    return result
}

/**
 * Card press micro-interaction: spring scale plus a subtle 3D tilt
 * (rotationX up to [MotionTokens.CardTiltDegrees], derived from the
 * same animated scale inside the layer lambda) — all in
 * [graphicsLayer], so scrolling lists never relayout.
 *
 * v2.1.2: one animation instead of three, and no per-card pointer
 * observers or size tracking. The previous press-point tilt ran two
 * extra springs plus an Initial-pass pointerInput and an
 * onSizeChanged state on every clickable card in every list, which
 * taxed exactly the frames scrolling needs.
 */
@Composable
fun Modifier.pressTilt(
    scale: Float = MotionTokens.PressScaleCard,
    haptic: Boolean = true,
    interactionSource: MutableInteractionSource? = null,
): Modifier {
    val ownSource = remember { MutableInteractionSource() }
    val source = interactionSource ?: ownSource
    val pressed by source.collectIsPressedAsState()
    val motionScale = rememberMotionScale()
    val haptics = LocalHapticFeedback.current

    LaunchedEffect(pressed) {
        if (pressed && haptic) {
            haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        }
    }

    // Reduced motion: no tilt and no scale at all (a snapped transform
    // is still a transform); the haptic tick remains as press feedback.
    val tiltEnabled = motionScale != 0f
    val animatedScale by animateFloatAsState(
        targetValue = if (pressed && tiltEnabled) scale else 1f,
        animationSpec = pressSpec(motionScale),
        label = "cardPressScale",
    )
    var result: Modifier = this.graphicsLayer {
        scaleX = animatedScale
        scaleY = animatedScale
        // Tilt follows the press depth: full press = full tilt.
        val depth = if (scale < 1f) {
            ((1f - animatedScale) / (1f - scale)).coerceIn(0f, 1f)
        } else {
            0f
        }
        rotationX = depth * MotionTokens.CardTiltDegrees * 0.6f
        cameraDistance = 14f * density
        transformOrigin = TransformOrigin.Center
    }
    if (interactionSource == null) {
        result = result.observePresses(source)
    }
    return result
}

/**
 * Non-consuming Initial-pass observer: feeds [PressInteraction]s into
 * [source] so [collectIsPressedAsState] tracks presses even when the
 * element's own clickable owns the gesture. Never consumes events.
 *
 * A press is cancelled once the pointer moves past touch slop, so
 * starting a scroll over a press-scaled element does not shrink it
 * mid-gesture (v2.1.2: the uncancelled press made rows visibly
 * twitch at scroll start).
 */
private fun Modifier.observePresses(
    source: MutableInteractionSource,
): Modifier = this.pointerInput(source) {
    var activePress: PressInteraction.Press? = null
    var downPosition = androidx.compose.ui.geometry.Offset.Zero
    awaitPointerEventScope {
        while (true) {
            val event = awaitPointerEvent(PointerEventPass.Initial)
            for (change in event.changes) {
                if (change.changedToDown() && activePress == null) {
                    val press = PressInteraction.Press(change.position)
                    activePress = press
                    downPosition = change.position
                    source.tryEmit(press)
                } else if (activePress != null && change.pressed) {
                    val moved = (change.position - downPosition).getDistance()
                    if (moved > viewConfiguration.touchSlop) {
                        activePress?.let { source.tryEmit(PressInteraction.Cancel(it)) }
                        activePress = null
                    }
                } else if (change.changedToUp() || !change.pressed) {
                    activePress?.let { source.tryEmit(PressInteraction.Release(it)) }
                    activePress = null
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Screen transitions (MainActivity route switch)
// ---------------------------------------------------------------------------

/**
 * Fade-through screen enter: fade + scale 0.98→1 + directional slide.
 * Forward navigation (dashboard → feature) slides in from the end edge;
 * back navigation reverses. Reduced motion collapses to instant.
 */
fun screenEnterTransition(forward: Boolean, scale: Float): EnterTransition {
    if (scale == 0f) return fadeIn(snap())
    val duration = motionDuration(MotionTokens.DurationStandard, scale)
    val direction = if (forward) 1 else -1
    return fadeIn(tween(duration, easing = MotionTokens.EmphasizedEasing)) +
        scaleIn(
            animationSpec = tween(duration, easing = MotionTokens.EmphasizedEasing),
            initialScale = 0.98f,
            transformOrigin = TransformOrigin.Center,
        ) +
        slideInHorizontally(
            animationSpec = tween(duration, easing = MotionTokens.EmphasizedEasing),
            initialOffsetX = { fullWidth -> direction * fullWidth / 14 },
        )
}

/** Matching exit for [screenEnterTransition] (slides opposite, fades). */
fun screenExitTransition(forward: Boolean, scale: Float): ExitTransition {
    if (scale == 0f) return fadeOut(snap())
    val duration = motionDuration(MotionTokens.DurationFast, scale)
    val direction = if (forward) 1 else -1
    return fadeOut(tween(duration, easing = MotionTokens.StandardEasing)) +
        scaleOut(
            animationSpec = tween(duration, easing = MotionTokens.StandardEasing),
            targetScale = 0.99f,
            transformOrigin = TransformOrigin.Center,
        ) +
        slideOutHorizontally(
            animationSpec = tween(duration, easing = MotionTokens.StandardEasing),
            targetOffsetX = { fullWidth -> -direction * fullWidth / 20 },
        )
}
