package com.appcontrol.pro.ui.screens

import android.animation.ValueAnimator
import android.content.Context
import android.content.res.Resources
import android.graphics.BitmapFactory
import android.os.Build
import android.provider.Settings
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.theme.BrandDark
import com.appcontrol.pro.ui.v2.theme.BrandMint
import com.appcontrol.pro.ui.v2.theme.BrandOnDark
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlin.math.PI
import kotlin.math.roundToInt
import kotlin.math.sin

object SplashSpec {
    /** One master clock drives every phase; see [SplashOverlay]. */
    const val TOTAL_DURATION_MS = 1200L
    const val REDUCED_TOTAL_DURATION_MS = 700L
    const val SKIP_DURATION_MS = 160

    const val INITIAL_ROTATION_X = 5f
    const val INITIAL_ROTATION_Y = -4f
    const val SHINE_MAX_ALPHA = 0.16f

    /** Fixed layout size of the emblem; only graphicsLayer scale animates. */
    val EMBLEM_SIZE: Dp = 208.dp

    /**
     * Effective emblem size on the Android 12+ system splash: the icon is
     * shown at 240dp and the adaptive-icon safe zone (72dp of the 108dp
     * canvas) maps to 160dp. The intro starts at this scale so the handoff
     * has no size jump, then settles to [EMBLEM_SIZE].
     */
    const val SYSTEM_SPLASH_EMBLEM_DP = 160f

    /** Pre-API-31 there is no system icon to match; start near-final. */
    const val PRE_31_START_SCALE = 0.94f

    // Phase windows, as fractions of the master clock (normal motion).
    const val SCALE_END = 0.34f
    const val TILT_END = 0.55f
    const val SHINE_START = 0.20f
    const val SHINE_END = 0.60f
    const val TITLE_START = 0.28f
    const val TITLE_END = 0.58f
    const val SUBTITLE_START = 0.38f
    const val SUBTITLE_END = 0.66f
    const val EXIT_START = 0.84f

    // Phase windows for reduced motion (opacity only).
    const val REDUCED_EMBLEM_END = 0.30f
    const val REDUCED_TITLE_START = 0.15f
    const val REDUCED_TITLE_END = 0.45f
    const val REDUCED_EXIT_START = 0.70f

    const val TITLE_RISE_DP = 14f
    const val SUBTITLE_RISE_DP = 10f
}

private val EmphasizedDecelerate = CubicBezierEasing(0.05f, 0.7f, 0.1f, 1.0f)

fun isReducedMotionEnabled(context: Context): Boolean {
    val animatorScale = runCatching {
        Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE,
            1f,
        )
    }.getOrDefault(1f)
    val animatorsEnabled = runCatching { ValueAnimator.areAnimatorsEnabled() }.getOrDefault(true)
    return animatorScale <= 0f || !animatorsEnabled
}

/** Phase-local progress of [p] inside [start]..[end], clamped to 0..1. */
private fun phase(p: Float, start: Float, end: Float): Float =
    ((p - start) / (end - start)).coerceIn(0f, 1f)

private fun eased(p: Float, start: Float, end: Float, easing: Easing): Float =
    easing.transform(phase(p, start, end))

private fun lerp(from: Float, to: Float, t: Float): Float = from + (to - from) * t

/**
 * Decodes the 1254px master emblem once, pre-scaled to the exact display
 * pixel size, before the animation clock starts. Drawing a bitmap that is
 * already at display resolution avoids a decode hitch on the first frames
 * and per-frame downscale shimmer while the emblem rotates.
 */
private fun decodeEmblemAtDisplaySize(resources: Resources, targetPx: Int): ImageBitmap? {
    if (targetPx <= 0) return null
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeResource(resources, R.drawable.amar_security_emblem, bounds)
    if (bounds.outWidth <= 0) return null
    var sample = 1
    while (bounds.outWidth / (sample * 2) >= targetPx) sample *= 2
    val decoded = BitmapFactory.decodeResource(
        resources,
        R.drawable.amar_security_emblem,
        BitmapFactory.Options().apply { inSampleSize = sample },
    ) ?: return null
    val scaled = if (decoded.width == targetPx && decoded.height == targetPx) {
        decoded
    } else {
        android.graphics.Bitmap.createScaledBitmap(decoded, targetPx, targetPx, true)
            .also { if (it !== decoded) decoded.recycle() }
    }
    return scaled.asImageBitmap()
}

/**
 * Premium one-time opening intro, designed to feel continuous with the
 * Android 12+ system splash:
 *
 * - One master clock: a single [Animatable] progress (0 -> 1, linear) is
 *   the only animated value. Tilt, scale, shine, title rise and exit fade
 *   are all derived from it inside graphicsLayer/draw lambdas, so there is
 *   exactly one frame clock, no competing animators, and zero recomposition
 *   or re-layout per frame (all reads are deferred to layer/draw phase).
 * - Transform/alpha only: layout sizes and positions never change; the
 *   emblem keeps a fixed 208dp layout box and a fixed screen-centre
 *   position for the whole intro.
 * - Handoff continuity: on API 31+ the emblem starts at alpha 1 and at the
 *   system splash's effective 160dp (via scale), centred exactly where the
 *   system icon was, on the identical BrandDark background, then settles to
 *   208dp. On API 30 (no system icon) it fades in from a near-final scale.
 * - The emblem bitmap is pre-decoded at display size before the clock
 *   starts, so no decode or rescale happens mid-animation.
 * - Plays once, never loops; tapping skips straight to the exit fade so
 *   the intro never blocks interaction longer than needed. Reduced motion
 *   gets opacity-only phases (no tilt, shine, scale or rise).
 */
@Composable
fun SplashOverlay(
    onFinished: () -> Unit,
) {
    val context = LocalContext.current
    val density = LocalDensity.current
    val reducedMotion = remember(context) { isReducedMotionEnabled(context) }
    val hasSystemSplashIcon = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

    // Pre-decode before the first frame so the clock never waits on I/O.
    val emblemBitmap = remember(context, density) {
        val targetPx = with(density) { SplashSpec.EMBLEM_SIZE.roundToPx() }
        decodeEmblemAtDisplaySize(context.resources, targetPx)
    }

    // Seed survives configuration change, so a rotation mid-intro resumes
    // the same clock instead of replaying from zero.
    var savedProgress by rememberSaveable { mutableFloatStateOf(0f) }
    val progress = remember { Animatable(savedProgress) }
    var skipRequested by remember { mutableStateOf(false) }

    LaunchedEffect(progress) {
        snapshotFlow { progress.value }.collect { savedProgress = it }
    }

    LaunchedEffect(Unit) {
        val totalMs = if (reducedMotion) {
            SplashSpec.REDUCED_TOTAL_DURATION_MS
        } else {
            SplashSpec.TOTAL_DURATION_MS
        }
        val remainingMs = ((1f - progress.value) * totalMs).roundToInt().coerceAtLeast(0)
        launch {
            progress.animateTo(1f, tween(durationMillis = remainingMs, easing = LinearEasing))
        }
        snapshotFlow { progress.value }.first { it >= 1f }
        onFinished()
    }

    LaunchedEffect(skipRequested) {
        if (skipRequested) {
            progress.animateTo(
                1f,
                tween(durationMillis = SplashSpec.SKIP_DURATION_MS, easing = FastOutSlowInEasing),
            )
        }
    }

    val startScale = if (hasSystemSplashIcon) {
        SplashSpec.SYSTEM_SPLASH_EMBLEM_DP / SplashSpec.EMBLEM_SIZE.value
    } else {
        SplashSpec.PRE_31_START_SCALE
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .graphicsLayer {
                val p = progress.value
                alpha = if (reducedMotion) {
                    1f - eased(p, SplashSpec.REDUCED_EXIT_START, 1f, FastOutSlowInEasing)
                } else {
                    1f - eased(p, SplashSpec.EXIT_START, 1f, FastOutSlowInEasing)
                }
            }
            .background(BrandDark)
            .clickable(
                indication = null,
                interactionSource = remember { MutableInteractionSource() },
                onClick = { skipRequested = true },
            ),
    ) {
        // Emblem: fixed size, fixed screen-centre position for the whole
        // intro; only layer transforms animate.
        Box(
            modifier = Modifier
                .align(Alignment.Center)
                .size(SplashSpec.EMBLEM_SIZE)
                .graphicsLayer {
                    val p = progress.value
                    if (reducedMotion) {
                        alpha = eased(p, 0f, SplashSpec.REDUCED_EMBLEM_END, FastOutSlowInEasing)
                    } else {
                        val scaleT = eased(p, 0f, SplashSpec.SCALE_END, EmphasizedDecelerate)
                        val s = lerp(startScale, 1f, scaleT)
                        scaleX = s
                        scaleY = s
                        val tiltT = eased(p, 0f, SplashSpec.TILT_END, EmphasizedDecelerate)
                        rotationX = SplashSpec.INITIAL_ROTATION_X * (1f - tiltT)
                        rotationY = SplashSpec.INITIAL_ROTATION_Y * (1f - tiltT)
                        cameraDistance = 12f * density.density
                        alpha = if (hasSystemSplashIcon) {
                            1f
                        } else {
                            eased(p, 0f, 0.16f, EmphasizedDecelerate)
                        }
                    }
                    compositingStrategy = CompositingStrategy.Offscreen
                }
                .drawWithContent {
                    drawContent()
                    if (!reducedMotion) {
                        val t = phase(progress.value, SplashSpec.SHINE_START, SplashSpec.SHINE_END)
                        if (t > 0f && t < 1f) {
                            val w = size.width
                            val h = size.height
                            val sweep = FastOutSlowInEasing.transform(t)
                            val centerX = lerp(-0.25f, 1.25f, sweep) * w
                            val bandWidth = w * 0.34f
                            val bandAlpha = sin(PI * t).toFloat() * SplashSpec.SHINE_MAX_ALPHA
                            val brush = Brush.linearGradient(
                                colors = listOf(
                                    Color.Transparent,
                                    Color.White.copy(alpha = bandAlpha),
                                    Color.Transparent,
                                ),
                                start = Offset(centerX - bandWidth, 0f),
                                end = Offset(centerX + bandWidth, h),
                            )
                            drawRect(brush = brush, blendMode = BlendMode.SrcAtop)
                        }
                    }
                },
        ) {
            // Decorative for accessibility: the title texts below carry the
            // brand names, so TalkBack reads them once, in order.
            if (emblemBitmap != null) {
                Image(
                    bitmap = emblemBitmap,
                    contentDescription = null,
                    modifier = Modifier.fillMaxSize(),
                    contentScale = ContentScale.Fit,
                )
            } else {
                Image(
                    painter = painterResource(id = R.drawable.amar_security_emblem),
                    contentDescription = null,
                    modifier = Modifier.fillMaxSize(),
                    contentScale = ContentScale.Fit,
                )
            }
        }

        // Titles: statically positioned below the emblem (constant offset,
        // never re-measured); only layer alpha/translation animate.
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
                .align(Alignment.Center)
                .offset(y = SplashSpec.EMBLEM_SIZE / 2 + 20.dp),
        ) {
            Text(
                text = stringResource(R.string.app_name),
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
                color = BrandOnDark,
                modifier = Modifier.graphicsLayer {
                    val p = progress.value
                    if (reducedMotion) {
                        alpha = eased(
                            p,
                            SplashSpec.REDUCED_TITLE_START,
                            SplashSpec.REDUCED_TITLE_END,
                            FastOutSlowInEasing,
                        )
                    } else {
                        val t = eased(p, SplashSpec.TITLE_START, SplashSpec.TITLE_END, EmphasizedDecelerate)
                        alpha = t
                        translationY = (1f - t) * SplashSpec.TITLE_RISE_DP.dp.toPx()
                    }
                },
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.companion_brand),
                style = MaterialTheme.typography.labelLarge,
                color = BrandMint.copy(alpha = 0.88f),
                modifier = Modifier.graphicsLayer {
                    val p = progress.value
                    if (reducedMotion) {
                        alpha = eased(
                            p,
                            SplashSpec.REDUCED_TITLE_START,
                            SplashSpec.REDUCED_TITLE_END,
                            FastOutSlowInEasing,
                        )
                    } else {
                        val t = eased(
                            p,
                            SplashSpec.SUBTITLE_START,
                            SplashSpec.SUBTITLE_END,
                            EmphasizedDecelerate,
                        )
                        alpha = t
                        translationY = (1f - t) * SplashSpec.SUBTITLE_RISE_DP.dp.toPx()
                    }
                },
            )
        }
    }
}
