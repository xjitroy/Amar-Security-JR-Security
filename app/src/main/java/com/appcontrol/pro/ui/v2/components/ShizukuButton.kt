package com.appcontrol.pro.ui.v2.components

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.StatusColors
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Small round Shizuku button for the dashboard top corner (v2.1.1:
 * Shizuku's only dashboard presence — Amar Security is fully usable
 * without it).
 *
 * Draws an original shield-with-S glyph (Canvas) — deliberately not the
 * Shizuku logo asset. A status dot communicates state at a glance:
 * green = connected, amber = permission needed, red/grey = not running or
 * not installed, pulsing = connecting. Tap opens the Shizuku status
 * sheet (status + one-line hint + the state-appropriate action).
 */
@Composable
fun ShizukuButton(
    status: ShizukuStatus,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalGlassTokens.current
    val (dotColor, descriptionRes) = when (status) {
        is ShizukuStatus.Connected ->
            StatusColors.Connected to R.string.v2_shizuku_desc_connected
        is ShizukuStatus.PermissionRequired ->
            StatusColors.NeedsAction to R.string.v2_shizuku_desc_authorize
        is ShizukuStatus.NotRunning ->
            StatusColors.Problem to R.string.v2_shizuku_desc_start
        is ShizukuStatus.NotInstalled ->
            StatusColors.Neutral to R.string.v2_shizuku_desc_download
        is ShizukuStatus.Connecting ->
            StatusColors.Connecting to R.string.v2_shizuku_desc_connecting
        is ShizukuStatus.Error ->
            StatusColors.Problem to R.string.v2_shizuku_desc_error
    }
    val description = stringResource(descriptionRes)
    val motionScale = rememberMotionScale()
    val animatedDotColor by animateColorAsState(
        targetValue = dotColor,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "shizukuDotColor",
    )
    val interaction = remember { MutableInteractionSource() }

    val connecting = status is ShizukuStatus.Connecting
    // Pulse state read only inside the dot's graphicsLayer (v2.1.2:
    // the var-pattern read it in composition, recomposing the button
    // on every pulse frame while connecting).
    val pulseState: androidx.compose.runtime.State<Float>? =
        if (connecting && motionScale != 0f) {
            val transition = rememberInfiniteTransition(label = "shizukuDot")
            transition.animateFloat(
                initialValue = 0.45f,
                targetValue = 1f,
                animationSpec = infiniteRepeatable(
                    animation = tween(
                        durationMillis = com.appcontrol.pro.ui.v2.theme.motionInfiniteDuration(MotionTokens.DurationDotPulse, motionScale),
                        easing = MotionTokens.StandardEasing,
                    ),
                    repeatMode = RepeatMode.Reverse,
                ),
                label = "dotPulse",
            )
        } else {
            null
        }

    // Halo header icon-button surface, so the corner button
    // sits in-theme beside the shield/settings buttons.
    val designTokens = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current
    val containerColor = designTokens.iconButtonBg
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    Box(
        modifier = modifier
            .size(V2DesignTokens.MinTouchTarget)
            .pressScale(scale = MotionTokens.PressScaleIcon, interactionSource = interaction)
            .clip(CircleShape)
            .then(
                // Halo double-ring medallion.
                Modifier
                    .background(containerColor)
                    .border(V2DesignTokens.BorderHairline, tokens.border, CircleShape)
                    .drawBehind {
                        drawCircle(
                            color = designTokens.accent.copy(alpha = 0.30f),
                            radius = size.minDimension / 2f - 5.dp.toPx(),
                            style = Stroke(width = 1.5.dp.toPx()),
                        )
                    },
            )
            .semantics {
                role = Role.Button
                contentDescription = description
            }
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        ShizukuGlyph(
            tint = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.size(26.dp),
        )
        // Status dot, bottom-end. Its ring matches the button's own
        // container (not the screen background) so the dot reads as
        // cut into the button wherever the button sits.
        Box(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 5.dp, bottom = 5.dp)
                .size(11.dp)
                .clip(CircleShape)
                .background(animatedDotColor)
                .graphicsLayer { alpha = if (connecting) (pulseState?.value ?: 1f) else 1f }
                .border(V2DesignTokens.DotRingWidth, containerColor, CircleShape),
        )
    }
}

/**
 * Wider status pill used inside the Shizuku banner / settings rows:
 * glyph + state text + action label.
 */
@Composable
fun ShizukuStatusPill(
    status: ShizukuStatus,
    onDownload: () -> Unit,
    onStart: () -> Unit,
    onAuthorize: () -> Unit,
    onManage: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalGlassTokens.current
    val (label, action) = when (status) {
        is ShizukuStatus.Connected -> stringResource(R.string.v2_shizuku_connected) to onManage
        is ShizukuStatus.PermissionRequired -> stringResource(R.string.v2_shizuku_authorize) to onAuthorize
        is ShizukuStatus.NotRunning -> stringResource(R.string.v2_shizuku_start) to onStart
        is ShizukuStatus.NotInstalled -> stringResource(R.string.v2_shizuku_download) to onDownload
        is ShizukuStatus.Connecting -> stringResource(R.string.v2_shizuku_connecting) to onManage
        is ShizukuStatus.Error -> stringResource(R.string.v2_shizuku_retry) to onStart
    }
    val motionScale = rememberMotionScale()
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = modifier
            .pressScale(interactionSource = interaction)
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape())
            .background(tokens.surface)
            .border(
                V2DesignTokens.BorderHairline,
                tokens.border,
                com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
            )
            .semantics { role = Role.Button }
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = action,
            )
            // 48 dp minimum touch target (was ~36 dp tall).
            .heightIn(min = V2DesignTokens.MinTouchTarget)
            .padding(horizontal = V2DesignTokens.SpaceLg, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ShizukuGlyph(
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(18.dp),
        )
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            softWrap = false,
        )
    }
}

/** Original shield + S glyph drawn with Canvas (no third-party logo asset). */
@Composable
fun ShizukuGlyph(
    tint: Color,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        // Shield outline.
        val shield = Path().apply {
            moveTo(w * 0.50f, h * 0.06f)
            lineTo(w * 0.86f, h * 0.18f)
            lineTo(w * 0.86f, h * 0.48f)
            cubicTo(w * 0.86f, h * 0.74f, w * 0.68f, h * 0.88f, w * 0.50f, h * 0.96f)
            cubicTo(w * 0.32f, h * 0.88f, w * 0.14f, h * 0.74f, w * 0.14f, h * 0.48f)
            lineTo(w * 0.14f, h * 0.18f)
            close()
        }
        drawPath(path = shield, color = tint, style = Stroke(width = w * 0.09f))
        // "S" curve inside.
        val sPath = Path().apply {
            moveTo(w * 0.62f, h * 0.36f)
            cubicTo(w * 0.56f, h * 0.28f, w * 0.38f, h * 0.30f, w * 0.38f, h * 0.42f)
            cubicTo(w * 0.38f, h * 0.52f, w * 0.62f, h * 0.50f, w * 0.62f, h * 0.60f)
            cubicTo(w * 0.62f, h * 0.72f, w * 0.42f, h * 0.74f, w * 0.37f, h * 0.65f)
        }
        drawPath(path = sPath, color = tint, style = Stroke(width = w * 0.10f))
        drawCircle(color = tint, radius = w * 0.045f, center = Offset(w * 0.50f, h * 0.50f))
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF101715)
@Composable
private fun ShizukuButtonPreview() {
    AmarV2Theme {
        Row(modifier = Modifier.padding(16.dp)) {
            ShizukuButton(
                status = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
                onClick = {},
            )
            Spacer(Modifier.width(12.dp))
            ShizukuButton(
                status = ShizukuStatus.PermissionRequired(apiVersion = 13),
                onClick = {},
            )
            Spacer(Modifier.width(12.dp))
            ShizukuStatusPill(
                status = ShizukuStatus.NotInstalled,
                onDownload = {}, onStart = {}, onAuthorize = {}, onManage = {},
            )
        }
    }
}
