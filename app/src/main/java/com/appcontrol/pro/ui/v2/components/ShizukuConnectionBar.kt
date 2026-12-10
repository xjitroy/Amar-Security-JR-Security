package com.appcontrol.pro.ui.v2.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ConnectProgress
import com.appcontrol.pro.privileged.ConnectStage
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.StatusColors
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/** Fixed slot height for the connection bar (lists never jump). */
// Density fix (v2.1.4 §A.9): 52 dp still fits every state in
// the same fixed slot — the settled pill is 48 dp, the
// connecting/connected progress block is ~34 dp — so the
// no-layout-jump contract holds while the list gains 12 dp.
val ShizukuConnectionBarHeight: Dp = 52.dp

/**
 * Shared Shizuku connection bar (v2.1.4 Worker L, Jit's
 * suggestion): replaces the flickering "Connecting…" banner /
 * button with a smooth long progress bar + percentage inside a
 * FIXED-HEIGHT slot, on every Shizuku-supported screen
 * (Background Data, Notification Control, Background Apps,
 * Danger Mode entry, Shizuku sheet).
 *
 *  - Connecting: stage label + bar creeping from the real
 *    stage milestone toward its cap (binder 20→40, permission
 *    45→65, binding 70→90). The percent is monotonic inside an
 *    episode and never reaches 100 before the service is truly
 *    bound.
 *  - Connected: the bar completes to 100% and settles into the
 *    steady "Shizuku connected" line — same slot, no layout
 *    shift.
 *  - Settled non-connected: the honest one-line message + the
 *    state-appropriate action pill, centered in the same slot.
 *
 * Screens consume [status] from the one connection manager;
 * this component never binds or probes anything itself.
 */
@Composable
fun ShizukuConnectionBar(
    status: ShizukuStatus,
    onDownload: () -> Unit,
    onStart: () -> Unit,
    onAuthorize: () -> Unit,
    onManage: () -> Unit,
    modifier: Modifier = Modifier,
    height: Dp = ShizukuConnectionBarHeight,
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(height)
            .testTag("shizuku_progress"),
        contentAlignment = Alignment.Center,
    ) {
        when (status) {
            is ShizukuStatus.Connecting -> ConnectingContent(status)
            is ShizukuStatus.Connected -> ConnectedContent()
            else -> SettledContent(
                status = status,
                onDownload = onDownload,
                onStart = onStart,
                onAuthorize = onAuthorize,
                onManage = onManage,
            )
        }
    }
}

@Composable
private fun ConnectingContent(status: ShizukuStatus.Connecting) {
    val percent = rememberConnectingPercent(status)
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            ShizukuGlyph(
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(V2DesignTokens.IconInline),
            )
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
            Text(
                text = stringResource(
                    when (status.stage) {
                        ConnectStage.BINDER -> R.string.v214l_stage_binder
                        ConnectStage.PERMISSION -> R.string.v214l_stage_permission
                        ConnectStage.BINDING -> R.string.v214l_stage_binding
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
            PercentText(percent)
        }
        Spacer(Modifier.height(6.dp))
        LinearProgressIndicator(
            progress = { percent / 100f },
            color = StatusColors.Connecting,
            trackColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.18f),
            modifier = Modifier
                .fillMaxWidth()
                .height(8.dp)
                .clip(RoundedCornerShape(50)),
        )
    }
}

@Composable
private fun ConnectedContent() {
    val motionScale = rememberMotionScale()
    // Complete from the binding cap (90%) to 100%: the bar
    // finishes the connecting motion instead of restarting
    // from 0. Reduced motion starts already complete.
    val animated = remember {
        Animatable(
            if (motionScale == 0f) {
                ConnectProgress.CONNECTED_PERCENT.toFloat()
            } else {
                ConnectProgress.cap(ConnectStage.BINDING).toFloat()
            },
        )
    }
    LaunchedEffect(Unit) {
        animated.animateTo(
            targetValue = ConnectProgress.CONNECTED_PERCENT.toFloat(),
            animationSpec = tween(
                durationMillis = motionDuration(
                    MotionTokens.DurationStandard, motionScale,
                ),
                easing = MotionTokens.StandardEasing,
            ),
        )
    }
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Rounded.CheckCircle,
                contentDescription = null,
                tint = StatusColors.Connected,
                modifier = Modifier.size(V2DesignTokens.IconInline),
            )
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
            Text(
                text = stringResource(R.string.v214l_connected_line),
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
            PercentText(animated.value.toInt())
        }
        Spacer(Modifier.height(6.dp))
        LinearProgressIndicator(
            progress = { animated.value / 100f },
            color = StatusColors.Connected,
            trackColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.18f),
            modifier = Modifier
                .fillMaxWidth()
                .height(8.dp)
                .clip(RoundedCornerShape(50)),
        )
    }
}

@Composable
private fun SettledContent(
    status: ShizukuStatus,
    onDownload: () -> Unit,
    onStart: () -> Unit,
    onAuthorize: () -> Unit,
    onManage: () -> Unit,
) {
    val message = when (status) {
        is ShizukuStatus.NotInstalled -> stringResource(R.string.v2_banner_not_installed)
        is ShizukuStatus.NotRunning -> stringResource(R.string.v2_banner_not_running)
        is ShizukuStatus.PermissionRequired -> stringResource(R.string.v2_banner_permission)
        is ShizukuStatus.Error -> stringResource(R.string.v2_banner_error, status.message)
        // Connecting/Connected never reach here.
        else -> ""
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.Info,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(V2DesignTokens.IconInline),
        )
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        Text(
            text = message,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        ShizukuStatusPill(
            status = status,
            onDownload = onDownload,
            onStart = onStart,
            onAuthorize = onAuthorize,
            onManage = onManage,
        )
    }
}

/** Fixed-width percent readout (tabular width: digits never jitter). */
@Composable
private fun PercentText(percent: Int) {
    Text(
        text = stringResource(R.string.v214l_percent_fmt, percent),
        style = MaterialTheme.typography.bodySmall,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.onSurface,
        textAlign = TextAlign.End,
        maxLines = 1,
        modifier = Modifier.width(44.dp),
    )
}

/**
 * Displayed connecting percent: animates from the stage
 * milestone toward the stage cap over a few seconds (smooth
 * creep while the real stage waits), monotonic within the
 * episode, capped below 100. A new episode (status re-enters
 * Connecting after a settled state) restarts from its own
 * milestone; retries inside an episode never move it backward
 * because the machine holds the peak milestone and caps only
 * rise. Reduced motion (scale 0) snaps to the cap.
 */
@Composable
private fun rememberConnectingPercent(status: ShizukuStatus.Connecting): Int {
    val motionScale = rememberMotionScale()
    val cap = ConnectProgress.cap(status.stage).toFloat()
    val milestone = status.percent.toFloat()
    // Start at the real milestone (never a 0% flash), then creep.
    val animated = remember { Animatable(milestone) }
    var episodeStage by remember { mutableStateOf<ConnectStage?>(null) }
    LaunchedEffect(status.stage, status.attempt) {
        val newEpisode = episodeStage == null
        episodeStage = status.stage
        if (!newEpisode && animated.value < milestone) {
            // Stage advanced: catch up to its milestone at once,
            // then creep toward the cap while the stage waits.
            animated.snapTo(milestone)
        }
        animated.animateTo(
            targetValue = cap,
            animationSpec = tween(
                durationMillis = motionDuration(CREEP_DURATION_MS, motionScale),
                easing = MotionTokens.StandardEasing,
            ),
        )
    }
    return animated.value.toInt().coerceIn(0, 99)
}

private const val CREEP_DURATION_MS: Int = 4_000
