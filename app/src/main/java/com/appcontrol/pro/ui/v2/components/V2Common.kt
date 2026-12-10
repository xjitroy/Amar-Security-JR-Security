package com.appcontrol.pro.ui.v2.components

import android.graphics.Bitmap
import android.util.LruCache
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.NotificationsOff
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.rounded.BatteryFull
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.state.Severity
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionDuration
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionSpringOffset
import com.appcontrol.pro.ui.v2.theme.motionSpringSize
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

// ---------------------------------------------------------------------------
// App icon (async PackageManager load with a small process cache)
// ---------------------------------------------------------------------------

private object AppIconCache {
    private val cache = LruCache<String, Bitmap>(96)
    fun get(pkg: String): Bitmap? = cache.get(pkg)
    fun put(pkg: String, bitmap: Bitmap) {
        cache.put(pkg, bitmap)
    }
}

@Composable
fun AppIcon(
    packageName: String,
    appName: String,
    modifier: Modifier = Modifier,
    size: Dp = V2DesignTokens.AppIconSize,
) {
    val context = LocalContext.current
    val bitmap by produceState<Bitmap?>(initialValue = AppIconCache.get(packageName), packageName) {
        if (value == null) {
            value = withContext(Dispatchers.IO) {
                runCatching {
                    val drawable = context.packageManager.getApplicationIcon(packageName)
                    drawable.toBitmap(width = 128, height = 128)
                }.getOrNull()?.also { AppIconCache.put(packageName, it) }
            }
        }
    }

    val current = bitmap
    if (current != null) {
        // v2.1.2: no per-icon fade animation (dozens of concurrent
        // alpha animations while scrolling a long app list taxed the
        // frame budget) and the ImageBitmap wrapper is remembered
        // instead of recreated on every recomposition.
        val imageBitmap = remember(current) { current.asImageBitmap() }
        Image(
            bitmap = imageBitmap,
            contentDescription = null,
            contentScale = ContentScale.Fit,
            modifier = modifier
                .size(size)
                .clip(RoundedCornerShape(size * com.appcontrol.pro.ui.v2.theme.innerGeometry().appIconCornerRatio)),
        )
    } else {
        // Letter avatar fallback (also the loading placeholder).
        Box(
            modifier = modifier
                .size(size)
                .clip(RoundedCornerShape(size * com.appcontrol.pro.ui.v2.theme.innerGeometry().appIconCornerRatio))
                .background(MaterialTheme.colorScheme.surfaceVariant),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = appName.trim().firstOrNull()?.uppercase() ?: "?",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Chips & headers
// ---------------------------------------------------------------------------

@Composable
fun SeverityChip(severity: Severity, modifier: Modifier = Modifier) {
    val isDark = LocalGlassTokens.current.isDark
    // Text uses the AA-safe variant (vivid hues fail on light glass);
    // the wash + border keep the vivid hue so severity still pops.
    val (label, targetTextColor, vividColor) = when (severity) {
        Severity.CRITICAL -> Triple(
            stringResource(R.string.v2_severity_critical),
            ScoreColors.criticalText(isDark), ScoreColors.Critical,
        )
        Severity.HIGH -> Triple(
            stringResource(R.string.v2_severity_high),
            ScoreColors.highText(isDark), ScoreColors.High,
        )
        Severity.MEDIUM -> Triple(
            stringResource(R.string.v2_severity_medium),
            ScoreColors.warningText(isDark), ScoreColors.Warning,
        )
        Severity.LOW -> Triple(
            stringResource(R.string.v2_severity_low),
            ScoreColors.goodText(isDark), ScoreColors.Good,
        )
    }
    val motionScale = rememberMotionScale()
    val color by animateColorAsState(
        targetValue = targetTextColor,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "severityColor",
    )
    // CRITICAL chips breathe gently (wash/border alpha 0.92↔1;
    // the label text itself never dims — checker r4 §A) so the
    // worst findings catch the eye; disabled under reduced
    // motion. The pulse state is read inside the graphicsLayer
    // lambda only (v2.1.2: the previous var-pattern read it in
    // composition, recomposing the chip on every pulse frame).
    // Loop 9 production fix: the pulse is FINITE (4 breaths,
    // then it settles at full alpha). An unbounded infinite
    // transition kept every dashboard render with a CRITICAL
    // card permanently non-idle — continuous rendering on
    // device (battery) and a render harness that never idles.
    val pulseAnim = remember {
        androidx.compose.animation.core.Animatable(1f)
    }
    if (severity == Severity.CRITICAL && motionScale != 0f) {
        LaunchedEffect(severity, motionScale) {
            val half = motionDuration(
                MotionTokens.DurationCriticalPulse, motionScale,
            )
            repeat(4) {
                pulseAnim.animateTo(
                    0.92f,
                    tween(half, easing = MotionTokens.StandardEasing),
                )
                pulseAnim.animateTo(
                    1f,
                    tween(half, easing = MotionTokens.StandardEasing),
                )
            }
        }
    }
    val pulseState: androidx.compose.runtime.State<Float> = pulseAnim.asState()
    // Halo tag language: tint pill. Text always uses the
    // AA-safe hue; the wash carries the vivid hue.
    // Audit B9 (v2.1.4): severity differs by icon + label +
    // border weight, never by tint alone.
    val severityIcon = when (severity) {
        Severity.CRITICAL, Severity.HIGH -> Icons.Rounded.WarningAmber
        Severity.MEDIUM -> Icons.Rounded.Info
        Severity.LOW -> Icons.Rounded.CheckCircle
    }
    val strongSeverity = severity == Severity.CRITICAL ||
        severity == Severity.HIGH
    Box(modifier = modifier) {
        // Pulse fix (checker r4 §A): the CRITICAL breath pulses
        // ONLY this wash/border layer. The icon + label render
        // above it at alpha 1.0, so the text contrast never
        // dips below its steady-state AA pair (the whole-chip
        // graphicsLayer pulse dropped it to 4.19–4.50:1 at the
        // trough). The pulse state is still read only inside
        // the graphicsLayer lambda, so no per-frame recomposition.
        Box(
            modifier = Modifier
                .matchParentSize()
                .graphicsLayer { alpha = pulseState?.value ?: 1f }
                .clip(RoundedCornerShape(50))
                .background(vividColor.copy(alpha = if (strongSeverity) 0.18f else 0.13f))
                .then(
                    if (strongSeverity) {
                        Modifier.border(
                            if (strongSeverity) {
                                V2DesignTokens.BorderEmphasis
                            } else {
                                V2DesignTokens.BorderHairline
                            },
                            vividColor.copy(alpha = if (strongSeverity) 0.6f else 0.35f),
                            RoundedCornerShape(50),
                        )
                    } else {
                        Modifier
                    },
                ),
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        ) {
            Icon(
                severityIcon,
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(14.dp),
            )
            Spacer(Modifier.width(4.dp))
            Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = color,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
fun StateChip(label: String, active: Boolean, modifier: Modifier = Modifier) {
    val motionScale = rememberMotionScale()
    val color by animateColorAsState(
        targetValue = if (active) {
            MaterialTheme.colorScheme.primary
        } else {
            MaterialTheme.colorScheme.onSurfaceVariant
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "stateChipColor",
    )
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        // Single-line always (v2.1.2 chip-wrap fix): a squeezed chip
        // must ellipsize as a whole, never wrap letter-by-letter.
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = color,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * "Show system apps" toggle (v2.1.4 A5/B-1): shared by every
 * control list so the state is unmistakable everywhere —
 * explicit On/Off word plus the hidden/shown system-component
 * count, whole row toggleable as a switch.
 */
@Composable
fun SystemAppsToggleRow(
    showSystemApps: Boolean,
    systemComponentCount: Int,
    onShowSystemChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val interaction = remember { MutableInteractionSource() }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(
                horizontal = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                // Density fix (v2.1.4 §A.9): the 48 dp touch
                // height already gives the row its rhythm; the
                // extra vertical padding only pushed the list
                // down. 2 dp keeps a hairline of breathing room.
                vertical = 2.dp,
            )
            .heightIn(min = V2DesignTokens.MinTouchTarget)
            .pressScale(interactionSource = interaction)
            .toggleable(
                value = showSystemApps,
                interactionSource = interaction,
                indication = null,
                role = Role.Switch,
                onValueChange = onShowSystemChange,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = stringResource(R.string.v2_battery_show_system),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = if (showSystemApps) {
                    androidx.compose.ui.res.pluralStringResource(
                        R.plurals.v214_system_shown_count,
                        systemComponentCount,
                        systemComponentCount,
                    )
                } else {
                    androidx.compose.ui.res.pluralStringResource(
                        R.plurals.v214_system_hidden_count,
                        systemComponentCount,
                        systemComponentCount,
                    )
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        Text(
            text = stringResource(
                if (showSystemApps) R.string.v214_state_on else R.string.v214_state_off,
            ),
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold,
            color = if (showSystemApps) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
        )
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        androidx.compose.material3.Switch(
            checked = showSystemApps,
            onCheckedChange = null,
        )
    }
}

/**
 * Battery-percent badge (v2.1.4): one shared tiny chip for
 * every control section — total % of a full charge with its
 * background/foreground split and the averaging window, e.g.
 * "3.2% · BG 1.1% · FG 2.1% · 7d". Estimated figures (no
 * batterystats) carry a leading "≈" and are never presented
 * as exact. Same pill/dot language as [StateChip] so all
 * themes render it consistently; single-line, ellipsizes as
 * a whole under squeeze.
 */
@Composable
fun BatteryPercentBadge(
    bgPercent: Double,
    fgPercent: Double,
    estimated: Boolean,
    windowDays: Int,
    modifier: Modifier = Modifier,
) {
    val color = MaterialTheme.colorScheme.primary
    val total = bgPercent + fgPercent
    val approx = if (estimated) "≈ " else ""
    val label = approx + androidx.compose.ui.res.stringResource(
        com.appcontrol.pro.R.string.v214_battery_badge_fmt,
        com.appcontrol.pro.v2.data.formatPercentFigure(total),
        com.appcontrol.pro.v2.data.formatPercentFigure(bgPercent),
        com.appcontrol.pro.v2.data.formatPercentFigure(fgPercent),
        windowDays,
    )
    val description = androidx.compose.ui.res.stringResource(
        if (estimated) {
            com.appcontrol.pro.R.string.v214_battery_badge_desc_estimated
        } else {
            com.appcontrol.pro.R.string.v214_battery_badge_desc
        },
        com.appcontrol.pro.v2.data.formatPercentFigure(total),
        com.appcontrol.pro.v2.data.formatPercentFigure(bgPercent),
        com.appcontrol.pro.v2.data.formatPercentFigure(fgPercent),
        windowDays,
    )
    val content: @Composable () -> Unit = {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.semantics { contentDescription = description },
        ) {
            Icon(
                imageVector = androidx.compose.material.icons.Icons.Rounded.BatteryFull,
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(12.dp),
            )
            Spacer(Modifier.width(3.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = color,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
    Box(
        modifier = modifier
            .testTag("battery_percent_badge")
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            // Truly compact (v2.1.4 density fix): labelSmall line
            // (16 dp, 20.8 at font 1.3) + 2 dp×2 padding stays
            // ≤ 30 dp at every font scale; single line always.
            .padding(horizontal = 7.dp, vertical = 2.dp),
    ) {
        content()
    }
}

/**
 * Section title rhythm: titleMedium bold, optional bodySmall subtitle
 * under it, optional trailing [action] (e.g. a "See all" text button).
 */
@Composable
fun SectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    action: (@Composable () -> Unit)? = null,
) {
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    val designTokens = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = V2DesignTokens.SpaceXs),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // Halo header accent: concentric-ring mark. Graphic
        // only (≥ 3:1 accent on the page background); text is
        // unchanged.
        Canvas(modifier = Modifier.size(18.dp)) {
            val r = size.minDimension / 2f
            drawCircle(
                color = designTokens.accent.copy(alpha = 0.35f),
                radius = r - 1.dp.toPx(),
                style = androidx.compose.ui.graphics.drawscope.Stroke(
                    width = 1.5.dp.toPx(),
                ),
            )
            drawCircle(
                color = designTokens.accent,
                radius = r * 0.45f,
                style = androidx.compose.ui.graphics.drawscope.Stroke(
                    width = 1.5.dp.toPx(),
                ),
            )
        }
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (action != null) {
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
            action()
        }
    }
}

/**
 * The one v2 divider: hairline in outlineVariant at half strength.
 * Use instead of hand-tuned HorizontalDivider copies.
 */
@Composable
fun V2Divider(modifier: Modifier = Modifier) {
    val designTokens = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current
    HorizontalDivider(
        modifier = modifier,
        thickness = V2DesignTokens.BorderHairline,
        color = designTokens.line,
    )
}

// ---------------------------------------------------------------------------
// Top bar (sub-screens)
// ---------------------------------------------------------------------------

/**
 * Fixed screen header: round glass back button + title/subtitle +
 * trailing actions. Place it OUTSIDE the scrolling list (directly,
 * or via [V2ScreenScaffold]) so it never scrolls away and content
 * never slides under the status bar — [GlassBackdrop] already
 * insets it below the status bar, so never add statusBarsPadding
 * here.
 *
 * [onBack] may be null for header-only screens (no back button).
 * [horizontalPadding] defaults to the historical 8 dp for screens
 * that place the bar inside their own gutter; [V2ScreenScaffold]
 * passes the full screen gutter.
 */
@Composable
fun V2TopBar(
    title: String,
    onBack: (() -> Unit)?,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    horizontalPadding: Dp = V2DesignTokens.SpaceSm,
    actions: @Composable RowScope.() -> Unit = {},
) {
    val tokens = LocalGlassTokens.current
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    val designTokens = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current
    Column(modifier = modifier.fillMaxWidth()) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(
                start = horizontalPadding,
                end = horizontalPadding,
                top = V2DesignTokens.SpaceMd,
                bottom = V2DesignTokens.SpaceSm,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (onBack != null) {
            val backInteraction = remember { MutableInteractionSource() }
            // Halo back-button language: double-ring medallion.
            IconButton(
                onClick = onBack,
                interactionSource = backInteraction,
                modifier = Modifier
                    .size(V2DesignTokens.MinTouchTarget)
                    .pressScale(scale = MotionTokens.PressScaleIcon, interactionSource = backInteraction)
                    .clip(CircleShape)
                    .background(designTokens.iconButtonBg)
                    .border(
                        V2DesignTokens.BorderHairline,
                        designTokens.iconButtonBorder,
                        CircleShape,
                    )
                    .drawBehind {
                        drawCircle(
                            color = designTokens.accent.copy(alpha = 0.30f),
                            radius = size.minDimension / 2f - 5.dp.toPx(),
                            style = androidx.compose.ui.graphics.drawscope.Stroke(
                                width = 1.5.dp.toPx(),
                            ),
                        )
                    }
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescription = stringResource(R.string.v2_back),
                    tint = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.size(V2DesignTokens.IconMedium),
                )
            }
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                // Two lines (v2.1.4): long Bengali screen titles
                // wrap instead of ellipsizing at 320 dp / font-scale
                // 1.3. SHARED COMPONENT: every screen header,
                // including Background Apps, uses this bar.
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    // Two lines: Bengali subtitles wrap instead
                    // of truncating at font-scale 1.3.
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        actions()
    }
    // Halo header underline accent: ring-dot hairline.
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = horizontalPadding)
            .height(6.dp)
            .drawBehind {
                val y = size.height / 2f
                drawLine(
                    color = designTokens.line,
                    start = androidx.compose.ui.geometry.Offset(0f, y),
                    end = androidx.compose.ui.geometry.Offset(size.width, y),
                    strokeWidth = 1.dp.toPx(),
                )
                drawCircle(
                    color = designTokens.accent,
                    radius = 2.5.dp.toPx(),
                    center = androidx.compose.ui.geometry.Offset(
                        12.dp.toPx(), y,
                    ),
                    style = androidx.compose.ui.graphics.drawscope.Stroke(
                        width = 1.5.dp.toPx(),
                    ),
                )
            },
    )
    }
}

// ---------------------------------------------------------------------------
// Shizuku compact hint (v2.1.1: one line, never a big card — Amar
// Security works fully without Shizuku; the hint only explains why
// direct one-tap control is using the guided path instead)
// ---------------------------------------------------------------------------

@Composable
fun ShizukuCompactHint(
    status: ShizukuStatus,
    onDownload: () -> Unit,
    onStart: () -> Unit,
    onAuthorize: () -> Unit,
    modifier: Modifier = Modifier,
    onManage: () -> Unit = onStart,
) {
    // Worker L: delegates to the shared fixed-height
    // connection bar (Connecting progress with percentage,
    // Connected at 100%, settled banner + action pill) so
    // every surface gets identical no-jump behavior. Kept
    // under the old name for call-site compatibility.
    ShizukuConnectionBar(
        status = status,
        onDownload = onDownload,
        onStart = onStart,
        onAuthorize = onAuthorize,
        onManage = onManage,
        modifier = modifier,
    )
}

// ---------------------------------------------------------------------------
// Entrance animation + empty state
// ---------------------------------------------------------------------------

/**
 * Staggered fade/slide entrance; [index] controls the delay. Uses the
 * shared motion tokens and collapses to instant under reduced motion
 * (no stagger delay, no slide).
 *
 * v2.1.2 scroll-smoothness rework. The previous implementation hid
 * the content (AnimatedVisibility with visible=false) until its
 * stagger delay elapsed: inside a LazyColumn the item measured 0 dp
 * tall, then popped to full height, jerking the scroll; and because
 * the flag was plain `remember`, every item replayed its entrance
 * each time it scrolled back into composition. Now:
 * - content is always composed at full size; only alpha/translation/
 *   scale animate, through graphicsLayer (no layout change ever);
 * - the entrance plays only inside the screen's entrance window
 *   ([LocalEntranceGate], provided by GlassBackdrop) — items first
 *   composed while scrolling appear instantly;
 * - `rememberSaveable` remembers that the entrance already played
 *   (LazyColumn's saveable holder is keyed by item key), so scrolling
 *   away and back never replays it.
 */
@Composable
fun EntranceItem(
    index: Int,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val motionScale = rememberMotionScale()
    val gateOpen = LocalEntranceGate.current?.value ?: true
    var played by rememberSaveable { mutableStateOf(false) }
    val inWindow = !gateOpen && motionScale != 0f

    var started by remember { mutableStateOf(false) }
    LaunchedEffect(inWindow) {
        if (inWindow && !played) {
            // Stagger is capped so long lists never queue seconds of
            // delay before the last rows appear.
            val staggerIndex = index.coerceAtMost(MotionTokens.StaggerMaxIndex)
            delay(
                motionDuration(
                    MotionTokens.StaggerBaseMs + staggerIndex * MotionTokens.StaggerStepMs,
                    motionScale,
                ).toLong(),
            )
            started = true
        }
    }

    val progress by animateFloatAsState(
        targetValue = if (started) 1f else 0f,
        animationSpec = motionSpring(MotionTokens.GentleSpring, motionScale),
        label = "entranceProgress",
    )
    // Mark played only once the spring has settled, so the branch
    // switch below never cuts the animation mid-flight.
    LaunchedEffect(started) {
        if (started) {
            androidx.compose.runtime.snapshotFlow { progress }
                .first { it >= 0.999f }
            played = true
        }
    }

    val animated = (inWindow || started) && !played
    if (!animated) {
        Box(modifier = modifier) { content() }
        return
    }
    Box(
        modifier = modifier.graphicsLayer {
            val p = progress.coerceIn(0f, 1f)
            alpha = p
            translationY = (1f - p) * 20.dp.toPx()
            scaleX = 0.98f + 0.02f * p
            scaleY = 0.98f + 0.02f * p
        },
    ) {
        content()
    }
}

/**
 * Empty/loading medallion fill (Halo): concentric rings.
 * Drawn in one cached pass; the icon/spinner on top is
 * unchanged.
 */
@Composable
private fun Modifier.stateMedallion(): Modifier {
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    val primary = MaterialTheme.colorScheme.primary
    val wash = MaterialTheme.colorScheme.primaryContainer
    val isDark = LocalGlassTokens.current.isDark
    return this.drawWithCache {
        val r = size.minDimension / 2f
        val c = androidx.compose.ui.geometry.Offset(size.width / 2f, size.height / 2f)
                    val innerBrush = androidx.compose.ui.graphics.Brush.radialGradient(
                colors = if (isDark) {
                    listOf(wash, primary.copy(alpha = 0.18f))
                } else {
                    listOf(Color.White, wash)
                },
                center = c,
                radius = r * 0.72f,
            )
            onDrawBehind {
                drawCircle(color = wash, radius = r, center = center)
                drawCircle(
                    color = primary.copy(alpha = 0.30f),
                    radius = r - 6.dp.toPx(),
                    center = center,
                    style = androidx.compose.ui.graphics.drawscope.Stroke(
                        width = 2.dp.toPx(),
                    ),
                )
                drawCircle(brush = innerBrush, radius = r * 0.67f, center = center)
            }
        
    }
}

/**
 * Empty state rhythm: 64 dp medallion (icon 28 dp) → title → message,
 * with an optional secondary action under the message (e.g. "Retry"
 * after a load failure, "Clear search" after an empty filter).
 */
@Composable
fun EmptyState(
    icon: ImageVector,
    title: String,
    message: String,
    modifier: Modifier = Modifier,
    actionText: String? = null,
    onAction: (() -> Unit)? = null,
) {
    val motionScale = rememberMotionScale()
    var entered by remember { mutableStateOf(motionScale == 0f) }
    LaunchedEffect(motionScale) {
        if (motionScale != 0f) entered = true
    }
    val iconScale by animateFloatAsState(
        targetValue = if (entered) 1f else 0.6f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "emptyIconScale",
    )
    AnimatedVisibility(
        visible = entered,
        modifier = modifier,
        enter = fadeIn(motionTween(MotionTokens.DurationStandard, motionScale)) +
            slideInVertically(
                animationSpec = motionSpringOffset(motionScale),
                initialOffsetY = { it / 4 },
            ),
    ) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = V2DesignTokens.Space2xl, vertical = V2DesignTokens.Space3xl),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(64.dp)
                .graphicsLayer {
                    scaleX = iconScale
                    scaleY = iconScale
                }
                .stateMedallion(),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(V2DesignTokens.IconLarge),
            )
        }
        Spacer(Modifier.height(V2DesignTokens.SpaceLg))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        if (actionText != null && onAction != null) {
            Spacer(Modifier.height(V2DesignTokens.SpaceLg))
            V2SecondaryButton(text = actionText, onClick = onAction)
        }
    }
    }
}

/**
 * Loading state with the same rhythm as [EmptyState]: spinner in the
 * medallion position, then a bodyMedium label. Use instead of a bare
 * spinner + ad-hoc text so every screen loads the same way.
 */
@Composable
fun LoadingState(
    label: String,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = V2DesignTokens.Space2xl, vertical = V2DesignTokens.Space3xl),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Same 64 dp medallion as EmptyState, spinner inside it, so
        // loading and empty states share one rhythm.
        Box(
            modifier = Modifier
                .size(64.dp)
                .stateMedallion(),
            contentAlignment = Alignment.Center,
        ) {
            CircularProgressIndicator(
                modifier = Modifier.size(32.dp),
                strokeWidth = 3.dp,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        Spacer(Modifier.height(V2DesignTokens.SpaceLg))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

// ---------------------------------------------------------------------------
// Mint pill button (Smart Scan / primary actions)
// ---------------------------------------------------------------------------

/**
 * Full-width mint pill — the primary call to action (mockup "Smart Scan").
 * Uses the theme primary (mint on the default dark palette; the Material You
 * hue when dynamic color is on). [loading] swaps the icon for a spinner and
 * disables the button.
 */
@Composable
fun MintButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    loading: Boolean = false,
    enabled: Boolean = true,
) {
    val motionScale = rememberMotionScale()
    val interaction = remember { MutableInteractionSource() }
    // Halo: the prototype's gentle horizontal gradient pill
    // (48 dp, radius 28) drawn behind a transparent-container
    // Button, so every primary CTA harmonizes with the design.
    // The brush is remembered — gradient allocation never
    // happens per frame.
    val designTokens = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current
    val geometry = designTokens.inner
    val gradientBrush = androidx.compose.runtime.remember(
        designTokens.scanButtonStart, designTokens.scanButtonEnd,
    ) {
        androidx.compose.ui.graphics.Brush.linearGradient(
            colors = listOf(designTokens.scanButtonStart, designTokens.scanButtonEnd),
        )
    }
    Button(
        // While loading, keep the enabled colors (v2.1.4): the
        // disabled palette made the running "Scanning…" button look
        // dead/grey. Clicks are ignored until loading clears.
        onClick = { if (!loading) onClick() },
        enabled = enabled,
        shape = geometry.buttonShape(),
        interactionSource = interaction,
        // Static elevation (v2.1.2): animating elevation re-rendered
        // the button shadow on every press frame; pressScale already
        // carries the press feedback.
        elevation = ButtonDefaults.buttonElevation(
            defaultElevation = 4.dp,
            pressedElevation = 4.dp,
            disabledElevation = 0.dp,
        ),
        colors = ButtonDefaults.buttonColors(
            containerColor = Color.Transparent,
            contentColor = Color.White,
            disabledContainerColor = Color.Transparent,
            disabledContentColor = Color.White.copy(alpha = 0.85f),
        ),
        modifier = modifier
            // heightIn (not fixed height): long Bengali labels at
            // font-scale 1.3 grow the button instead of clipping.
            .heightIn(min = geometry.buttonHeightPrimary)
            .background(
                brush = gradientBrush,
                shape = geometry.buttonShape(),
            )
            .pressScale(
                scale = MotionTokens.PressScaleStrong,
                haptic = enabled && !loading,
                interactionSource = interaction,
            ),
    ) {
        AnimatedContent(
            targetState = loading,
            transitionSpec = {
                (fadeIn(motionTween(MotionTokens.DurationFast, motionScale)) +
                    scaleIn(
                        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
                        initialScale = 0.7f,
                    )) togetherWith
                    fadeOut(motionTween(MotionTokens.DurationFast, motionScale))
            },
            label = "mintLoadingSwap",
        ) { isLoading ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (isLoading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(V2DesignTokens.IconSmall),
                        strokeWidth = 2.5.dp,
                        color = Color.White,
                    )
                    Spacer(Modifier.width(10.dp))
                } else if (icon != null) {
                    Icon(icon, contentDescription = null, modifier = Modifier.size(V2DesignTokens.IconSmall))
                    Spacer(Modifier.width(10.dp))
                }
            }
        }
        AnimatedContent(
            targetState = text,
            transitionSpec = {
                fadeIn(motionTween(MotionTokens.DurationFast, motionScale)) togetherWith
                    fadeOut(motionTween(MotionTokens.DurationFast, motionScale))
            },
            label = "mintTextSwap",
        ) { label ->
            Text(
                text = label,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/**
 * Secondary action — outlined pill, visually quieter than [MintButton].
 * The button hierarchy is: MintButton (primary, filled) →
 * V2SecondaryButton (outlined) → V2DestructiveButton (error filled).
 * Screens pick from these three instead of styling raw Buttons.
 */
@Composable
fun V2SecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
) {
    val interaction = remember { MutableInteractionSource() }
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = geometry.buttonShape(),
        interactionSource = interaction,
        // v2.1.4: narrower padding + two-line centered label so
        // long Bengali labels in 3-up action rows wrap whole
        // instead of ellipsizing (Non-threats screen). SHARED
        // COMPONENT: also used by Dashboard and Smart Run history.
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
        border = BorderStroke(
            V2DesignTokens.BorderHairline,
            MaterialTheme.colorScheme.outline.copy(alpha = if (enabled) 1f else 0.5f),
        ),
        colors = ButtonDefaults.outlinedButtonColors(
            contentColor = MaterialTheme.colorScheme.onSurface,
            disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
        ),
        modifier = modifier
            .heightIn(min = V2DesignTokens.ButtonHeight)
            .pressScale(haptic = enabled, interactionSource = interaction),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(V2DesignTokens.IconSmall))
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * Destructive action — error-filled pill, unmistakable next to primary
 * and secondary buttons. For delete/remove/wipe confirmations; pair
 * with a [V2SecondaryButton] cancel so the safe choice stays calm.
 */
@Composable
fun V2DestructiveButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
) {
    val interaction = remember { MutableInteractionSource() }
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = geometry.buttonShape(),
        interactionSource = interaction,
        // v2.1.4: same narrow-padding / two-line treatment as
        // V2SecondaryButton (shared component, see its note).
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.error,
            contentColor = MaterialTheme.colorScheme.onError,
            disabledContainerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.45f),
            disabledContentColor = MaterialTheme.colorScheme.onError.copy(alpha = 0.8f),
        ),
        modifier = modifier
            .heightIn(min = V2DesignTokens.ButtonHeight)
            .pressScale(
                scale = MotionTokens.PressScaleStrong,
                haptic = enabled,
                interactionSource = interaction,
            ),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(V2DesignTokens.IconSmall))
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

// ---------------------------------------------------------------------------
// Radio controls (mockup circles: filled + check when selected)
// ---------------------------------------------------------------------------

/**
 * One mockup-style radio circle inside a 48dp touch target. Selected = filled
 * [selectedColor] disc with a check; unselected = hairline ring. Used by the
 * Background Apps table and (via [V2RadioRow]) Smart Run.
 *
 * v2.1.4: the touch target and the circle use required sizes so a
 * squeezed parent can never distort the circle into an oval (the
 * Background Apps Allow-circle defect); [allowReselect] keeps the
 * selected circle tappable for flows where re-tapping the current
 * choice still does something (No-Shizuku guidance).
 */
@Composable
fun V2RadioCircle(
    selected: Boolean,
    enabled: Boolean,
    description: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    selectedColor: Color = Color.Unspecified,
    checkColor: Color = Color.Unspecified,
    allowReselect: Boolean = false,
) {
    val fillColor = if (selectedColor == Color.Unspecified) {
        MaterialTheme.colorScheme.primary
    } else {
        selectedColor
    }
    val resolvedCheckColor = if (checkColor == Color.Unspecified) {
        MaterialTheme.colorScheme.onPrimary
    } else {
        checkColor
    }
    val motionScale = rememberMotionScale()
    val targetRingColor = when {
        selected -> fillColor
        enabled -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f)
        else -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.3f)
    }
    // Color states are read in the draw scope only (v2.1.3): the
    // previous `by`-delegate reads in background/border recomposed
    // the whole row on every frame of the selection animation.
    val ringColorState = animateColorAsState(
        targetValue = targetRingColor,
        animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
        label = "radioRingColor",
    )
    val fillState = animateColorAsState(
        targetValue = if (selected) fillColor else Color.Transparent,
        animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
        label = "radioFill",
    )
    val circleScale by animateFloatAsState(
        targetValue = if (selected) 1f else 0.92f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "radioCircleScale",
    )
    val checkProgress by animateFloatAsState(
        targetValue = if (selected) 1f else 0f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "radioCheck",
    )
    val badgeStyle = com.appcontrol.pro.ui.v2.theme.innerGeometry().badgeStyle
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .requiredSize(V2DesignTokens.MinTouchTarget)
            .semantics {
                role = Role.RadioButton
                this.selected = selected
                contentDescription = description
            }
            .pressScale(scale = MotionTokens.PressScaleIcon, haptic = enabled, interactionSource = interaction)
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled && (allowReselect || !selected),
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .requiredSize(28.dp)
                .graphicsLayer {
                    scaleX = circleScale
                    scaleY = circleScale
                }
                .drawBehind {
                    val radius = size.minDimension / 2f
                    val stroke = V2DesignTokens.BorderEmphasis.toPx()
                                            // Halo: double-ring selection — outer
                        // ring + inner disc when selected.
                        if (selected) {
                            drawCircle(
                                color = fillState.value,
                                radius = radius * 0.62f,
                            )
                            drawCircle(
                                color = ringColorState.value,
                                radius = radius - stroke / 2f,
                                style = androidx.compose.ui.graphics.drawscope.Stroke(width = stroke),
                            )
                            drawCircle(
                                color = ringColorState.value.copy(alpha = 0.35f),
                                radius = radius * 0.80f,
                                style = androidx.compose.ui.graphics.drawscope.Stroke(width = 1.dp.toPx()),
                            )
                        } else {
                            drawCircle(
                                color = ringColorState.value,
                                radius = radius - stroke / 2f,
                                style = androidx.compose.ui.graphics.drawscope.Stroke(width = stroke),
                            )
                        }
                    
                },
            contentAlignment = Alignment.Center,
        ) {
            // Canvas always composed; progress read in draw scope only
            // (v2.1.2: reading it in composition recomposed the row on
            // every frame of the check spring).
            Canvas(modifier = Modifier.size(16.dp)) {
                if (checkProgress > 0.01f) {
                    drawCheckPath(
                        progress = checkProgress.coerceIn(0f, 1f),
                        color = resolvedCheckColor,
                        strokeWidth = 2.4.dp.toPx(),
                    )
                }
            }
        }
    }
}

/** Full-width radio row: circle + title (+ optional body shown when selected). */
@Composable
fun V2RadioRow(
    selected: Boolean,
    title: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    body: String? = null,
    enabled: Boolean = true,
) {
    val description = title
    val motionScale = rememberMotionScale()
    val interaction = remember { MutableInteractionSource() }
    val primary = MaterialTheme.colorScheme.primary
    // Draw-scope color reads only (see V2RadioCircle).
    val ringColorState = animateColorAsState(
        targetValue = if (selected) {
            primary
        } else {
            MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f)
        },
        animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
        label = "radioRowRing",
    )
    val fillState = animateColorAsState(
        targetValue = if (selected) primary else Color.Transparent,
        animationSpec = motionTween(MotionTokens.DurationFast, motionScale),
        label = "radioRowFill",
    )
    val dotScale by animateFloatAsState(
        targetValue = if (selected) 1f else 0f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "radioRowDot",
    )
    val circleScale by animateFloatAsState(
        targetValue = if (selected) 1f else 0.92f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "radioRowCircle",
    )
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(geometry.rowShape())
            .semantics(mergeDescendants = true) {
                role = Role.RadioButton
                this.selected = selected
                contentDescription = description
            }
            .pressScale(scale = MotionTokens.PressScaleCard, haptic = enabled, interactionSource = interaction)
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled && !selected,
                onClick = onClick,
            )
            .padding(horizontal = V2DesignTokens.SpaceSm, vertical = V2DesignTokens.SpaceSm),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // Visual circle only — semantics live on the row.
        Box(
            modifier = Modifier.size(V2DesignTokens.MinTouchTarget),
            contentAlignment = Alignment.Center,
        ) {
            Box(
                modifier = Modifier
                    // requiredSize: the disc stays round even if a
                    // parent coerces the touch box (v2.1.4, same
                    // hardening Worker A applied to V2RadioCircle).
                    .requiredSize(28.dp)
                    .graphicsLayer {
                        scaleX = circleScale
                        scaleY = circleScale
                    }
                    .drawBehind {
                        val radius = size.minDimension / 2f
                        val stroke = V2DesignTokens.BorderEmphasis.toPx()
                                                    // Halo: double-ring disc; the
                            // center dot (below) completes it.
                            drawCircle(
                                color = ringColorState.value,
                                radius = radius - stroke / 2f,
                                style = androidx.compose.ui.graphics.drawscope.Stroke(width = stroke),
                            )
                            if (selected) {
                                drawCircle(
                                    color = ringColorState.value.copy(alpha = 0.35f),
                                    radius = radius * 0.78f,
                                    style = androidx.compose.ui.graphics.drawscope.Stroke(width = 1.dp.toPx()),
                                )
                            }
                        
                    },
                contentAlignment = Alignment.Center,
            ) {
                // Always composed; dotScale read in the layer lambda
                // only (scale 0 = invisible), so the spring never
                // recomposes the row.
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .graphicsLayer {
                            scaleX = dotScale
                            scaleY = dotScale
                            alpha = dotScale.coerceIn(0f, 1f)
                        }
                        .clip(CircleShape)
                        .background(
                            // Halo's disc stays unfilled (rings
                            // only), so its dot carries the
                            // primary hue.
                            MaterialTheme.colorScheme.primary,
                        ),
                )
            }
        }
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        Column(modifier = Modifier.weight(1f)) {
            // Constant weight: a Bold↔SemiBold swap on selection would
            // shift the text width and jitter the row. Selection reads
            // through the filled dot + expanding body instead.
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
            AnimatedVisibility(
                visible = body != null && selected,
                enter = fadeIn(motionTween(MotionTokens.DurationStandard, motionScale)) +
                    expandVertically(motionSpringSize(motionScale)),
                exit = fadeOut(motionTween(MotionTokens.DurationFast, motionScale)),
            ) {
                Column {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = body.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Usage-access banner (Smart Scan signals need GET_USAGE_STATS)
// ---------------------------------------------------------------------------

/**
 * Shown on the dashboard when usage-stats access is missing. [onOpenSettings]
 * routes to the system usage-access screen (or the Shizuku grant path — the
 * coordinator owns that choice).
 */
@Composable
fun UsageAccessBanner(
    onOpenSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    GrantAccessCard(
        icon = Icons.Rounded.WarningAmber,
        title = stringResource(R.string.v2_usage_title),
        body = stringResource(R.string.v2_usage_body),
        buttonText = stringResource(R.string.v2_usage_open),
        onGrant = onOpenSettings,
        modifier = modifier,
    )
}

/** Shown on the dashboard when Notification Listener access is missing. */
@Composable
fun NotificationAccessBanner(
    onOpenSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    GrantAccessCard(
        icon = Icons.Rounded.Notifications,
        title = stringResource(R.string.v2_notif_access_title),
        body = stringResource(R.string.v2_notif_access_body),
        buttonText = stringResource(R.string.v2_notif_access_open),
        onGrant = onOpenSettings,
        modifier = modifier,
    )
}

// ---------------------------------------------------------------------------
// Notification permission (v2.1.2, Finding 1): first-launch rationale +
// denied-state guidance card for POST_NOTIFICATIONS. Without this
// permission threat alerts cannot reach the user at all, so the card
// uses the error accent (a real protection gap, not an optional grant)
// and stays until the state re-resolves as granted on resume.
// ---------------------------------------------------------------------------

/**
 * Brief explanation shown once, before the system POST_NOTIFICATIONS
 * dialog: why Amar Security needs notifications (threat alerts must
 * reach the user). "Continue" opens the system dialog; "Not now"
 * leaves the quiet guidance card on the dashboard.
 */
@Composable
fun NotificationPermissionRationaleDialog(
    onContinue: () -> Unit,
    onNotNow: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onNotNow,
        // Same dialog surface language as V2ConfirmDialog.
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().dialogShape(),
        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Notifications,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        title = {
            Text(
                text = stringResource(R.string.v212_notif_perm_rationale_title),
                fontWeight = FontWeight.Bold,
            )
        },
        text = {
            Text(text = stringResource(R.string.v212_notif_perm_rationale_body))
        },
        confirmButton = {
            val confirmInteraction = remember { MutableInteractionSource() }
            Button(
                onClick = onContinue,
                shape = RoundedCornerShape(50),
                interactionSource = confirmInteraction,
                modifier = Modifier.pressScale(interactionSource = confirmInteraction),
            ) {
                Text(
                    text = stringResource(R.string.v212_notif_perm_rationale_confirm),
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        dismissButton = {
            val dismissInteraction = remember { MutableInteractionSource() }
            TextButton(
                onClick = onNotNow,
                interactionSource = dismissInteraction,
                modifier = Modifier.pressScale(interactionSource = dismissInteraction),
            ) {
                Text(text = stringResource(R.string.v212_notif_perm_rationale_dismiss))
            }
        },
    )
}

/**
 * Dashboard guidance card while notifications are off. The primary
 * action re-asks through the system dialog while Android will still
 * show it ([canRequestPermission]); otherwise it deep-links to Amar
 * Security's notification settings. The settings deep link stays
 * available as the secondary action whenever the dialog path is live.
 */
@Composable
fun NotificationPermissionCard(
    canRequestPermission: Boolean,
    onEnable: () -> Unit,
    onOpenSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    GlassCard(
        modifier = modifier.fillMaxWidth(),
        strong = true,
        contentPadding = V2DesignTokens.CardPadding,
    ) {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                V2IconBadge(
                    icon = Icons.Rounded.NotificationsOff,
                    containerColor = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
                    iconColor = MaterialTheme.colorScheme.error,
                )
                Spacer(Modifier.width(V2DesignTokens.SpaceMd))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.v212_notif_perm_card_title),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = stringResource(R.string.v212_notif_perm_card_body),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(V2DesignTokens.SpaceMd))
            MintButton(
                text = stringResource(
                    if (canRequestPermission) {
                        R.string.v212_notif_perm_enable
                    } else {
                        R.string.v212_notif_perm_open_settings
                    },
                ),
                onClick = if (canRequestPermission) onEnable else onOpenSettings,
                icon = Icons.Rounded.Notifications,
                modifier = Modifier.fillMaxWidth(),
            )
            if (canRequestPermission) {
                Spacer(Modifier.height(2.dp))
                val settingsInteraction = remember { MutableInteractionSource() }
                TextButton(
                    onClick = onOpenSettings,
                    interactionSource = settingsInteraction,
                    modifier = Modifier
                        .align(Alignment.End)
                        .pressScale(interactionSource = settingsInteraction),
                ) {
                    Icon(
                        Icons.Rounded.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(V2DesignTokens.IconInline),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.v212_notif_perm_open_settings),
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

/**
 * Tier-0 grant guidance card: what the grant unlocks + one button that opens
 * the system grant screen. Grants are optional enhancements — the app stays
 * usable without them, and the copy says what each one adds.
 */
@Composable
fun GrantAccessCard(
    icon: ImageVector,
    title: String,
    body: String,
    buttonText: String,
    onGrant: () -> Unit,
    modifier: Modifier = Modifier,
) {
    GlassCard(
        modifier = modifier.fillMaxWidth(),
        strong = true,
        contentPadding = V2DesignTokens.CardPadding,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            V2IconBadge(icon = icon)
            Spacer(Modifier.width(V2DesignTokens.SpaceMd))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = body,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(6.dp))
                val grantInteraction = remember { MutableInteractionSource() }
                TextButton(
                    onClick = onGrant,
                    interactionSource = grantInteraction,
                    modifier = Modifier.pressScale(interactionSource = grantInteraction),
                ) {
                    Icon(
                        Icons.Rounded.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(V2DesignTokens.IconInline),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(buttonText, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tier chip (active control path per feature)
// ---------------------------------------------------------------------------

/**
 * Surfaces the active control path: mint "Shizuku" with a bolt when direct
 * control is active, neutral "No-Shizuku mode" on the guided
 * system-settings path.
 */
@Composable
fun TierChip(
    directControl: Boolean,
    modifier: Modifier = Modifier,
) {
    val motionScale = rememberMotionScale()
    val color by animateColorAsState(
        targetValue = if (directControl) {
            MaterialTheme.colorScheme.primary
        } else {
            MaterialTheme.colorScheme.onSurfaceVariant
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "tierChipColor",
    )
    val label = stringResource(
        if (directControl) R.string.v2_tier_shizuku else R.string.v2_tier_no_shizuku,
    )
    val description = stringResource(
        if (directControl) R.string.v2_tier_shizuku_desc else R.string.v2_tier_no_shizuku_desc,
    )
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .semantics { contentDescription = description }
            .padding(
                horizontal = 10.dp,
                vertical = 4.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = if (directControl) Icons.Rounded.Bolt else Icons.Rounded.Settings,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(V2DesignTokens.IconChip),
        )
        Spacer(Modifier.width(4.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = color,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
