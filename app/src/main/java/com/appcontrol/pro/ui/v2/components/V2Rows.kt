package com.appcontrol.pro.ui.v2.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.TileTint
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.pressScale

/**
 * Shared row components for v2 lists and settings (v2.1.3).
 *
 * One row language everywhere: leading visual (app icon / icon
 * medallion) → title (titleSmall SemiBold, one line, ellipsis) →
 * subtitle (bodySmall onSurfaceVariant) → trailing state/action.
 * Rows animate only through graphicsLayer press feedback and the
 * shared selection controls, so long lists stay scroll-smooth.
 * Screens should adopt these instead of hand-rolling Row+Text
 * blocks with ad-hoc paddings.
 */

// ---------------------------------------------------------------------------
// Icon medallion
// ---------------------------------------------------------------------------

/**
 * Circular icon medallion (44 dp default): tinted wash + saturated
 * icon. Pass a [TileTint] for feature-colored badges, or explicit
 * colors for state badges (e.g. error). Replaces the ad-hoc 44 dp
 * circle boxes previously copied into grant/permission cards.
 */
@Composable
fun V2IconBadge(
    icon: ImageVector,
    modifier: Modifier = Modifier,
    tint: TileTint? = null,
    containerColor: Color = Color.Unspecified,
    iconColor: Color = Color.Unspecified,
    size: Dp = V2DesignTokens.IconBadgeSize,
) {
    // Halo badge language: concentric double-ring medallion
    // (outer rim, tint ring band, inner disc) echoing the
    // dashboard orbs. Explicit containerColor (state badges)
    // keeps its solid fill; only the ring dressing follows.
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    val wash = tint?.container ?: MaterialTheme.colorScheme.primaryContainer
    val deep = tint?.deep ?: MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)
    val resolvedContainer = when {
        containerColor != Color.Unspecified -> containerColor
        else -> wash
    }
    val resolvedIcon = when {
        iconColor != Color.Unspecified -> iconColor
        tint != null -> tint.icon
        else -> MaterialTheme.colorScheme.primary
    }
    Box(
        modifier = modifier
            .size(size)
            .drawWithCache {
                val r = this.size.minDimension / 2f
                val c = androidx.compose.ui.geometry.Offset(
                    this.size.width / 2f, this.size.height / 2f,
                )
                    val outerFill = if (isDark) wash else Color.White.copy(alpha = 0.85f)
                    val ringBand = if (isDark) {
                        resolvedIcon.copy(alpha = 0.35f)
                    } else {
                        wash
                    }
                    val innerBrush = androidx.compose.ui.graphics.Brush.radialGradient(
                        colors = if (containerColor != Color.Unspecified) {
                            listOf(resolvedContainer, resolvedContainer)
                        } else if (isDark) {
                            listOf(deep, wash)
                        } else {
                            listOf(Color.White, wash)
                        },
                        center = androidx.compose.ui.geometry.Offset(
                            c.x - r * 0.18f, c.y - r * 0.25f,
                        ),
                        radius = r * 0.72f,
                    )
                    onDrawBehind {
                        drawCircle(color = outerFill, radius = r, center = c)
                        drawCircle(
                            color = deep,
                            radius = r - 0.5.dp.toPx(),
                            center = c,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(
                                width = 1.dp.toPx(),
                            ),
                        )
                        drawCircle(
                            color = ringBand,
                            radius = r - (size * 0.16f).toPx(),
                            center = c,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(
                                width = 2.dp.toPx(),
                            ),
                        )
                        drawCircle(brush = innerBrush, radius = r * 0.67f, center = c)
                    }
            },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = resolvedIcon,
            modifier = Modifier.size(V2DesignTokens.IconMedium),
        )
    }
}

// ---------------------------------------------------------------------------
// Daily-metric badge (tiny logo-like chip: "42/day", "18.0 MB/day")
// ---------------------------------------------------------------------------

/**
 * Compact daily-metric badge (v2.1.4, Jit 10:56 IST): a tiny
 * logo-like chip — small icon + short figure — that sits inside
 * list cards without ever becoming a text block. One design
 * across sections and themes: it follows the same tag dressing
 * as [StateChip] (dot style in the dot-tag design, tinted pill
 * with hairline border otherwise), so Halo / Orbit / Classic
 * and light / dark all stay consistent. SHARED COMPONENT:
 * Background Apps (Worker A) should reuse this for its own
 * metric badges instead of hand-rolling a second style.
 *
 * Non-interactive by design (no touch target needed). The label
 * is single-line; callers keep it short (per-day figures) and
 * state the averaging window in the row detail. [contentDescription]
 * carries the full spoken form (e.g. "42 notifications per day,
 * 7-day average") for assistive tech.
 */
@Composable
fun MetricBadge(
    icon: ImageVector,
    label: String,
    contentDescription: String,
    modifier: Modifier = Modifier,
) {
    val color = MaterialTheme.colorScheme.primary
    // Halo tag language: label on a tint-wash pill.
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.12f))
            .padding(horizontal = 8.dp, vertical = 3.dp)
            .semantics { this.contentDescription = contentDescription },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(13.dp),
        )
        Spacer(Modifier.width(4.dp))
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

// ---------------------------------------------------------------------------
// App row (card row for app lists)
// ---------------------------------------------------------------------------

/**
 * App list row on a compact [GlassCard]: app icon + name + subtitle
 * + trailing slot (checkbox, radio group, state chip, spinner…).
 * [selected] washes the card with primaryContainer. Give the row a
 * stable lazy `key` (package name) at the call site.
 *
 * Selection semantics: rows whose trailing slot is a checkbox/radio
 * keep that control's own semantics (existing pattern); pass
 * [role] = Role.Checkbox only for rows that toggle as a whole.
 */
@Composable
fun V2AppRow(
    appName: String,
    modifier: Modifier = Modifier,
    packageName: String? = null,
    subtitle: String? = null,
    subtitleMaxLines: Int = 1,
    selected: Boolean = false,
    enabled: Boolean = true,
    onClick: (() -> Unit)? = null,
    role: Role = Role.Button,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    /**
     * Optional full-width content under the row (v2.1.4, additive):
     * actions too wide for the trailing slot at 320 dp (e.g. the
     * bulk Restore button) live here so the name column is never
     * squeezed into an ellipsis stub. SHARED COMPONENT: bulk rows
     * use it; dashboard rows leave it null.
     */
    bottomContent: (@Composable () -> Unit)? = null,
    /**
     * Optional content under the subtitle, inside the name
     * column (v2.1.4, additive): status chips live here instead
     * of the trailing slot so long labels neither truncate nor
     * squeeze the name/subtitle column at 320 dp. SHARED
     * COMPONENT: bulk rows use it; dashboard rows leave it null.
     */
    belowSubtitleContent: (@Composable () -> Unit)? = null,
    /**
     * Dense-list rhythm (v2.1.4 §A.9): tighter vertical padding
     * and gaps so 5-6 rows fit the first screen. Touch targets
     * inside the row (checkboxes, buttons) keep their own
     * 48 dp minima — only the breathing room shrinks. Bulk
     * rows opt in; dashboard rows keep the roomy rhythm.
     */
    compact: Boolean = false,
) {
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    GlassCard(
        modifier = modifier.fillMaxWidth(),
        shape = geometry.compactCardShape(),
        tint = if (selected) MaterialTheme.colorScheme.primaryContainer else null,
        onClick = onClick,
        enabled = enabled,
        role = role,
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = V2DesignTokens.RowMinHeight)
                .padding(
                    horizontal = geometry.listItemPaddingH,
                    vertical = if (compact) 8.dp else geometry.listItemPaddingV,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            when {
                leading != null -> leading()
                packageName != null -> AppIcon(
                    packageName = packageName,
                    appName = appName,
                    size = V2DesignTokens.AppIconSize,
                )
                else -> V2LetterAvatar(appName = appName)
            }
            Spacer(
                Modifier.width(
                    if (compact) V2DesignTokens.SpaceSm else V2DesignTokens.SpaceMd,
                ),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = appName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = if (enabled) {
                        MaterialTheme.colorScheme.onSurface
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    // Two lines (v2.1.4): with a Restore button or
                    // state chip in the trailing slot, a long app
                    // name ellipsized to a stub at 320 dp /
                    // font-scale 1.3. SHARED COMPONENT: bulk rows,
                    // walkthrough rows and dashboard app rows.
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                if (subtitle != null) {
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = subtitleMaxLines,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (belowSubtitleContent != null) {
                    Spacer(Modifier.height(if (compact) 4.dp else 6.dp))
                    belowSubtitleContent()
                }
            }
            if (trailing != null) {
                Spacer(Modifier.width(V2DesignTokens.SpaceSm))
                trailing()
            }
        }
        if (bottomContent != null) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        start = geometry.listItemPaddingH,
                        end = geometry.listItemPaddingH,
                        bottom = if (compact) 8.dp else geometry.listItemPaddingV,
                    ),
            ) {
                bottomContent()
            }
        }
        }
    }
}

/** Letter avatar matching [AppIcon]'s fallback, without a package load. */
@Composable
private fun V2LetterAvatar(
    appName: String,
    size: Dp = V2DesignTokens.AppIconSize,
) {
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(size * geometry.appIconCornerRatio))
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

// ---------------------------------------------------------------------------
// Settings-style rows
// ---------------------------------------------------------------------------

/**
 * Settings/navigation row: optional icon medallion + title +
 * subtitle + trailing slot (value text, chevron…). Clickable rows
 * get press feedback, a bounded ripple and a default chevron when
 * no trailing content is given.
 */
@Composable
fun V2SettingsRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    tint: TileTint? = null,
    enabled: Boolean = true,
    onClick: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
) {
    val interaction = remember { MutableInteractionSource() }
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(geometry.rowShape())
            .then(
                if (onClick != null) {
                    Modifier
                        .pressScale(
                            scale = MotionTokens.PressScaleCard,
                            haptic = enabled,
                            interactionSource = interaction,
                        )
                        .clickable(
                            interactionSource = interaction,
                            indication = ripple(),
                            enabled = enabled,
                            role = Role.Button,
                            onClick = onClick,
                        )
                } else {
                    Modifier
                },
            )
            .heightIn(min = 56.dp)
            .padding(
                horizontal = geometry.listItemPaddingH - 8.dp,
                vertical = geometry.listItemPaddingV,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            V2IconBadge(
                icon = icon,
                tint = tint,
                size = V2DesignTokens.IconBadgeSizeSmall,
            )
            Spacer(Modifier.width(V2DesignTokens.SpaceMd))
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                // Two lines: long Bengali setting titles wrap
                // instead of truncating at font-scale 1.3.
                maxLines = 2,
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
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        when {
            trailing != null -> trailing()
            onClick != null -> Icon(
                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(V2DesignTokens.IconMedium),
            )
        }
    }
}

/**
 * Toggle row: the whole row toggles (Role.Switch semantics), the
 * [Switch] is the visual indicator. Use instead of a bare Switch
 * beside hand-rolled texts so every toggle reads and behaves the
 * same.
 */
@Composable
fun V2SwitchRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    tint: TileTint? = null,
    enabled: Boolean = true,
) {
    val interaction = remember { MutableInteractionSource() }
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(geometry.rowShape())
            .pressScale(
                scale = MotionTokens.PressScaleCard,
                haptic = enabled,
                interactionSource = interaction,
            )
            .toggleable(
                value = checked,
                enabled = enabled,
                interactionSource = interaction,
                indication = ripple(),
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .heightIn(min = 56.dp)
            .padding(
                horizontal = geometry.listItemPaddingH - 8.dp,
                vertical = geometry.listItemPaddingV,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            V2IconBadge(
                icon = icon,
                tint = tint,
                size = V2DesignTokens.IconBadgeSizeSmall,
            )
            Spacer(Modifier.width(V2DesignTokens.SpaceMd))
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                // Two lines: long Bengali setting titles wrap
                // instead of truncating at font-scale 1.3.
                maxLines = 2,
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
        Spacer(Modifier.width(V2DesignTokens.SpaceSm))
        Switch(
            checked = checked,
            // The row owns the toggle; the switch is visual only so
            // semantics and touch stay single-sourced on the row.
            onCheckedChange = null,
            enabled = enabled,
            colors = v2SwitchColors(),
        )
    }
}

/**
 * Halo switch colors: checked tracks use the design accent
 * family (deep enough for the ≥ 3:1 non-text boundary against
 * the card in both modes). Unchecked tracks stay on the scheme
 * surfaceVariant so the off state reads identically everywhere.
 */
@Composable
fun v2SwitchColors(): androidx.compose.material3.SwitchColors {
    val tokens = com.appcontrol.pro.ui.v2.theme.LocalDesignTokens.current
    val scheme = MaterialTheme.colorScheme
    return SwitchDefaults.colors(
        checkedTrackColor = tokens.scanButtonEnd,
        checkedThumbColor = Color.White,
        checkedBorderColor = tokens.scanButtonEnd,
        uncheckedTrackColor = scheme.surfaceVariant,
        uncheckedThumbColor = scheme.onSurfaceVariant,
        uncheckedBorderColor = scheme.outline,
    )
}

// ---------------------------------------------------------------------------
// Search field
// ---------------------------------------------------------------------------

/**
 * The one v2 search field: pill shape, glass container, leading
 * search icon, clear button while text is present, IME Search
 * action that dismisses the keyboard. Replaces the hand-rolled
 * OutlinedTextField copies on the app-list screens.
 */
@Composable
fun V2SearchField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String = stringResource(R.string.v2_search_apps),
    enabled: Boolean = true,
) {
    val keyboardController = LocalSoftwareKeyboardController.current
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        enabled = enabled,
        placeholder = {
            Text(
                text = placeholder,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        },
        leadingIcon = {
            Icon(
                imageVector = Icons.Rounded.Search,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
        trailingIcon = if (value.isNotEmpty()) {
            {
                val clearInteraction = remember { MutableInteractionSource() }
                IconButton(
                    onClick = { onValueChange("") },
                    interactionSource = clearInteraction,
                    modifier = Modifier.pressScale(
                        scale = MotionTokens.PressScaleIcon,
                        interactionSource = clearInteraction,
                    ),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Close,
                        contentDescription = stringResource(R.string.v2_clear),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(V2DesignTokens.IconSmall),
                    )
                }
            }
        } else {
            null
        },
        singleLine = true,
        shape = geometry.searchShape(),
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
        keyboardActions = KeyboardActions(onSearch = { keyboardController?.hide() }),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = MaterialTheme.colorScheme.primary,
            unfocusedBorderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.55f),
            focusedContainerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.35f),
            unfocusedContainerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.25f),
        ),
        modifier = modifier.fillMaxWidth(),
    )
}
