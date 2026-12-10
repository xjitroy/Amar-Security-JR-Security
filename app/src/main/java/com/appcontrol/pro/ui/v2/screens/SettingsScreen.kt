package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.ui.platform.testTag
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.SectionHeader
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.MintButton
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.state.FeedSourceUi
import com.appcontrol.pro.ui.v2.state.SettingsUiState
import com.appcontrol.pro.ui.v2.state.V2Language
import com.appcontrol.pro.ui.v2.state.V2ThemeMode
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionSpringSize
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Minimal v2 settings: language, theme, about, and the honest-limits page
 * (expandable in place). Smart Run lives on its own screen,
 * reachable from the dashboard.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    state: SettingsUiState,
    onBack: () -> Unit,
    onLanguageChange: (V2Language) -> Unit,
    onThemeModeChange: (V2ThemeMode) -> Unit,
    /** Dynamic Island alerts toggle (v2.1.1); state field + VM wiring owned by the coordinator. */
    onIslandAlertsChange: (Boolean) -> Unit,
    /** Malware alert sound toggle (v2.1.2, default ON). */
    onMalwareSoundChange: (Boolean) -> Unit,
    /** Malware alert vibration toggle (v2.1.2, default ON). */
    onMalwareVibrationChange: (Boolean) -> Unit,
    onScanIntervalChange: (Int) -> Unit,
    onSensitivityChange: (com.appcontrol.pro.v2.behavior.Sensitivity) -> Unit,
    onRefreshFeeds: () -> Unit,
    onUnignoreApp: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var limitsExpanded by remember { mutableStateOf(false) }

    // v2.1.3: shared scaffold like every sibling inner screen —
    // fixed header, list starts below it (no scrolling top bar,
    // no double bar padding: GlassBackdrop inside the scaffold
    // consumes the safe insets once).
    V2ScreenScaffold(
        modifier = modifier,
        title = stringResource(R.string.v2_settings_title),
        onBack = onBack,
    ) { listPadding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = listPadding,
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
        ) {
            item(key = "language", contentType = "settingsCard") {
                EntranceItem(index = 1) {
                GlassCard(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
                        SettingsHeader(
                            icon = Icons.Rounded.Language,
                            title = stringResource(R.string.v2_settings_language),
                        )
                        Spacer(Modifier.height(12.dp))
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            SettingsChip(
                                selected = state.language == V2Language.SYSTEM,
                                label = stringResource(R.string.v2_language_system),
                                onClick = { onLanguageChange(V2Language.SYSTEM) },
                            )
                            SettingsChip(
                                selected = state.language == V2Language.ENGLISH,
                                label = stringResource(R.string.v2_language_english),
                                onClick = { onLanguageChange(V2Language.ENGLISH) },
                            )
                            SettingsChip(
                                selected = state.language == V2Language.BENGALI,
                                label = stringResource(R.string.v2_language_bengali),
                                onClick = { onLanguageChange(V2Language.BENGALI) },
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = stringResource(R.string.v2_settings_language_note),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                }
            }

            item(key = "theme", contentType = "settingsCard") {
                EntranceItem(index = 2) {
                GlassCard(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
                        SettingsHeader(
                            icon = Icons.Rounded.Palette,
                            title = stringResource(R.string.v2_settings_theme),
                        )
                        Spacer(Modifier.height(12.dp))
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            SettingsChip(
                                selected = state.themeMode == V2ThemeMode.SYSTEM,
                                label = stringResource(R.string.v2_theme_system),
                                onClick = { onThemeModeChange(V2ThemeMode.SYSTEM) },
                            )
                            SettingsChip(
                                selected = state.themeMode == V2ThemeMode.LIGHT,
                                label = stringResource(R.string.v2_theme_light),
                                onClick = { onThemeModeChange(V2ThemeMode.LIGHT) },
                            )
                            SettingsChip(
                                selected = state.themeMode == V2ThemeMode.DARK,
                                label = stringResource(R.string.v2_theme_dark),
                                onClick = { onThemeModeChange(V2ThemeMode.DARK) },
                            )
                            SettingsChip(
                                selected = state.themeMode == V2ThemeMode.AMOLED,
                                label = stringResource(R.string.v2_theme_amoled),
                                onClick = { onThemeModeChange(V2ThemeMode.AMOLED) },
                            )
                        }
                    }
                }
                }
            }

            item(key = "alerts", contentType = "settingsCard") {
                EntranceItem(index = 3) {
                    GlassCard(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
                            SettingsHeader(
                                icon = Icons.Rounded.Notifications,
                                title = stringResource(R.string.v211_alerts_title),
                            )
                            Spacer(Modifier.height(14.dp))
                            SettingsToggleRow(
                                title = stringResource(R.string.v211_island_toggle_title),
                                subtitle = stringResource(R.string.v211_island_toggle_sub),
                                checked = state.islandAlertsEnabled,
                                onCheckedChange = onIslandAlertsChange,
                            )
                            Spacer(Modifier.height(14.dp))
                            SettingsToggleRow(
                                title = stringResource(R.string.v212_malware_sound_title),
                                subtitle = stringResource(R.string.v212_malware_sound_sub),
                                checked = state.malwareSoundEnabled,
                                onCheckedChange = onMalwareSoundChange,
                            )
                            Spacer(Modifier.height(14.dp))
                            SettingsToggleRow(
                                title = stringResource(R.string.v212_malware_vibration_title),
                                subtitle = stringResource(R.string.v212_malware_vibration_sub),
                                checked = state.malwareVibrationEnabled,
                                onCheckedChange = onMalwareVibrationChange,
                            )
                            Spacer(Modifier.height(10.dp))
                            Text(
                                text = stringResource(R.string.v212_malware_alerts_note),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            item(key = "scan-schedule", contentType = "settingsCard") {
                EntranceItem(index = 4) {
                    GlassCard(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
                            SettingsHeader(
                                icon = Icons.Rounded.Schedule,
                                title = stringResource(R.string.v211_scan_interval_title),
                            )
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = stringResource(
                                    R.string.v211_scan_interval_sub,
                                    state.scanIntervalDays,
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(14.dp))
                            // FlowRow (v2.1.2): chips wrap as whole
                            // chips on narrow screens / large fonts —
                            // the plain Row squeezed "Every 30 days"
                            // into vertical letter-by-letter text.
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                com.appcontrol.pro.v2.engine.ScanSchedule
                                    .INTERVAL_OPTIONS.forEach { days ->
                                        SettingsChip(
                                            selected = state.scanIntervalDays == days,
                                            label = stringResource(
                                                R.string.v211_scan_interval_days_fmt,
                                                days,
                                            ),
                                            onClick = { onScanIntervalChange(days) },
                                        )
                                    }
                            }
                        }
                    }
                }
            }

            // Advanced options sit under one plain header
            // (Jit, 19:08 IST): most people never need them,
            // and nothing is removed.
            item(key = "advanced-header", contentType = "settingsCard") {
                EntranceItem(index = 4) {
                    SectionHeader(
                        title = stringResource(R.string.v217_settings_advanced_title),
                    )
                    Text(
                        text = stringResource(R.string.v217_settings_advanced_sub),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            item(key = "sensitivity", contentType = "settingsCard") {
                EntranceItem(index = 4) {
                    SensitivityCard(
                        sensitivity = state.sensitivity,
                        onSensitivityChange = onSensitivityChange,
                    )
                }
            }

            item(key = "sources-header", contentType = "settingsCard") {
                EntranceItem(index = 5) {
                    SourcesHeaderCard(
                        feedsRefreshing = state.feedsRefreshing,
                        onRefreshFeeds = onRefreshFeeds,
                    )
                }
            }

            // One list item per feed (v2.1.4): the old single
            // mega-card was taller than the viewport, so the
            // list top clipped mid-line and left stray text
            // fragments ("r/"). Short items plus the card
            // spacing keep the viewport edge in clean gaps.
            items(
                state.feedSources,
                key = { source ->
                    "feed-" + source.feedId.ifBlank { source.name }
                },
                contentType = { "settingsCard" },
            ) { source ->
                EntranceItem(index = 6) {
                    FeedSourceCard(
                        source = source,
                        feedsRefreshing = state.feedsRefreshing,
                        onRefreshFeeds = onRefreshFeeds,
                    )
                }
            }

            item(key = "sources-dbip", contentType = "settingsCard") {
                Text(
                    text = stringResource(R.string.v214g_dbip_credit),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
            }

            item(key = "sources-db", contentType = "settingsCard") {
                EntranceItem(index = 7) {
                    OfflineDbCard(state = state)
                }
            }

            if (state.ignoredApps.isNotEmpty()) {
                item(key = "ignored", contentType = "settingsCard") {
                    EntranceItem(index = 6) {
                        IgnoredAppsCard(
                            ignoredApps = state.ignoredApps,
                            onUnignoreApp = onUnignoreApp,
                        )
                    }
                }
            }

            item(key = "limits", contentType = "settingsCard") {
                EntranceItem(index = 7) {
                GlassCard(modifier = Modifier.fillMaxWidth()) {
                    Column {
                        val limitsMotionScale = rememberMotionScale()
                        val limitsInteraction = remember { MutableInteractionSource() }
                        val limitsRotation by animateFloatAsState(
                            targetValue = if (limitsExpanded) 180f else 0f,
                            animationSpec = motionSpring(
                                MotionTokens.GentleSpring,
                                limitsMotionScale,
                            ),
                            label = "limitsChevron",
                        )
                        val limitsStateDescription = stringResource(
                            if (limitsExpanded) R.string.v2_collapse else R.string.v2_expand,
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 64.dp)
                                .semantics { stateDescription = limitsStateDescription }
                                .pressScale(scale = 0.99f, interactionSource = limitsInteraction)
                                .clickable(
                                    interactionSource = limitsInteraction,
                                    indication = null,
                                    role = Role.Button,
                                ) { limitsExpanded = !limitsExpanded }
                                .padding(20.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(38.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Info,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(21.dp),
                                )
                            }
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = stringResource(R.string.v2_limits_title),
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Spacer(Modifier.height(1.dp))
                                Text(
                                    text = stringResource(R.string.v2_limits_sub),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            Box(
                                modifier = Modifier
                                    .size(34.dp)
                                    .clip(CircleShape)
                                    .background(
                                        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                    ),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ExpandMore,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier
                                        .size(22.dp)
                                        .graphicsLayer { rotationZ = limitsRotation },
                                )
                            }
                        }
                        AnimatedVisibility(
                            visible = limitsExpanded,
                            enter = fadeIn(
                                motionTween(MotionTokens.DurationStandard, limitsMotionScale),
                            ) + expandVertically(motionSpringSize(limitsMotionScale),
                            ),
                            exit = fadeOut(
                                motionTween(MotionTokens.DurationFast, limitsMotionScale),
                            ) + shrinkVertically(
                                motionTween(MotionTokens.DurationFast, limitsMotionScale),
                            ),
                        ) {
                            Column(
                                modifier = Modifier.padding(
                                    start = 20.dp,
                                    end = 20.dp,
                                    bottom = 20.dp,
                                ),
                            ) {
                                androidx.compose.material3.HorizontalDivider(
                                    color = MaterialTheme.colorScheme.outlineVariant,
                                )
                                Spacer(Modifier.height(12.dp))
                                LimitText(stringResource(R.string.v2_limit_not_antivirus))
                                LimitText(stringResource(R.string.v2_limit_shizuku))
                                LimitText(stringResource(R.string.v2_limit_metered))
                                LimitText(stringResource(R.string.v2_limit_dns))
                                LimitText(stringResource(R.string.v2_limit_tracking))
                                LimitText(stringResource(R.string.v2_limit_geoip))
                            }
                        }
                    }
                }
                }
            }

            // v2.1.8 (Jit): Permanent Delete lives on the
            // dashboard again — no Settings placement.

            item(key = "problem-report", contentType = "settingsCard") {
                EntranceItem(index = 7) {
                    ProblemReportCard()
                }
            }

            item(key = "about", contentType = "settingsCard") {
                EntranceItem(index = 8) {
                GlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    tint = CardTints.dns().container,
                ) {
                    // v2.1.3 minimal About (Jit): small shield mark
                    // beside the dual brand, one short tagline,
                    // version pill + two chips. Nothing more.
                    Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(52.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(
                                        MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                                    ),
                                contentAlignment = Alignment.Center,
                            ) {
                                Image(
                                    painter = painterResource(
                                        id = R.drawable.amar_security_shield,
                                    ),
                                    contentDescription = null,
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier.size(38.dp),
                                )
                            }
                            Spacer(Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = stringResource(R.string.app_name),
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                                Spacer(Modifier.height(1.dp))
                                Text(
                                    text = stringResource(R.string.companion_brand),
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = 0.4.sp,
                                    color = MaterialTheme.colorScheme.primary,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            }
                        }
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = stringResource(R.string.v213h_about_tagline),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(12.dp))
                        // Version pill + chips share one wrapping
                        // row: tidy on narrow screens and large
                        // fonts, never squeezed.
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .background(MaterialTheme.colorScheme.primaryContainer)
                                    .padding(horizontal = 12.dp, vertical = 5.dp),
                            ) {
                                Text(
                                    text = stringResource(
                                        R.string.about_version_pill_fmt,
                                        state.versionName,
                                        state.versionCode,
                                    ),
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            }
                            AboutChip(stringResource(R.string.about_chip_no_ads))
                            AboutChip(stringResource(R.string.about_chip_no_telemetry))
                        }
                    }
                }
                }
            }
        }
    }
}

@Composable
private fun AboutChip(text: String) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
            .padding(horizontal = 10.dp, vertical = 5.dp),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            softWrap = false,
            // Ellipsis instead of hard clip if a label ever
            // outgrows the chip at large font scale (v2.1.4).
            overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun SensitivityCard(
    sensitivity: com.appcontrol.pro.v2.behavior.Sensitivity,
    onSensitivityChange: (com.appcontrol.pro.v2.behavior.Sensitivity) -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
            SettingsHeader(
                icon = Icons.Rounded.MonitorHeart,
                title = stringResource(R.string.v2_sensitivity_title),
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.v2_sensitivity_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            // FlowRow so long Bengali labels wrap instead of squeezing.
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                SettingsChip(
                    selected = sensitivity == com.appcontrol.pro.v2.behavior.Sensitivity.LOW,
                    label = stringResource(R.string.v2_sensitivity_low),
                    onClick = { onSensitivityChange(com.appcontrol.pro.v2.behavior.Sensitivity.LOW) },
                )
                SettingsChip(
                    selected = sensitivity == com.appcontrol.pro.v2.behavior.Sensitivity.NORMAL,
                    label = stringResource(R.string.v2_sensitivity_normal),
                    onClick = { onSensitivityChange(com.appcontrol.pro.v2.behavior.Sensitivity.NORMAL) },
                )
                SettingsChip(
                    selected = sensitivity == com.appcontrol.pro.v2.behavior.Sensitivity.HIGH,
                    label = stringResource(R.string.v2_sensitivity_high),
                    onClick = { onSensitivityChange(com.appcontrol.pro.v2.behavior.Sensitivity.HIGH) },
                )
            }
        }
    }
}

/**
 * Feed attribution line (v2.1.4): the stored attribution ends with
 * a raw URL — show the credit text and a small "View source"
 * button that opens the link, instead of the bare URL.
 */
@Composable
private fun AttributionLine(attribution: String) {
    val uriHandler = androidx.compose.ui.platform.LocalUriHandler.current
    val url = attribution.substringAfterLast(' ', "")
        .takeIf { it.startsWith("http://") || it.startsWith("https://") }
    val credit = if (url != null) {
        attribution.removeSuffix(url).trimEnd()
    } else {
        attribution
    }
    Column {
        Text(
            text = credit,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (url != null) {
            TextButton(
                onClick = { runCatching { uriHandler.openUri(url) } },
                modifier = Modifier.heightIn(min = 48.dp),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(
                    horizontal = 4.dp,
                ),
            ) {
                Text(
                    text = stringResource(R.string.v214g_feed_view_source),
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }
    }
}

/**
 * Sources header (v2.1.4): title, plain explanation and the
 * "Update now" action up front, so refreshing never needs a
 * scroll past every feed first.
 */
@Composable
private fun SourcesHeaderCard(
    feedsRefreshing: Boolean,
    onRefreshFeeds: () -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
            SettingsHeader(
                icon = Icons.Rounded.Shield,
                title = stringResource(R.string.v2_sources_title),
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.v2_sources_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            MintButton(
                text = stringResource(R.string.v2_sources_refresh),
                onClick = onRefreshFeeds,
                loading = feedsRefreshing,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

/**
 * One feed source as a compact card (v2.1.4): name, updated
 * time + entry count, next check and credit — readable at a
 * glance. A failed feed shows the plain failure line in red
 * with a compact Retry (48dp touch target).
 */
@Composable
private fun FeedSourceCard(
    source: FeedSourceUi,
    feedsRefreshing: Boolean,
    onRefreshFeeds: () -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = source.name,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                if (source.failed) {
                    // Retry runs the same full refresh as
                    // "Update now" (per-feed gates such as
                    // Spamhaus 24 h still apply inside).
                    TextButton(
                        onClick = onRefreshFeeds,
                        enabled = !feedsRefreshing,
                        modifier = Modifier.heightIn(min = 48.dp),
                        contentPadding = androidx.compose.foundation.layout.PaddingValues(
                            horizontal = 8.dp,
                        ),
                    ) {
                        Text(
                            text = stringResource(R.string.v213_feed_retry),
                            style = MaterialTheme.typography.labelLarge,
                        )
                    }
                }
            }
            Text(
                text = source.statusLabel,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = if (source.failed) {
                    FontWeight.SemiBold
                } else {
                    FontWeight.Normal
                },
                color = if (source.failed) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.primary
                },
            )
            if (source.detailLabel.isNotBlank()) {
                Text(
                    text = source.detailLabel,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(2.dp))
            AttributionLine(source.attribution)
        }
    }
}

/**
 * The offline database gets its own card (v2.1.4): one mega
 * card with feeds + database + credits was hard to scan.
 */
@Composable
private fun OfflineDbCard(state: SettingsUiState) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
            // v2.1 offline detection database (automatic updates; no controls).
            Text(
                text = stringResource(R.string.v21_sources_offline_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.v21_sources_offline_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(6.dp))
            // v2.1.3 database visibility: last automatic update
            // (date + time), last check, next automatic update due,
            // signature count and trusted-apps freshness — plainly,
            // one fact per line.
            val signatureLabel = remember(state.offlineSignatureCount) {
                java.text.NumberFormat.getIntegerInstance()
                    .format(state.offlineSignatureCount)
            }
            if (state.offlineDbUpdating) {
                Text(
                    text = stringResource(R.string.v21_sources_offline_updating),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
                Spacer(Modifier.height(2.dp))
            }
            if (state.offlineDbUpdatedMs > 0) {
                Text(
                    text = stringResource(
                        R.string.v213_db_status_fmt,
                        signatureLabel,
                        dateTimeLabel(state.offlineDbUpdatedMs),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                Text(
                    text = stringResource(R.string.v213_db_never_updated),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (state.offlineDbCheckedMs > 0 &&
                state.offlineDbCheckedMs != state.offlineDbUpdatedMs
            ) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = stringResource(
                        R.string.v213_db_last_checked_fmt,
                        dateTimeLabel(state.offlineDbCheckedMs),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(2.dp))
            val nextDueText = if (com.appcontrol.pro.v2.offline.OfflineDbSchedule.isDue(
                    state.offlineDbNextDueMs,
                    System.currentTimeMillis(),
                )
            ) {
                stringResource(R.string.v213_db_next_update_due)
            } else {
                stringResource(
                    R.string.v213_db_next_update_fmt,
                    dateTimeLabel(state.offlineDbNextDueMs),
                )
            }
            Text(
                text = nextDueText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (state.offlineTrustedCount > 0) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (state.offlineTrustedListVersion.isNotBlank()) {
                        stringResource(
                            R.string.v213_db_trusted_fmt,
                            state.offlineTrustedCount,
                            state.offlineTrustedListVersion,
                        )
                    } else {
                        stringResource(
                            R.string.v213_db_trusted_noversion_fmt,
                            state.offlineTrustedCount,
                        )
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (state.offlinePackVersion.isNotBlank()) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = stringResource(
                        R.string.v213_db_pack_fmt,
                        state.offlinePackVersion,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            state.offlineDbError?.takeIf { it.isNotBlank() }?.let {
                Spacer(Modifier.height(2.dp))
                // Plain wording (v2.1.4): the stored error is raw
                // exception text — never show it to the user.
                Text(
                    text = stringResource(R.string.v214g_db_update_failed_plain),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            Spacer(Modifier.height(6.dp))
            listOf(
                R.string.v21_source_eset,
                R.string.v21_source_amnesty,
                R.string.v21_source_echap,
                R.string.v21_source_amar,
                R.string.v21_source_yarax,
            ).forEach { sourceRes ->
                LimitText(stringResource(sourceRes))
            }
        }
    }
}

/** Locale date + time for update timestamps, e.g. "8 Dec 2026, 7:42 AM". */
private fun dateTimeLabel(ms: Long): String =
    java.text.DateFormat.getDateTimeInstance(
        java.text.DateFormat.MEDIUM,
        java.text.DateFormat.SHORT,
    ).format(java.util.Date(ms))

@Composable
private fun IgnoredAppsCard(
    ignoredApps: List<com.appcontrol.pro.ui.v2.state.IgnoredAppUi>,
    onUnignoreApp: (String) -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp)) {
            SettingsHeader(
                icon = Icons.Rounded.VisibilityOff,
                title = stringResource(R.string.v2_ignored_title),
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.v2_ignored_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(10.dp))
            ignoredApps.forEachIndexed { index, app ->
                if (index > 0) {
                    HorizontalDivider(
                        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
                        modifier = Modifier.padding(vertical = 6.dp),
                    )
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 56.dp)
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    AppIcon(packageName = app.packageName, appName = app.label, size = 40.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = app.label,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = app.packageName,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    val restoreInteraction = remember { MutableInteractionSource() }
                    TextButton(
                        onClick = { onUnignoreApp(app.packageName) },
                        interactionSource = restoreInteraction,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .pressScale(interactionSource = restoreInteraction),
                    ) { Text(stringResource(R.string.v2_ignored_restore)) }
                }
            }
        }
    }
}

/**
 * Filter chip with spring press feedback (shared interaction source).
 *
 * v2.1.2 wrap fix — the shared chip behind every Settings chip row
 * (language, theme, scan interval, sensitivity):
 *  - the label is single-line with soft-wrap off, so it can never
 *    break letter-by-letter when space is tight;
 *  - the leading check lives in a fixed 17 dp slot (faded/scaled via
 *    a layer), so selecting a chip never changes its width and
 *    squeezes its neighbours. Rows additionally use FlowRow so whole
 *    chips wrap instead of text.
 */
@Composable
private fun SettingsChip(
    selected: Boolean,
    label: String,
    onClick: () -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    val motionScale = rememberMotionScale()
    val checkProgress by animateFloatAsState(
        targetValue = if (selected) 1f else 0f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "chipCheck",
    )
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = {
            Text(
                text = label,
                maxLines = 1,
                softWrap = false,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
            )
        },
        leadingIcon = {
            Box(
                modifier = Modifier.size(17.dp),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    modifier = Modifier
                        .size(17.dp)
                        .graphicsLayer {
                            alpha = checkProgress.coerceIn(0f, 1f)
                            val s = 0.5f + 0.5f * checkProgress.coerceIn(0f, 1f)
                            scaleX = s
                            scaleY = s
                        },
                )
            }
        },
        interactionSource = interaction,
        modifier = Modifier
            .heightIn(min = V2DesignTokens.MinTouchTarget)
            .pressScale(scale = 0.94f, interactionSource = interaction),
    )
}

/**
 * One settings toggle row (v2.1.1 polish): inset well, ≥56 dp tall, a
 * single toggleable node with Role.Switch so TalkBack announces one
 * switch instead of a row plus a switch. Press feedback springs the
 * whole well; the Switch itself is display-only (onCheckedChange null)
 * because the row owns the toggle.
 */
@Composable
private fun SettingsToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true,
) {
    val interaction = remember { MutableInteractionSource() }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .semantics(mergeDescendants = true) {}
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))
            .pressScale(scale = 0.99f, haptic = enabled, interactionSource = interaction)
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Switch,
                interactionSource = interaction,
                indication = null,
                onValueChange = onCheckedChange,
            )
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurface.copy(alpha = 0.5f)
                },
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurfaceVariant
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f)
                },
            )
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = null,
            enabled = enabled,
            colors = com.appcontrol.pro.ui.v2.components.v2SwitchColors(),
        )
    }
}

@Composable
private fun SettingsHeader(icon: androidx.compose.ui.graphics.vector.ImageVector, title: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        // Icon in a soft mint chip — same visual grammar as the
        // dashboard tiles and entries.
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(21.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun LimitText(text: String) {
    Row(modifier = Modifier.padding(vertical = 5.dp)) {
        // Mint dot aligned to the first text line.
        Box(
            modifier = Modifier
                .padding(top = 7.dp)
                .size(6.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall.copy(lineHeight = 19.sp),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF101715, heightDp = 1000)
@Composable
private fun SettingsPreview() {
    AmarV2Theme {
        SettingsScreen(
            state = SettingsUiState(),
            onBack = {},
            onLanguageChange = {},
            onThemeModeChange = {},
            onIslandAlertsChange = {},
            onMalwareSoundChange = {},
            onMalwareVibrationChange = {},
            onScanIntervalChange = {},
            onSensitivityChange = {},
            onRefreshFeeds = {},
            onUnignoreApp = {},
        )
    }
}
