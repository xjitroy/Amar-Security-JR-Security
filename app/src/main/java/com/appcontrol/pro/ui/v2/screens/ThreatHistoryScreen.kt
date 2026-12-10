package com.appcontrol.pro.ui.v2.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bookmark
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.HistoryDayGroup
import com.appcontrol.pro.ui.v2.HistoryFilter
import com.appcontrol.pro.ui.v2.HistoryPoints
import com.appcontrol.pro.ui.v2.HistoryPresentation
import com.appcontrol.pro.ui.v2.HistoryStatus
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EmptyState
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens
import com.appcontrol.pro.ui.v2.theme.innerGeometry
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import java.text.DateFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Threat History (v2.1.4 redesign, Worker I — Jit 8 Dec 2026:
 * "Fix the entire History structure — History has become
 * messy/odd").
 *
 * Clean, structured, plain language:
 *  - chronological, newest first, grouped under clear date
 *    headers (Today / Yesterday / a specific date),
 *  - each row: app icon + app name, what was found in plain
 *    words (Worker D's [com.appcontrol.pro.ui.v2.PlainThreatLanguage]
 *    label + plain capability, e.g. "Risky permissions: draw
 *    over other apps"), a clear status chip (Active / Resolved
 *    / Deleted / Marked non-threat / Ignored / Contained), one
 *    clean timestamp (the date lives in the group header, the
 *    row shows the time — no relative-time strings, no
 *    duplicated full dates) and the score effect in simple
 *    terms ("−60 points" / "Points restored"),
 *  - no dashboard score-path copy ("Fix 1 issue to reach 100")
 *    and no technical scoring breakdowns on rows — technical
 *    detail stays inside the tap-through recorded details,
 *  - simple filter chips (All / Malware / Warnings /
 *    Resolved); tapping any row opens its recorded details
 *    (original evidence + outcome, the v2.1.3 deep-link fix),
 *  - Danger Mode deletions and containments appear here with
 *    Deleted / Contained status + timestamp, same row model.
 *
 * Grouping, filtering, status and points come from the pure
 * [HistoryPresentation] model (unit-tested); this screen only
 * renders it, in Halo ×
 * light/dark via the shared geometry + tokens, list-first.
 *
 * Test tags (Worker C render verification):
 *  - history_filter_all / history_filter_malware /
 *    history_filter_warnings / history_filter_resolved
 *  - history_date_header (one per date group)
 *  - history_row (one per record row)
 *  - history_row_status (the status chip inside a row)
 *  - history_empty / history_filter_empty
 */
@Composable
fun ThreatHistoryScreen(
    entries: List<DangerHistoryEntry>,
    onEntryTap: (DangerHistoryEntry) -> Unit,
    onBack: () -> Unit,
    /**
     * Revokes an allow-decision from its History row
     * ("Block again"): re-blocks the destination in the
     * decision store and returns the record to Active.
     */
    onRevokeAllow: (DangerHistoryEntry) -> Unit = {},
    /** v2.1.7: weekly summary moved here from the dashboard. */
    weeklyBlocked: Int = 0,
    weeklyReviews: Int = 0,
    weeklyMalware: Int = 0,
) {
    V2ScreenScaffold(
        title = stringResource(R.string.v211_history_title),
        subtitle = stringResource(R.string.v217_history_subtitle),
        onBack = onBack,
    ) { padding ->
        if (entries.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                GlassCard(modifier = Modifier.fillMaxWidth().testTag("history_empty")) {
                    EmptyState(
                        icon = Icons.Rounded.History,
                        title = stringResource(R.string.v211_history_title),
                        message = stringResource(R.string.v211_history_empty),
                    )
                }
            }
            return@V2ScreenScaffold
        }

        var filterName by rememberSaveable { mutableStateOf(HistoryFilter.ALL.name) }
        val filter = HistoryFilter.valueOf(filterName)
        val nowMs = remember(entries) { System.currentTimeMillis() }
        val timeZone = remember { TimeZone.getDefault() }
        val counts = remember(entries) { HistoryPresentation.counts(entries) }
        val pointsById = remember(entries) { HistoryPresentation.pointsById(entries) }
        val filtered = remember(entries, filter) {
            HistoryPresentation.filter(entries, filter)
        }
        // Active problems pinned at the top (Jit, 9 Dec 2026):
        // never buried among routine safe-check rows. Pinned
        // entries leave the day groups (no duplicates).
        val pinned = remember(filtered) {
            HistoryPresentation.activeEntries(filtered)
        }
        val groups = remember(filtered, pinned, nowMs) {
            val pinnedIds = pinned.map { it.id }.toSet()
            HistoryPresentation.groupByDay(
                filtered.filterNot { it.id in pinnedIds },
                nowMs,
                timeZone,
            )
        }
        var expandedSafeDays by rememberSaveable {
            mutableStateOf<Set<Long>>(emptySet())
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            WeeklySummaryCard(
                blocked = weeklyBlocked,
                reviews = weeklyReviews,
                malware = weeklyMalware,
                onOpenHistory = {},
                showChevron = false,
            )
            Spacer(Modifier.height(V2DesignTokens.SpaceMd))
            HistoryFilterRow(
                selected = filter,
                counts = counts,
                onSelect = { filterName = it.name },
            )
            Spacer(Modifier.height(V2DesignTokens.SpaceMd))
            if (groups.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .testTag("history_filter_empty"),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(
                            V2DesignTokens.SpaceMd,
                        ),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.v214i_history_filter_empty,
                            ),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        TextButton(
                            onClick = { filterName = HistoryFilter.ALL.name },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("history_filter_show_all"),
                        ) {
                            Text(stringResource(R.string.v214i_show_all))
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .testTag("history_list"),
                    verticalArrangement = Arrangement.spacedBy(V2DesignTokens.SpaceSm),
                ) {
                    if (pinned.isNotEmpty()) {
                        item(
                            key = "pinned-header",
                            contentType = "historyPinnedHeader",
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = V2DesignTokens.SpaceSm, bottom = 2.dp)
                                    .testTag("history_pinned_header"),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = ScoreColors.Critical,
                                    modifier = Modifier.size(20.dp),
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = stringResource(
                                        R.string.v215_history_attention_fmt,
                                        pinned.size,
                                    ),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = ScoreColors.Critical,
                                )
                            }
                        }
                        items(
                            pinned,
                            key = { "pinned-${it.id}" },
                            contentType = { "historyPinnedEntry" },
                        ) { entry ->
                            ActiveProblemCard(
                                entry = entry,
                                rowData = remember(entry, pointsById) {
                                    HistoryPresentation.rowDataOf(
                                        entry,
                                        pointsById[entry.id] ?: HistoryPoints.None,
                                    )
                                },
                                onReview = { onEntryTap(entry) },
                                modifier = Modifier.animateItem(),
                            )
                        }
                    }
                    for (group in groups) {
                        item(
                            key = "header-${group.dayStartMs}",
                            contentType = "historyDateHeader",
                        ) {
                            HistoryDateHeader(group)
                        }
                        val (dayRows, daySafe) = HistoryPresentation.daySections(group)
                        items(
                            dayRows,
                            key = { it.id },
                            contentType = { "historyEntry" },
                        ) { entry ->
                            HistoryEntryRow(
                                entry = entry,
                                rowData = remember(entry, pointsById) {
                                    HistoryPresentation.rowDataOf(
                                        entry,
                                        pointsById[entry.id] ?: HistoryPoints.None,
                                    )
                                },
                                onClick = { onEntryTap(entry) },
                                onRevokeAllow = { onRevokeAllow(entry) },
                                modifier = Modifier.animateItem(),
                            )
                        }
                        if (daySafe.isNotEmpty()) {
                            val expanded = group.dayStartMs in expandedSafeDays
                            item(
                                key = "safe-group-${group.dayStartMs}",
                                contentType = "historySafeGroup",
                            ) {
                                SafeChecksGroupHeader(
                                    count = daySafe.size,
                                    expanded = expanded,
                                    onToggle = {
                                        expandedSafeDays = if (expanded) {
                                            expandedSafeDays - group.dayStartMs
                                        } else {
                                            expandedSafeDays + group.dayStartMs
                                        }
                                    },
                                )
                            }
                            if (expanded) {
                                items(
                                    daySafe,
                                    key = { it.id },
                                    contentType = { "historyEntry" },
                                ) { entry ->
                                    HistoryEntryRow(
                                        entry = entry,
                                        rowData = remember(entry, pointsById) {
                                            HistoryPresentation.rowDataOf(
                                                entry,
                                                pointsById[entry.id] ?: HistoryPoints.None,
                                            )
                                        },
                                        onClick = { onEntryTap(entry) },
                                        onRevokeAllow = { onRevokeAllow(entry) },
                                        modifier = Modifier.animateItem(),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HistoryFilterRow(
    selected: HistoryFilter,
    counts: Map<HistoryFilter, Int>,
    onSelect: (HistoryFilter) -> Unit,
) {
    val chips = listOf(
        HistoryFilter.ALL to (R.string.v214i_filter_all to "history_filter_all"),
        HistoryFilter.MALWARE to (R.string.v214i_filter_malware to "history_filter_malware"),
        HistoryFilter.WARNINGS to (R.string.v214i_filter_warnings to "history_filter_warnings"),
        HistoryFilter.RESOLVED to (R.string.v214i_filter_resolved to "history_filter_resolved"),
    )
    // FlowRow wrap (checker I-3): every filter stays visible
    // at 320 dp instead of scrolling off-screen.
    androidx.compose.foundation.layout.FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(V2DesignTokens.SpaceSm),
        verticalArrangement = Arrangement.spacedBy(V2DesignTokens.SpaceXs),
    ) {
        for ((filter, labelAndTag) in chips) {
            val (labelRes, tag) = labelAndTag
            FilterChip(
                selected = selected == filter,
                onClick = { onSelect(filter) },
                label = {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(stringResource(labelRes))
                        Text(
                            text = (counts[filter] ?: 0).toString(),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag(tag),
            )
        }
    }
}

@Composable
private fun HistoryDateHeader(group: HistoryDayGroup) {
    val label = when (group.daysAgo) {
        0 -> stringResource(R.string.v214i_history_today)
        1 -> stringResource(R.string.v214i_history_yesterday)
        else -> {
            // In-app language locale (checker I-4), not the
            // phone's system locale.
            val appLocale = androidx.compose.ui.platform.LocalConfiguration
                .current.locales[0] ?: java.util.Locale.getDefault()
            remember(group.dayStartMs, appLocale) {
                SimpleDateFormat("EEE, d MMM yyyy", appLocale)
                    .format(Date(group.dayStartMs))
            }
        }
    }
    Text(
        text = label,
        style = MaterialTheme.typography.labelLarge,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = V2DesignTokens.SpaceSm, bottom = 2.dp)
            .testTag("history_date_header"),
    )
}


/**
 * Pinned active problem (Jit, 9 Dec 2026): prominent ⚠ card at
 * the top of History with the action on the card — Review
 * opens the recorded details where Fix / Mark non-threat live.
 */
@Composable
private fun ActiveProblemCard(
    entry: DangerHistoryEntry,
    rowData: HistoryPresentation.RowData,
    onReview: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val isDark = LocalGlassTokens.current.isDark
    val geometry = innerGeometry()
    GlassCard(
        modifier = modifier.fillMaxWidth().testTag("history_active_card"),
        shape = geometry.compactCardShape(),
        onClick = onReview,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = geometry.listItemPaddingH,
                    vertical = geometry.listItemPaddingV,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            HistoryLeading(entry, rowData, isDark)
            Spacer(Modifier.width(V2DesignTokens.SpaceMd))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = rowData.appName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = if (rowData.appNameIsPackage) 1 else 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(4.dp))
                HistoryStatusChip(rowData.status, rowData.isMalware, isDark)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = plainFindingLine(rowData, entry.title),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = historyMetaLine(rowData),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(V2DesignTokens.SpaceSm))
            Button(
                onClick = onReview,
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag("history_active_review"),
            ) {
                Text(stringResource(R.string.v215_history_review_action))
            }
        }
    }
}

/**
 * One day's routine safe checks as a single collapsible row
 * (Jit, 9 Dec 2026): "N checks · all safe" — full detail on
 * expand, problems never buried under routine rows.
 */
@Composable
private fun SafeChecksGroupHeader(
    count: Int,
    expanded: Boolean,
    onToggle: () -> Unit,
) {
    val geometry = innerGeometry()
    GlassCard(
        modifier = Modifier.fillMaxWidth().testTag("history_safe_group"),
        shape = geometry.compactCardShape(),
        onClick = onToggle,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .padding(
                    horizontal = geometry.listItemPaddingH,
                    vertical = geometry.listItemPaddingV,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = Icons.Rounded.CheckCircle,
                contentDescription = null,
                tint = ScoreColors.goodText(LocalGlassTokens.current.isDark),
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = stringResource(R.string.v215_history_safe_group_fmt, count),
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            Icon(
                imageVector = if (expanded) {
                    Icons.Rounded.ExpandLess
                } else {
                    Icons.Rounded.ExpandMore
                },
                contentDescription = stringResource(
                    if (expanded) {
                        R.string.v215_section_collapse
                    } else {
                        R.string.v215_section_expand
                    },
                ),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/**
 * One history record, compact and structured (v2.1.4):
 * app icon + name, the plain finding, one clean timestamp
 * with the simple score effect, and the status chip. Several
 * rows fit per screen; nothing technical renders here.
 */
@Composable
private fun HistoryEntryRow(
    entry: DangerHistoryEntry,
    rowData: HistoryPresentation.RowData,
    onClick: () -> Unit,
    onRevokeAllow: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val isDark = LocalGlassTokens.current.isDark
    val geometry = innerGeometry()
    val finding = plainFindingLine(rowData, entry.title)
    val meta = historyMetaLine(rowData)
    GlassCard(
        modifier = modifier.fillMaxWidth().testTag("history_row"),
        shape = geometry.compactCardShape(),
        onClick = onClick,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = V2DesignTokens.RowMinHeight)
                .padding(
                    horizontal = geometry.listItemPaddingH,
                    vertical = geometry.listItemPaddingV,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            HistoryLeading(entry, rowData, isDark)
            Spacer(Modifier.width(V2DesignTokens.SpaceMd))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = rowData.appName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    // Two lines for real labels (v2.1.4 Worker B);
                    // a bare package name stays on ONE line with
                    // clean ellipsis — never a mid-word wrap
                    // (Jit, 9 Dec 2026).
                    maxLines = if (rowData.appNameIsPackage) 1 else 2,
                    overflow = TextOverflow.Ellipsis,
                )
                // Status chip on its own line (v2.1.4 Worker B):
                // long Bengali status labels neither truncate nor
                // squeeze the app name.
                Spacer(Modifier.height(4.dp))
                HistoryStatusChip(rowData.status, rowData.isMalware, isDark)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = finding,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = meta,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    // Two lines (checker I-5): the points suffix
                    // must not clip at 320 dp / font-scale 1.3.
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                if (rowData.canRevokeAllow) {
                    // Allow-decision revoke: one quiet text
                    // action on the row itself — no clutter,
                    // 48 dp touch target, decision-store backed.
                    androidx.compose.material3.TextButton(
                        onClick = onRevokeAllow,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("history_row_revoke"),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Lock,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.v214i_revoke_allow))
                    }
                }
            }
            Spacer(Modifier.width(2.dp))
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = stringResource(R.string.v214g_history_open_cd),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

/**
 * Plain finding line: Worker D's plain label plus the first
 * plain capability phrase when the finding has one
 * ("Risky permissions: draw over other apps"). Falls back to
 * the stored title only when a label key cannot resolve.
 */
@Composable
private fun plainFindingLine(
    rowData: HistoryPresentation.RowData,
    fallbackTitle: String,
): String {
    // Allow-decision rows read as the decision itself:
    // "Allowed risky connection · <domain>".
    rowData.allowedDestination?.let { destination ->
        return stringResource(R.string.v214i_finding_allowed_fmt, destination)
    }
    // Clean install/update checks read as the check outcome:
    // "New app checked · Safe" / "App update checked · Safe".
    rowData.checkedSafeUpdate?.let { isUpdate ->
        return stringResource(
            if (isUpdate) {
                R.string.v214i_finding_checked_update
            } else {
                R.string.v214i_finding_checked_new
            },
        )
    }
    val label = resolvePlainKey(rowData.labelKey) ?: return fallbackTitle
    val capability = rowData.capabilityKey?.let { resolvePlainKey(it) }
    return if (capability != null) {
        stringResource(R.string.v214i_finding_with_cap_fmt, label, capability)
    } else {
        label
    }
}

/** Resolves a PlainThreatLanguage string key in the in-app language. */
@Composable
private fun resolvePlainKey(key: String): String? {
    val context = LocalContext.current
    val resId = remember(key) {
        context.resources.getIdentifier(key, "string", context.packageName)
    }
    return if (resId != 0) stringResource(resId) else null
}

/**
 * The row's one clean timestamp, worded by what happened
 * ("Detected 9:24 AM", "Deleted 9:24 AM") with the simple
 * score effect appended where relevant. The date itself is
 * shown once — in the group header above the row.
 */
@Composable
private fun historyMetaLine(rowData: HistoryPresentation.RowData): String {
    // In-app language locale (checker I-4), not the phone's
    // system locale — same rule as the date group headers.
    val appLocale = androidx.compose.ui.platform.LocalConfiguration
        .current.locales[0] ?: java.util.Locale.getDefault()
    val timeLabel = remember(rowData.eventMs, appLocale) {
        DateFormat.getTimeInstance(DateFormat.SHORT, appLocale)
            .format(Date(rowData.eventMs))
    }
    // Role 5 I-1: the status chip already states the outcome
    // ("Deleted"); the meta line carries the time only, so the
    // two never duplicate the same verb.
    val base = timeLabel
    return when (val points = rowData.points) {
        is HistoryPoints.Deducted ->
            base + " · " + stringResource(R.string.v214i_points_deducted_fmt, points.points)
        HistoryPoints.Restored ->
            base + " · " + stringResource(R.string.v214i_points_restored)
        HistoryPoints.None -> base
    }
}

/**
 * History row leading visual: the real app icon (shared
 * [AppIcon] loader with its letter fallback for uninstalled
 * apps — Danger Mode deletions included) plus a small status
 * badge in the threat color language — red malware, yellow
 * warning, calm green resolved/deleted/non-threat, amber
 * contained, neutral ignored — in both light and dark themes.
 * Device-posture entries have no app package and keep the
 * severity icon tile.
 */
@Composable
private fun HistoryLeading(
    entry: DangerHistoryEntry,
    rowData: HistoryPresentation.RowData,
    isDark: Boolean,
) {
    val (badgeIcon, badgeColor, badgeCdRes) = when (rowData.status) {
        HistoryStatus.ACTIVE -> if (rowData.isMalware) {
            Triple(
                Icons.Rounded.WarningAmber,
                ScoreColors.criticalText(isDark),
                R.string.v213_history_badge_malware_cd,
            )
        } else {
            Triple(
                Icons.Rounded.WarningAmber,
                ScoreColors.warningText(isDark),
                R.string.v213_history_badge_warning_cd,
            )
        }
        HistoryStatus.RESOLVED -> Triple(
            Icons.Rounded.CheckCircle,
            ScoreColors.goodText(isDark),
            R.string.v213_history_badge_solved_cd,
        )
        HistoryStatus.DELETED -> Triple(
            Icons.Rounded.Delete,
            ScoreColors.goodText(isDark),
            R.string.v214i_badge_deleted_cd,
        )
        HistoryStatus.CONTAINED -> Triple(
            Icons.Rounded.Lock,
            ScoreColors.warningText(isDark),
            R.string.v214i_badge_contained_cd,
        )
        HistoryStatus.NON_THREAT -> Triple(
            Icons.Rounded.Shield,
            ScoreColors.goodText(isDark),
            R.string.v213_history_badge_non_threat_cd,
        )
        HistoryStatus.IGNORED -> Triple(
            Icons.Rounded.VisibilityOff,
            MaterialTheme.colorScheme.onSurfaceVariant,
            R.string.v213_history_badge_ignored_cd,
        )
        // Safe-list info record: calm bookmark in the primary
        // color — information the user chose to keep, not a
        // danger and not a resolution.
        HistoryStatus.KEPT_SAFE -> Triple(
            Icons.Rounded.Bookmark,
            MaterialTheme.colorScheme.primary,
            R.string.v214i_badge_kept_safe_cd,
        )
        // Allowed risky connection: amber lock-open — the
        // user opened this connection on purpose; it is not
        // presented as safe.
        HistoryStatus.ALLOWED -> Triple(
            Icons.Rounded.LockOpen,
            ScoreColors.warningText(isDark),
            R.string.v214i_badge_allowed_cd,
        )
        HistoryStatus.CHECKED_SAFE -> Triple(
            Icons.Rounded.CheckCircle,
            ScoreColors.goodText(isDark),
            R.string.v214i_badge_checked_safe_cd,
        )
    }
    val pkg = entry.packageName
    if (pkg == null) {
        Box(
            modifier = Modifier
                .size(V2DesignTokens.AppIconSize)
                .clip(CircleShape)
                .background(severityColor(entry.severity).copy(alpha = 0.16f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = Icons.Rounded.WarningAmber,
                contentDescription = stringResource(R.string.v213_history_posture_cd),
                tint = severityColor(entry.severity),
                modifier = Modifier.size(V2DesignTokens.IconMedium),
            )
        }
        return
    }
    Box(modifier = Modifier.size(V2DesignTokens.AppIconSize)) {
        AppIcon(
            packageName = pkg,
            appName = entry.appName ?: pkg,
            size = V2DesignTokens.AppIconSize,
        )
        Box(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .size(18.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surface)
                .padding(1.dp)
                .clip(CircleShape)
                .background(badgeColor.copy(alpha = 0.18f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = badgeIcon,
                contentDescription = stringResource(badgeCdRes),
                tint = badgeColor,
                modifier = Modifier.size(12.dp),
            )
        }
    }
}

/**
 * The shared history status chip (v2.1.4 Worker I): one
 * chip language for the History screen and the dashboard
 * history preview. Red is reserved for active malware; an
 * active warning stays yellow.
 */
@Composable
internal fun HistoryStatusChip(
    status: HistoryStatus,
    isMalware: Boolean,
    isDark: Boolean,
    modifier: Modifier = Modifier,
) {
    val (labelRes, icon, color) = when (status) {
        HistoryStatus.ACTIVE -> Triple(
            R.string.v211_outcome_active,
            Icons.Rounded.WarningAmber,
            if (isMalware) {
                ScoreColors.criticalText(isDark)
            } else {
                ScoreColors.warningText(isDark)
            },
        )
        HistoryStatus.RESOLVED -> Triple(
            R.string.v214i_outcome_resolved,
            Icons.Rounded.CheckCircle,
            ScoreColors.goodText(isDark),
        )
        // Deleted/Contained labels are Worker H's shared
        // Danger Mode outcome strings (one wording everywhere).
        HistoryStatus.DELETED -> Triple(
            R.string.v214h_outcome_deleted,
            Icons.Rounded.Delete,
            ScoreColors.goodText(isDark),
        )
        HistoryStatus.CONTAINED -> Triple(
            R.string.v214h_outcome_contained,
            Icons.Rounded.Lock,
            ScoreColors.warningText(isDark),
        )
        HistoryStatus.NON_THREAT -> Triple(
            R.string.v214i_outcome_marked_non_threat,
            Icons.Rounded.Shield,
            ScoreColors.goodText(isDark),
        )
        HistoryStatus.IGNORED -> Triple(
            R.string.v211_outcome_ignored,
            Icons.Rounded.VisibilityOff,
            MaterialTheme.colorScheme.onSurfaceVariant,
        )
        HistoryStatus.KEPT_SAFE -> Triple(
            R.string.v214i_outcome_kept_safe,
            Icons.Rounded.Bookmark,
            MaterialTheme.colorScheme.primary,
        )
        HistoryStatus.ALLOWED -> Triple(
            R.string.v214i_outcome_allowed,
            Icons.Rounded.LockOpen,
            ScoreColors.warningText(isDark),
        )
        HistoryStatus.CHECKED_SAFE -> Triple(
            R.string.v214i_outcome_checked_safe,
            Icons.Rounded.CheckCircle,
            ScoreColors.goodText(isDark),
        )
    }
    Surface(
        color = color.copy(alpha = 0.12f),
        shape = MaterialTheme.shapes.small,
        // Own line under the name (checker I-2): no width cap —
        // long BN status labels render whole at 320 dp.
        modifier = modifier.testTag("history_row_status"),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(16.dp))
            Text(
                stringResource(labelRes),
                style = MaterialTheme.typography.labelSmall,
                color = color,
                fontWeight = FontWeight.SemiBold,
                // No truncation (checker I-2/I-6): the chip sits
                // on its own line with no width cap, and long
                // BN labels wrap whole instead of ellipsizing.
                maxLines = 2,
            )
        }
    }
}

/** Severity → graphics color (icon tints/washes; text uses ScoreColors *Text). */
private fun severityColor(severity: DangerSeverity): Color = when (severity) {
    DangerSeverity.CRITICAL -> ScoreColors.Critical
    DangerSeverity.HIGH -> ScoreColors.High
    DangerSeverity.MEDIUM -> ScoreColors.Warning
    DangerSeverity.LOW -> ScoreColors.Good
}
