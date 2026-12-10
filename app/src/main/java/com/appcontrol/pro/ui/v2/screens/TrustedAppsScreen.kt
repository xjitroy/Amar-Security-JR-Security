package com.appcontrol.pro.ui.v2.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Verified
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EmptyState
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.SectionHeader
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.V2SearchField
import com.appcontrol.pro.ui.v2.state.TrustedAppEntry
import com.appcontrol.pro.ui.v2.state.TrustedSource
import com.appcontrol.pro.ui.v2.theme.innerGeometry

/**
 * Trusted Apps (v2.1.7, Jit 9 Dec 2026): ONE list for every
 * trusted app — apps the user trusted, Safe List apps, and
 * verified apps (official signer / Google) — each row tagged
 * with its source so the origin stays honest. Behavior info
 * notes attach to the app's row (information only — never
 * threats, never scored). User-trusted and Safe List rows can
 * be removed from trusted; verified rows show their source
 * only. Counts are one-state-truth with the dashboard card:
 * same [entries] list.
 *
 * Test tags: trusted_apps_list / trusted_apps_empty /
 * trusted_search / trusted_group_<source> /
 * trusted_row_<package> / trusted_remove_<package>
 */
@Composable
internal fun TrustedAppsScreen(
    entries: List<TrustedAppEntry>,
    onBack: () -> Unit,
    onRemoveTrusted: (String) -> Unit = {},
    /** User-trusted row actions (kept from the old list). */
    onViewDetails: (String) -> Unit = {},
    onDisableApp: (String) -> Unit = {},
    onUninstallApp: (String) -> Unit = {},
    disableablePackages: Set<String> = emptySet(),
    actingPackage: String? = null,
    actionError: String? = null,
    onDismissActionError: () -> Unit = {},
) {
    var query by rememberSaveable { mutableStateOf("") }
    val filtered = remember(entries, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) {
            entries
        } else {
            entries.filter {
                it.appLabel.lowercase().contains(q) ||
                    it.packageName.lowercase().contains(q)
            }
        }
    }
    val groups = remember(filtered) {
        TrustedSource.entries.mapNotNull { source ->
            val rows = filtered.filter { it.source == source }
            if (rows.isEmpty()) null else source to rows
        }
    }
    V2ScreenScaffold(
        title = stringResource(R.string.v217_trusted_title),
        subtitle = stringResource(
            R.string.v217_trusted_screen_subtitle_fmt,
            entries.size,
        ),
        onBack = onBack,
    ) { listPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("trusted_apps_list"),
            contentPadding = listPadding,
            verticalArrangement = Arrangement.spacedBy(
                innerGeometry().cardSpacing,
            ),
        ) {
            if (entries.isEmpty()) {
                item(key = "trusted-empty", contentType = "empty") {
                    GlassCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("trusted_apps_empty"),
                    ) {
                        EmptyState(
                            icon = Icons.Rounded.Verified,
                            title = stringResource(R.string.v217_trusted_title),
                            message = stringResource(R.string.v217_trusted_empty),
                        )
                    }
                }
            } else {
                item(key = "trusted-search", contentType = "search") {
                    V2SearchField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = stringResource(R.string.v217_trusted_search_hint),
                        modifier = Modifier.testTag("trusted_search"),
                    )
                }
            }
            if (actionError != null) {
                item(key = "trusted-action-error", contentType = "actionError") {
                    com.appcontrol.pro.ui.v2.screens.DashboardActionErrorRow(
                        message = actionError,
                        onDismiss = onDismissActionError,
                    )
                }
            }
            groups.forEach { (source, rows) ->
                item(
                    key = "trusted-group-${source.name}",
                    contentType = "groupHeader",
                ) {
                    SectionHeader(
                        title = stringResource(
                            R.string.v217_trusted_chip_fmt,
                            trustedSourceLabel(source),
                            rows.size,
                        ),
                        modifier = Modifier.testTag("trusted_group_${source.name}"),
                    )
                }
                items(
                    rows,
                    key = { it.packageName },
                    contentType = { "trustedApp" },
                ) { entry ->
                    TrustedAppRow(
                        entry = entry,
                        onRemoveTrusted = onRemoveTrusted,
                        onViewDetails = onViewDetails,
                        onDisableApp = onDisableApp,
                        onUninstallApp = onUninstallApp,
                        disableable = entry.packageName in disableablePackages,
                        acting = actingPackage == entry.packageName,
                    )
                }
            }
        }
    }
}

@Composable
private fun trustedSourceLabel(source: TrustedSource): String = stringResource(
    when (source) {
        TrustedSource.USER -> R.string.v217_source_user
        TrustedSource.SAFE_LIST -> R.string.v217_source_safe
        TrustedSource.VERIFIED -> R.string.v217_source_verified
    },
)

/**
 * One trusted app: icon + name + source tag + attached
 * behavior notes (plain label + plain why). User-trusted and
 * Safe List rows carry "Remove from trusted"; verified rows
 * have no remove action.
 */
@Composable
private fun TrustedAppRow(
    entry: TrustedAppEntry,
    onRemoveTrusted: (String) -> Unit,
    onViewDetails: (String) -> Unit = {},
    onDisableApp: (String) -> Unit = {},
    onUninstallApp: (String) -> Unit = {},
    disableable: Boolean = false,
    acting: Boolean = false,
) {
    val sourceLabel = trustedSourceLabel(entry.source)
    val description = stringResource(
        R.string.v217_trusted_row_desc_fmt, entry.appLabel, sourceLabel,
    )
    GlassCard(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("trusted_row_${entry.packageName}")
            .semantics { contentDescription = description },
    ) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIcon(
                    packageName = entry.packageName,
                    appName = entry.appLabel,
                    size = 34.dp,
                )
                Spacer(Modifier.width(12.dp))
                Text(
                    text = entry.appLabel,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Surface(
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                    shape = innerGeometry().buttonShape(),
                ) {
                    Text(
                        text = sourceLabel,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(
                            horizontal = 8.dp,
                            vertical = 3.dp,
                        ),
                    )
                }
            }
            entry.notes.forEach { note ->
                Spacer(Modifier.height(6.dp))
                Text(
                    text = plainInfoNoteLabel(note),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = plainInfoNoteWhy(note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (entry.source == TrustedSource.USER) {
                Spacer(Modifier.height(4.dp))
                Row {
                    TextButton(
                        onClick = { onViewDetails(entry.packageName) },
                        modifier = Modifier
                            .heightIn(min = 44.dp)
                            .testTag("trusted_details_${entry.packageName}"),
                    ) {
                        Text(
                            text = stringResource(R.string.v211_non_threat_view_details),
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    if (disableable) {
                        TextButton(
                            onClick = { onDisableApp(entry.packageName) },
                            enabled = !acting,
                            modifier = Modifier
                                .heightIn(min = 44.dp)
                                .testTag("trusted_disable_${entry.packageName}"),
                        ) {
                            Text(
                                text = stringResource(R.string.v214_action_disable_app),
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                    // Uninstall stays available for user apps
                    // even when Disable is not possible (D-2:
                    // hide only the action that cannot act).
                    if (!entry.isSystemApp) {
                        TextButton(
                            onClick = { onUninstallApp(entry.packageName) },
                            enabled = !acting,
                            modifier = Modifier
                                .heightIn(min = 44.dp)
                                .testTag("trusted_uninstall_${entry.packageName}"),
                        ) {
                            Text(
                                text = stringResource(R.string.v214_action_uninstall),
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
            }
            if (entry.source != TrustedSource.VERIFIED) {
                Spacer(Modifier.height(2.dp))
                val removeDescription = stringResource(
                    R.string.v217_trusted_remove_desc_fmt, entry.appLabel,
                )
                TextButton(
                    onClick = { onRemoveTrusted(entry.packageName) },
                    modifier = Modifier
                        .heightIn(min = 44.dp)
                        .testTag("trusted_remove_${entry.packageName}")
                        .semantics {
                            contentDescription = removeDescription
                        },
                ) {
                    Text(
                        text = stringResource(R.string.v217_remove_trusted),
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}
