package com.appcontrol.pro.ui.v2.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.V2SearchField
import com.appcontrol.pro.ui.v2.state.SafeListEntryUi
import com.appcontrol.pro.ui.v2.state.SafeListPickerAppUi
import com.appcontrol.pro.ui.v2.state.SafeListUiState

// ---------------------------------------------------------------------------
// Safe List UI (v2.1.4, Worker J): "Keep these apps safe" inside
// the Danger Mode section — the kept-safe list with instant
// remove, plus a searchable app-picker sheet with instant
// add/remove. Theme geometry + colors come from the active
// design (Halo × light/dark) via innerGeometry()
// and MaterialTheme, exactly like the Danger Mode surfaces.
//
// Stable test tags (Worker C render-verifies these surfaces):
//   safe_list_section, safe_list_summary, safe_list_empty,
//   safe_list_choose_button, safe_list_error,
//   safe_list_row_<package>, safe_list_remove_<package>,
//   safe_list_malware_badge_<package>,
//   safe_list_removed_group, safe_list_removed_row_<package>,
//   safe_list_picker_sheet, safe_list_search_field,
//   safe_list_system_toggle, safe_list_picker_list,
//   safe_list_picker_row_<package>, safe_list_add_<package>,
//   safe_list_picker_empty, safe_list_picker_loading,
//   safe_list_done_button
// ---------------------------------------------------------------------------

/**
 * Picker visibility rule (pure, unit-tested): query matches
 * label or package; system apps without a launcher stay hidden
 * until the toggle is on; already-safe-listed apps always show
 * (so they can be removed from the picker too).
 */
/**
 * "Keep safe" offer rule (pure, unit-tested; v2.1.4 polish
 * J-2): a malware-matched app must never be offered "Keep
 * safe" — malware overrides the safe list, so offering it
 * would promise protection Danger Mode will not give.
 * Removing an already-listed malware-matched app stays
 * available.
 */
internal fun safeListCanKeepSafe(app: SafeListPickerAppUi): Boolean =
    !app.malwareMatched

internal fun safeListPickerVisible(
    apps: List<SafeListPickerAppUi>,
    query: String,
    showSystemApps: Boolean,
): List<SafeListPickerAppUi> {
    val q = query.trim().lowercase()
    return apps.filter { app ->
        val systemVisible = showSystemApps || !app.isSystemApp ||
            app.hasLauncher || app.safeListed
        val queryVisible = q.isEmpty() ||
            app.label.lowercase().contains(q) ||
            app.packageName.lowercase().contains(q)
        systemVisible && queryVisible
    }
}

/** The Safe List block inside the Danger Mode card. */
@Composable
internal fun SafeListBlock(
    state: SafeListUiState,
    enabled: Boolean,
    onChoose: () -> Unit,
    onRemove: (String) -> Unit,
    onDismissError: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("safe_list_section"),
    ) {
        // v2.1.8 compact pass (Jit, 22:21 IST): tighter
        // spacing + 40dp icon box, matching the Danger
        // Mode card's compact proportions.
        Spacer(Modifier.height(8.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                    .background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.v214j_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                if (state.entries.isEmpty()) {
                    Text(
                        text = stringResource(R.string.v214j_empty_line),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag("safe_list_empty"),
                    )
                } else {
                    Text(
                        text = pluralStringResource(
                            R.plurals.v214j_summary,
                            state.keptSafeCount,
                            state.keptSafeCount,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag("safe_list_summary"),
                    )
                }
            }
        }
        val installed = state.entries.filter { it.installed }
        val removed = state.entries.filterNot { it.installed }
        // J-7: the dashboard card shows a bounded preview;
        // the full list expands in place on request instead
        // of growing the card without limit.
        var showAll by remember { mutableStateOf(false) }
        val visibleInstalled = if (showAll) installed else installed.take(5)
        val visibleRemoved = if (showAll) removed else removed.take(3)
        if (installed.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            visibleInstalled.forEach { entry ->
                SafeListEntryRow(entry = entry, enabled = enabled, onRemove = onRemove)
            }
        }
        if (removed.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Column(modifier = Modifier.testTag("safe_list_removed_group")) {
                Text(
                    text = stringResource(R.string.v214j_removed_title),
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = stringResource(R.string.v214j_removed_line),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                visibleRemoved.forEach { entry ->
                    SafeListEntryRow(
                        entry = entry,
                        enabled = enabled,
                        onRemove = onRemove,
                        removedRow = true,
                    )
                }
            }
        }
        if (installed.size > 5 || removed.size > 3) {
            TextButton(
                onClick = { showAll = !showAll },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("safe_list_show_all_button"),
            ) {
                Text(
                    text = if (showAll) {
                        stringResource(R.string.v214j_show_less)
                    } else {
                        stringResource(
                            R.string.v214j_show_all_fmt,
                            state.entries.size,
                        )
                    },
                )
            }
        }
        if (state.error != null) {
            Spacer(Modifier.height(8.dp))
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape(),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("safe_list_error"),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text(
                        text = state.error,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(
                        onClick = onDismissError,
                        modifier = Modifier.size(48.dp),
                    ) {
                        Icon(
                            Icons.Rounded.Close,
                            contentDescription = stringResource(R.string.v211_close),
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = onChoose,
            enabled = enabled,
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .testTag("safe_list_choose_button"),
        ) {
            Icon(
                Icons.Rounded.Shield,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = stringResource(R.string.v214j_choose_button),
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun SafeListEntryRow(
    entry: SafeListEntryUi,
    enabled: Boolean,
    onRemove: (String) -> Unit,
    removedRow: Boolean = false,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp)
            .testTag(
                if (removedRow) {
                    "safe_list_removed_row_${entry.packageName}"
                } else {
                    "safe_list_row_${entry.packageName}"
                },
            ),
    ) {
        AppIcon(
            packageName = entry.packageName,
            appName = friendlyAppLabel(entry.label, entry.packageName),
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = friendlyAppLabel(entry.label, entry.packageName),
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (entry.malwareMatched) {
                Text(
                    text = stringResource(R.string.v214j_malware_warning),
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.testTag(
                        "safe_list_malware_badge_${entry.packageName}",
                    ),
                )
            } else if (entry.isSystemApp) {
                Text(
                    text = stringResource(R.string.v214j_system_app),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        IconButton(
            onClick = { onRemove(entry.packageName) },
            enabled = enabled,
            modifier = Modifier
                .size(48.dp)
                .testTag("safe_list_remove_${entry.packageName}"),
        ) {
            Icon(
                Icons.Rounded.Close,
                contentDescription = stringResource(
                    R.string.v214j_remove_cd,
                    friendlyAppLabel(entry.label, entry.packageName),
                ),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}

/** Searchable app-picker sheet for the Safe List. */
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
internal fun SafeListPickerSheet(
    state: SafeListUiState,
    onQueryChange: (String) -> Unit,
    onToggleSystemApps: () -> Unit,
    onAdd: (String) -> Unit,
    onRemove: (String) -> Unit,
    onDismiss: () -> Unit,
    onDismissError: () -> Unit = {},
    onRetryLoad: () -> Unit = {},
) {
    val sheetState = androidx.compose.material3.rememberModalBottomSheetState(
        skipPartiallyExpanded = true,
    )
    androidx.compose.material3.ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        scrimColor = MaterialTheme.colorScheme.scrim.copy(alpha = 0.36f),
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().sheetShape(),
        modifier = Modifier.testTag("safe_list_picker_sheet"),
    ) {
        // J-4: bounded sheet height with the list taking the
        // flexible space, so Done stays pinned and reachable
        // on short screens instead of clipping off the bottom.
        val maxSheetHeight = (
            androidx.compose.ui.platform.LocalConfiguration.current.screenHeightDp - 32
            ).coerceAtLeast(280).dp
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = maxSheetHeight)
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.size(22.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Text(
                    text = stringResource(R.string.v214j_picker_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier
                        .size(48.dp)
                        .clip(CircleShape)
                        .background(
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                        ),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Close,
                        contentDescription = stringResource(R.string.v211_close),
                        tint = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.size(22.dp),
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.v214j_picker_subtitle),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            V2SearchField(
                value = state.pickerQuery,
                onValueChange = onQueryChange,
                placeholder = stringResource(R.string.v214j_search_placeholder),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("safe_list_search_field"),
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .toggleable(
                        value = state.showSystemApps,
                        role = Role.Switch,
                    ) { onToggleSystemApps() }
                    .padding(vertical = 4.dp),
            ) {
                Text(
                    text = stringResource(R.string.v214j_show_system),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                Switch(
                    checked = state.showSystemApps,
                    onCheckedChange = null,
                    modifier = Modifier.testTag("safe_list_system_toggle"),
                )
            }
            val visible = remember(
                state.pickerApps,
                state.pickerQuery,
                state.showSystemApps,
            ) {
                safeListPickerVisible(
                    state.pickerApps,
                    state.pickerQuery,
                    state.showSystemApps,
                )
            }
            // J-6: failures render inside the sheet (not
            // behind it), and a failed load is never dressed
            // up as "no apps match your search".
            if (state.error != null) {
                Spacer(Modifier.height(8.dp))
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = com.appcontrol.pro.ui.v2.theme.innerGeometry()
                        .innerPanelShape(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("safe_list_picker_error"),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text(
                            text = state.error,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.weight(1f),
                        )
                        IconButton(
                            onClick = onDismissError,
                            modifier = Modifier.size(48.dp),
                        ) {
                            Icon(
                                Icons.Rounded.Close,
                                contentDescription = stringResource(R.string.v211_close),
                                tint = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                }
            }
            val loadFailed = !state.pickerLoading &&
                state.pickerApps.isEmpty() && state.error != null
            when {
                state.pickerLoading -> {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                            .padding(vertical = 24.dp)
                            .testTag("safe_list_picker_loading"),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp))
                        Spacer(Modifier.width(12.dp))
                        Text(
                            text = stringResource(R.string.v214j_picker_loading),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                loadFailed -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                            .padding(vertical = 16.dp)
                            .testTag("safe_list_picker_load_failed"),
                    ) {
                        Text(
                            text = stringResource(R.string.v214j_load_failed),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = onRetryLoad,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("safe_list_picker_retry_button"),
                        ) {
                            Text(text = stringResource(R.string.v214j_retry))
                        }
                    }
                }
                visible.isEmpty() -> {
                    Text(
                        text = stringResource(R.string.v214j_picker_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                            .padding(vertical = 24.dp)
                            .testTag("safe_list_picker_empty"),
                    )
                }
                else -> {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                            .heightIn(max = 420.dp)
                            .testTag("safe_list_picker_list"),
                    ) {
                        items(visible, key = { it.packageName }) { app ->
                            SafeListPickerRow(
                                app = app,
                                onAdd = onAdd,
                                onRemove = onRemove,
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = onDismiss,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
                    .testTag("safe_list_done_button"),
            ) {
                Text(
                    text = stringResource(R.string.v214j_done),
                    fontWeight = FontWeight.Bold,
                )
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun SafeListPickerRow(
    app: SafeListPickerAppUi,
    onAdd: (String) -> Unit,
    onRemove: (String) -> Unit,
) {
    val removeDescription = stringResource(
        R.string.v214j_remove_cd,
        friendlyAppLabel(app.label, app.packageName),
    )
    val cannotKeepSafeDescription = stringResource(
        R.string.v214j_cannot_keep_safe_cd,
        friendlyAppLabel(app.label, app.packageName),
    )
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp)
            .testTag("safe_list_picker_row_${app.packageName}"),
    ) {
        AppIcon(
            packageName = app.packageName,
            appName = friendlyAppLabel(app.label, app.packageName),
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = friendlyAppLabel(app.label, app.packageName),
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (app.malwareMatched) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = stringResource(R.string.v214j_malware_warning),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.testTag(
                            "safe_list_malware_badge_${app.packageName}",
                        ),
                    )
                }
            } else if (app.isSystemApp) {
                Text(
                    text = stringResource(R.string.v214j_system_app),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        if (app.safeListed) {
            // The label names the action (Remove), not only the
            // state — tapping removes the app from the list.
            // Removal stays available even for a malware-matched
            // app that was listed before the match.
            OutlinedButton(
                onClick = { onRemove(app.packageName) },
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .semantics {
                        contentDescription = removeDescription
                    }
                    .testTag("safe_list_add_${app.packageName}"),
            ) {
                Icon(
                    Icons.Rounded.Close,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.v214j_remove),
                    maxLines = 2,
                )
            }
        } else if (safeListCanKeepSafe(app)) {
            Button(
                onClick = { onAdd(app.packageName) },
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag("safe_list_add_${app.packageName}"),
            ) {
                Text(
                    text = stringResource(R.string.v214j_add),
                    maxLines = 2,
                )
            }
        } else {
            // J-2: malware-matched apps get no "Keep safe"
            // offer — malware overrides the safe list, so the
            // honest surface is a plain statement, not a button.
            Text(
                text = stringResource(R.string.v214j_cannot_keep_safe),
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.error,
                maxLines = 2,
                modifier = Modifier
                    .semantics {
                        contentDescription = cannotKeepSafeDescription
                    }
                    .testTag("safe_list_cannot_keep_${app.packageName}"),
            )
        }
    }
}
