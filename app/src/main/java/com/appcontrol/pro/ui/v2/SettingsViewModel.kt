package com.appcontrol.pro.ui.v2

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.appcontrol.pro.BuildConfig
import com.appcontrol.pro.ui.v2.state.SettingsUiState
import com.appcontrol.pro.ui.v2.state.V2Language
import com.appcontrol.pro.ui.v2.state.V2ThemeMode
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.feeds.toSnapshot
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

// Internal (not private) so DashboardViewModel can read the language pref
// through this same DataStore instance to localize danger guidance (v2.1).
// A second preferencesDataStore delegate for the same file would crash.
internal val Context.v2Prefs by preferencesDataStore(name = "amar_v2_prefs")

object V2PrefsKeys {
    val LANGUAGE = stringPreferencesKey("language")
    val THEME_MODE = stringPreferencesKey("theme_mode")
    // Flagged countries live in SmartRunSettingsStore (single source of truth).
}

class SettingsViewModel : ViewModel() {

    private val _state = MutableStateFlow(
        SettingsUiState(versionName = BuildConfig.VERSION_NAME, versionCode = BuildConfig.VERSION_CODE),
    )
    val state: StateFlow<SettingsUiState> = _state.asStateFlow()

    private val context: Context get() = AppGraph.appContext

    init {
        viewModelScope.launch {
            runCatching {
                val prefs = context.v2Prefs.data.first()
                _state.update {
                    it.copy(
                        language = prefs[V2PrefsKeys.LANGUAGE]
                            ?.let { name -> runCatching { V2Language.valueOf(name) }.getOrNull() }
                            ?: V2Language.SYSTEM,
                        themeMode = prefs[V2PrefsKeys.THEME_MODE]
                            ?.let { name -> runCatching { V2ThemeMode.valueOf(name) }.getOrNull() }
                            ?: V2ThemeMode.SYSTEM,
                        islandAlertsEnabled =
                            com.appcontrol.pro.v2.platform.IslandSettings.isEnabled(context),
                        malwareSoundEnabled =
                            com.appcontrol.pro.v2.platform.MalwareAlertSettings
                                .isSoundEnabled(context),
                        malwareVibrationEnabled =
                            com.appcontrol.pro.v2.platform.MalwareAlertSettings
                                .isVibrationEnabled(context),
                        scanIntervalDays = com.appcontrol.pro.v2.platform
                            .ScanScheduleStore(context).intervalDays,
                    )
                }
            }
        }
    }

    fun onLanguageChange(language: V2Language) {
        _state.update { it.copy(language = language) }
        viewModelScope.launch {
            runCatching { context.v2Prefs.edit { it[V2PrefsKeys.LANGUAGE] = language.name } }
        }
    }

    fun onThemeModeChange(mode: V2ThemeMode) {
        _state.update { it.copy(themeMode = mode) }
        viewModelScope.launch {
            runCatching { context.v2Prefs.edit { it[V2PrefsKeys.THEME_MODE] = mode.name } }
        }
    }

    // -- Behavior sensitivity -------------------------------------------------

    fun loadBehaviorSettings() {
        viewModelScope.launch {
            runCatching {
                val settings = com.appcontrol.pro.v2.behavior.BehaviorSettings(context)
                val sensitivity = settings.sensitivity()
                val ignored = settings.ignoredEntries().map { entry ->
                    com.appcontrol.pro.ui.v2.state.IgnoredAppUi(
                        packageName = entry.packageName,
                        label = AppGraph.inventory.labelOf(entry.packageName)
                            ?: entry.packageName,
                    )
                }
                _state.update { it.copy(sensitivity = sensitivity, ignoredApps = ignored) }
            }
            loadFeedSources()
            loadOfflineDbState()
        }
    }

    fun onSensitivityChange(sensitivity: com.appcontrol.pro.v2.behavior.Sensitivity) {
        _state.update { it.copy(sensitivity = sensitivity) }
        viewModelScope.launch {
            runCatching {
                com.appcontrol.pro.v2.behavior.BehaviorSettings(context)
                    .setSensitivity(sensitivity)
            }
        }
    }

    fun onUnignoreApp(packageName: String) {
        // v2.1.4: the row leaves the list in the tap frame; the
        // write follows, and a failure restores the list. (This
        // previously waited for the write plus a full settings
        // reload — feeds and DB state included.)
        val previous = _state.value.ignoredApps
        _state.update { current ->
            current.copy(
                ignoredApps = current.ignoredApps
                    .filterNot { it.packageName == packageName },
            )
        }
        viewModelScope.launch {
            runCatching {
                com.appcontrol.pro.v2.behavior.BehaviorSettings(context)
                    .unignoreApp(packageName)
            }.onFailure {
                _state.update { it.copy(ignoredApps = previous) }
            }
        }
    }

    // -- Threat-intelligence sources ------------------------------------------

    private var offlineDbJob: kotlinx.coroutines.Job? = null

    private fun loadOfflineDbState() {
        // v2.1.4: loadBehaviorSettings() runs on every Settings
        // entry; without this guard each entry added another
        // permanent collector on the DB state flow, multiplying
        // state updates (and recompositions) over time.
        if (offlineDbJob?.isActive == true) return
        offlineDbJob = viewModelScope.launch {
            var lastTrustedKey: String? = null
            com.appcontrol.pro.v2.AppGraph.offlineDbManager.state.collect { dbState ->
                // Trusted-apps facts change only when the pack does;
                // re-read the small JSON only on pack changes.
                val trustedKey = "${dbState.pack?.version}|${dbState.lastUpdatedMs}"
                val trusted = if (trustedKey != lastTrustedKey) {
                    lastTrustedKey = trustedKey
                    runCatching {
                        com.appcontrol.pro.v2.AppGraph.offlineDbManager.trustedAppsInfo()
                    }.getOrNull()
                } else {
                    null
                }
                _state.update { current ->
                    current.copy(
                        offlineDbReady = dbState.ready,
                        offlineSignatureCount = dbState.pack?.totalSignatures ?: 0,
                        offlineDbUpdatedMs = dbState.lastUpdatedMs,
                        offlineDbUpdating = dbState.updating,
                        offlineDbCheckedMs = dbState.lastCheckedMs,
                        offlineDbNextDueMs = com.appcontrol.pro.v2.offline
                            .OfflineDbSchedule.nextDueMs(
                                lastCheckedMs = dbState.lastCheckedMs,
                                lastUpdatedMs = dbState.lastUpdatedMs,
                            ),
                        offlinePackVersion = displayablePackVersion(dbState.pack?.version),
                        offlineTrustedCount = trusted?.entryCount ?: current.offlineTrustedCount,
                        offlineTrustedListVersion =
                            trusted?.listVersion ?: current.offlineTrustedListVersion,
                        offlineDbError = dbState.lastError,
                    )
                }
            }
        }
    }

    /**
     * Rebuilt packs carry synthetic versions ("u<builtMs>"); only
     * curated versions (e.g. "2026.12.08-1") are worth showing.
     */
    private fun displayablePackVersion(version: String?): String {
        val value = version?.trim().orEmpty()
        if (value.isEmpty()) return ""
        val synthetic = value.length > 1 && value[0] == 'u' &&
            value.drop(1).all { it.isDigit() }
        return if (synthetic) "" else value
    }

    private var feedPollJob: kotlinx.coroutines.Job? = null

    private fun loadFeedSources() {
        viewModelScope.launch {
            val anyDownloading = runCatching { refreshFeedSources() }.getOrDefault(false)
            // While a download is genuinely in flight, refresh the
            // rows every few seconds so the result (updated count
            // or honest failure) appears without reopening Settings.
            // Bounded: stale attempts resolve via
            // resolveStaleDownloading, never by polling forever.
            if (anyDownloading && feedPollJob?.isActive != true) {
                feedPollJob = viewModelScope.launch {
                    repeat(FEED_POLL_MAX) {
                        kotlinx.coroutines.delay(FEED_POLL_INTERVAL_MS)
                        val stillDownloading =
                            runCatching { refreshFeedSources() }.getOrDefault(false)
                        if (!stillDownloading) return@launch
                    }
                }
            }
        }
    }

    /** Reloads feed rows; returns true while any feed is downloading. */
    private suspend fun refreshFeedSources(): Boolean {
        val db = com.appcontrol.pro.v2.feeds.FeedDb.get(context)
        val now = System.currentTimeMillis()
        // v2.1.3: opening Settings resolves downloads interrupted
        // by process death into honest failures before rendering.
        runCatching { db.resolveStaleDownloading(now) }
        val meta = db.allMeta().associateBy { it.feedId }
        var anyDownloading = false
        val sources = com.appcontrol.pro.v2.feeds.FeedCatalog.ALL.map { def ->
            val display = com.appcontrol.pro.v2.feeds.FeedStateResolver.resolve(
                snapshot = meta[def.id]?.toSnapshot(),
                minFetchIntervalMs = def.minFetchIntervalMs,
                nowMs = now,
            )
            if (display is com.appcontrol.pro.v2.feeds.FeedDisplayState.Downloading) {
                anyDownloading = true
            }
            feedSourceUi(def, display, now)
        }
        _state.update { it.copy(feedSources = sources) }
        return anyDownloading
    }

    private fun feedSourceUi(
        def: com.appcontrol.pro.v2.feeds.FeedDefinition,
        display: com.appcontrol.pro.v2.feeds.FeedDisplayState,
        nowMs: Long,
    ): com.appcontrol.pro.ui.v2.state.FeedSourceUi {
        val res = context.resources
        fun nextLabel(nextDueMs: Long): String =
            if (com.appcontrol.pro.v2.feeds.FeedSchedule.isDue(nextDueMs, nowMs)) {
                res.getString(com.appcontrol.pro.R.string.v213_feed_next_due)
            } else {
                res.getString(
                    com.appcontrol.pro.R.string.v213_feed_next_fmt,
                    dateTimeLabel(nextDueMs),
                )
            }
        return when (display) {
            is com.appcontrol.pro.v2.feeds.FeedDisplayState.Updated ->
                com.appcontrol.pro.ui.v2.state.FeedSourceUi(
                    name = def.name,
                    license = def.license,
                    attribution = def.attribution,
                    statusLabel = res.getString(
                        com.appcontrol.pro.R.string.v213_feed_updated_fmt,
                        dateTimeLabel(display.updatedAtMs),
                        groupedCount(display.entryCount),
                    ),
                    feedId = def.id,
                    detailLabel = nextLabel(display.nextDueMs),
                )
            is com.appcontrol.pro.v2.feeds.FeedDisplayState.Downloading ->
                com.appcontrol.pro.ui.v2.state.FeedSourceUi(
                    name = def.name,
                    license = def.license,
                    attribution = def.attribution,
                    statusLabel = res.getString(
                        com.appcontrol.pro.R.string.v213_feed_downloading_fmt,
                        dateTimeLabel(display.startedMs),
                    ),
                    feedId = def.id,
                )
            is com.appcontrol.pro.v2.feeds.FeedDisplayState.Failed -> {
                val reason = plainFeedReason(res, display.reason)
                val status = if (display.staleEntryCount > 0) {
                    res.getString(
                        com.appcontrol.pro.R.string.v213_feed_failed_stale_fmt,
                        reason,
                        dateTimeLabel(display.staleUpdatedAtMs),
                        groupedCount(display.staleEntryCount),
                    )
                } else {
                    res.getString(
                        com.appcontrol.pro.R.string.v213_feed_failed_fmt,
                        reason,
                    )
                }
                com.appcontrol.pro.ui.v2.state.FeedSourceUi(
                    name = def.name,
                    license = def.license,
                    attribution = def.attribution,
                    statusLabel = status,
                    feedId = def.id,
                    failed = true,
                    detailLabel = nextLabel(display.nextDueMs),
                )
            }
            com.appcontrol.pro.v2.feeds.FeedDisplayState.Never ->
                com.appcontrol.pro.ui.v2.state.FeedSourceUi(
                    name = def.name,
                    license = def.license,
                    attribution = def.attribution,
                    statusLabel = res.getString(
                        com.appcontrol.pro.R.string.v213_feed_never,
                    ),
                    feedId = def.id,
                    detailLabel = res.getString(
                        com.appcontrol.pro.R.string.v213_feed_next_due,
                    ),
                )
        }
    }

    /** Locale date + time, e.g. "8 Dec 2026, 7:42 AM". */
    /**
     * Plain-language feed failure reason (v2.1.4): stored reasons
     * are technical ("Server returned HTTP 503", sanity-check
     * counts, exception text) — classify, never show raw.
     */
    private fun plainFeedReason(
        res: android.content.res.Resources,
        raw: String?,
    ): String {
        val r = raw?.takeIf { it.isNotBlank() } ?: return res.getString(
            com.appcontrol.pro.R.string.v213_feed_failed_generic,
        )
        return res.getString(
            when {
                r.contains("HTTP", ignoreCase = true) ->
                    com.appcontrol.pro.R.string.v214g_feed_failed_server
                r.contains("empty", ignoreCase = true) ->
                    com.appcontrol.pro.R.string.v214g_feed_failed_empty
                r.contains("Sanity check", ignoreCase = true) ||
                    r.contains("entries", ignoreCase = true) ||
                    r.contains("dropped", ignoreCase = true) ->
                    com.appcontrol.pro.R.string.v214g_feed_failed_incomplete
                else -> com.appcontrol.pro.R.string.v214g_feed_failed_connection
            },
        )
    }

    private fun dateTimeLabel(ms: Long): String =
        java.text.DateFormat.getDateTimeInstance(
            java.text.DateFormat.MEDIUM,
            java.text.DateFormat.SHORT,
        ).format(java.util.Date(ms))

    private fun groupedCount(count: Int): String =
        java.text.NumberFormat.getIntegerInstance().format(count)

    fun onScanIntervalChange(days: Int) {
        // v2.1.4: UI first, persistence after (same-frame toggle).
        _state.update {
            it.copy(
                scanIntervalDays = com.appcontrol.pro.v2.engine.ScanSchedule
                    .sanitizeInterval(days),
            )
        }
        runCatching {
            com.appcontrol.pro.v2.platform.ScanScheduleStore(context).intervalDays = days
        }
    }

    fun onIslandAlertsChange(enabled: Boolean) {
        // v2.1.4: same-frame visible effect — the switch flips
        // now, and turning OFF cancels a showing island in the
        // same tap instead of letting it linger to its 10 s
        // expiry. Persistence follows.
        _state.update { it.copy(islandAlertsEnabled = enabled) }
        if (!enabled) {
            runCatching {
                com.appcontrol.pro.v2.platform.IslandAlerts.cancelNow(context)
            }
        }
        runCatching {
            com.appcontrol.pro.v2.platform.IslandSettings.setEnabled(context, enabled)
        }
    }

    fun onMalwareSoundChange(enabled: Boolean) {
        _state.update { it.copy(malwareSoundEnabled = enabled) }
        runCatching {
            com.appcontrol.pro.v2.platform.MalwareAlertSettings
                .setSoundEnabled(context, enabled)
        }
    }

    fun onMalwareVibrationChange(enabled: Boolean) {
        _state.update { it.copy(malwareVibrationEnabled = enabled) }
        runCatching {
            com.appcontrol.pro.v2.platform.MalwareAlertSettings
                .setVibrationEnabled(context, enabled)
        }
    }

    fun onRefreshFeeds() {
        if (_state.value.feedsRefreshing) return
        _state.update { it.copy(feedsRefreshing = true) }
        viewModelScope.launch {
            // v2.1.3: the Sources "Update now" button refreshes the
            // threat feeds AND the offline detection database, so a
            // failed database update can be retried from the same
            // card that reports it. Feed rows reload live via
            // loadFeedSources polling; DB state flows from
            // OfflineDbManager.
            val feedsJob = launch {
                runCatching {
                    com.appcontrol.pro.v2.feeds.FeedUpdater(context).refreshNow()
                }
            }
            val dbJob = launch {
                runCatching {
                    com.appcontrol.pro.v2.AppGraph.offlineDbUpdater
                        .checkAndUpdate(force = true)
                }
            }
            loadFeedSources()
            feedsJob.join()
            dbJob.join()
            _state.update { it.copy(feedsRefreshing = false) }
            loadFeedSources()
        }
    }

    private companion object {
        const val FEED_POLL_INTERVAL_MS: Long = 5_000L
        const val FEED_POLL_MAX: Int = 24
    }

}
