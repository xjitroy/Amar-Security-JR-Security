package com.appcontrol.pro.v2.engine

import android.content.Context
import android.util.Log
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.appcontrol.pro.v2.platform.ScanScheduleStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

/**
 * Automatic-protection settings persistence (DataStore). The
 * settings model itself ([SmartRunSettings]) lives in
 * SmartRunSettingsModel.kt (pure, unit-testable without Android).
 *
 * v2.1.3 unification: the legacy Smart Run interval keys
 * (smart_run_interval / _hour / _minute / _enabled) are read once
 * by [migrateLegacyIntervalIfNeeded], mapped onto the unified
 * full-scan interval ([UnifiedScanMigration]), then cleared. The
 * single schedule control is Settings → Automatic full scan
 * (7/14/30 days, [ScanScheduleStore]).
 *
 * Flagged countries persist alongside (default CN/RU/KP/IR).
 */

private val Context.smartRunDataStore by preferencesDataStore(name = "amar_v2_settings")

/**
 * DataStore-backed automatic-protection settings and flagged
 * countries. One instance per process is fine (DataStore delegates
 * are singletons per file).
 */
class SmartRunSettingsStore(
    context: Context,
) {
    private val appContext = context.applicationContext

    val settingsFlow: Flow<SmartRunSettings> = appContext.smartRunDataStore.data.map { prefs ->
        SmartRunSettings(
            // Unified system: protection is always on. The legacy
            // enabled flag no longer gates anything user-facing.
            enabled = true,
            notifyOnDanger = prefs[KEY_NOTIFY] ?: true,
            autoRemoval = prefs[KEY_AUTO_REMOVAL] ?: false,
            scanOnNewApp = prefs[KEY_SCAN_NEW_APP] ?: true,
        )
    }

    suspend fun settings(): SmartRunSettings {
        migrateLegacyIntervalIfNeeded()
        return settingsFlow.first()
    }

    suspend fun save(settings: SmartRunSettings) {
        appContext.smartRunDataStore.edit { prefs ->
            prefs[KEY_ENABLED] = true
            prefs[KEY_NOTIFY] = settings.notifyOnDanger
            prefs[KEY_AUTO_REMOVAL] = settings.autoRemoval
            prefs[KEY_SCAN_NEW_APP] = settings.scanOnNewApp
            // Legacy interval keys are inert after migration; keep
            // them cleared so no stale schedule can resurface.
            prefs.remove(KEY_INTERVAL)
            prefs.remove(KEY_HOUR)
            prefs.remove(KEY_MINUTE)
            prefs[KEY_UNIFIED_MIGRATION] = true
        }
    }

    /**
     * Country block-list state (Jit, 9 Dec 2026). Migrates the
     * legacy single flagged set on first read, preserving the
     * exact effective set.
     */
    suspend fun countryBlockState(): CountryBlockState {
        val prefs = appContext.smartRunDataStore.data.first()
        val userBlocked = prefs[KEY_USER_BLOCKED_COUNTRIES]
        val defaultUnblocked = prefs[KEY_DEFAULT_UNBLOCKED_COUNTRIES]
        if (userBlocked != null || defaultUnblocked != null) {
            return CountryBlockState(
                userBlocked = userBlocked?.map { it.uppercase() }?.toSet() ?: emptySet(),
                defaultUnblocked = defaultUnblocked?.map { it.uppercase() }?.toSet()
                    ?: emptySet(),
            )
        }
        val legacy = prefs[KEY_FLAGGED_COUNTRIES]
        if (legacy == null) return CountryBlockState()
        val migrated = CountryBlockState.fromLegacyFlagged(legacy)
        saveCountryBlockState(migrated)
        return migrated
    }

    suspend fun saveCountryBlockState(state: CountryBlockState) {
        appContext.smartRunDataStore.edit { prefs ->
            prefs[KEY_USER_BLOCKED_COUNTRIES] = state.userBlocked
            prefs[KEY_DEFAULT_UNBLOCKED_COUNTRIES] = state.defaultUnblocked
            prefs.remove(KEY_FLAGGED_COUNTRIES)
        }
    }

    /** Blocks or allows one country; returns the new state. */
    suspend fun setCountryBlocked(code: String, blocked: Boolean): CountryBlockState {
        val next = countryBlockState().withBlocked(code, blocked)
        saveCountryBlockState(next)
        return next
    }

    /** Countries blocked right now (the Rust policy set). */
    suspend fun blockedCountries(): Set<String> = countryBlockState().effective

    /**
     * Effective blocked-country set. Scan/danger callers keep
     * this name: a blocked country is exactly the country
     * whose traffic raises FLAGGED_COUNTRY (one-state-truth).
     */
    suspend fun flaggedCountries(): Set<String> = blockedCountries()

    suspend fun saveFlaggedCountries(countries: Set<String>) {
        saveCountryBlockState(CountryBlockState.fromLegacyFlagged(countries))
    }

    /**
     * One-time v2.1.3 migration: maps the legacy Smart Run
     * interval onto the unified full-scan interval, then clears
     * the legacy keys. Toggles (notify / auto-removal /
     * scan-on-new-app) are preserved exactly as stored. Runs at
     * most once (guarded by [KEY_UNIFIED_MIGRATION]); failures
     * leave the flag unset so the next read retries — protection
     * defaults apply in the meantime, nothing is lost.
     */
    private suspend fun migrateLegacyIntervalIfNeeded() {
        runCatching {
            val prefs = appContext.smartRunDataStore.data.first()
            if (prefs[KEY_UNIFIED_MIGRATION] == true) return
            val legacyInterval = prefs[KEY_INTERVAL]
            val mappedDays = UnifiedScanMigration.mappedIntervalDays(legacyInterval)
            if (mappedDays != null && !hasExplicitScanInterval()) {
                ScanScheduleStore(appContext).intervalDays = mappedDays
                Log.i(
                    TAG,
                    "Unified scan migration: legacy interval $legacyInterval " +
                        "-> automatic full scan every $mappedDays days",
                )
            } else {
                Log.i(
                    TAG,
                    "Unified scan migration: legacy interval $legacyInterval " +
                        "-> keeping Settings full-scan interval",
                )
            }
            appContext.smartRunDataStore.edit { editPrefs ->
                editPrefs[KEY_ENABLED] = true
                editPrefs.remove(KEY_INTERVAL)
                editPrefs.remove(KEY_HOUR)
                editPrefs.remove(KEY_MINUTE)
                editPrefs[KEY_UNIFIED_MIGRATION] = true
            }
        }.onFailure { error ->
            Log.w(TAG, "Unified scan migration failed; will retry on next read", error)
        }
    }

    /**
     * True when the user explicitly chose a Settings full-scan
     * interval (ScanScheduleStore persisted it). An explicit
     * choice always wins over the legacy Smart Run mapping.
     * Reads ScanScheduleStore's prefs file directly because the
     * store's public API exposes only the sanitized value, which
     * cannot distinguish "chose 14" from "never chose".
     */
    private fun hasExplicitScanInterval(): Boolean =
        appContext.getSharedPreferences(SCAN_SCHEDULE_PREFS, Context.MODE_PRIVATE)
            .contains(SCAN_SCHEDULE_KEY_INTERVAL)

    companion object {
        private const val TAG = "SmartRunSettings"

        // ScanScheduleStore persistence identity (read-only check above).
        private const val SCAN_SCHEDULE_PREFS = "scan_schedule_v211"
        private const val SCAN_SCHEDULE_KEY_INTERVAL = "interval_days"

        private val KEY_ENABLED = booleanPreferencesKey("smart_run_enabled")
        private val KEY_INTERVAL = stringPreferencesKey("smart_run_interval")
        private val KEY_HOUR = intPreferencesKey("smart_run_hour")
        private val KEY_MINUTE = intPreferencesKey("smart_run_minute")
        private val KEY_NOTIFY = booleanPreferencesKey("smart_run_notify")
        private val KEY_AUTO_REMOVAL = booleanPreferencesKey("smart_run_auto_removal")
        private val KEY_SCAN_NEW_APP = booleanPreferencesKey("smart_run_scan_new_app")
        private val KEY_FLAGGED_COUNTRIES = stringSetPreferencesKey("flagged_countries")
        private val KEY_USER_BLOCKED_COUNTRIES =
            stringSetPreferencesKey("user_blocked_countries")
        private val KEY_DEFAULT_UNBLOCKED_COUNTRIES =
            stringSetPreferencesKey("default_unblocked_countries")
        private val KEY_UNIFIED_MIGRATION = booleanPreferencesKey("unified_scan_migration_v213")
    }
}
