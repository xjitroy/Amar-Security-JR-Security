package com.appcontrol.pro.v2.behavior

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

/**
 * Behavior Detection settings (DataStore `amar_behavior_prefs`).
 *
 * - [sensitivityFlow]: LOW / NORMAL / HIGH (default NORMAL) — scales the
 *   absolute thresholds in [BehaviorRules] and [NetworkSuspicion].
 * - Ignored apps: CRUD backed by `amar_behavior.db.ignored_apps`
 *   ([IgnoredAppsStore]); the ignore list suppresses BEHAVIOR findings
 *   only — offline-engine, flagged-country, and threat-feed findings are
 *   never suppressed by it (coordinator enforces that boundary).
 *
 * The country watchlist already lives in
 * [com.appcontrol.pro.v2.engine.SmartRunSettingsStore] and is deliberately
 * NOT duplicated here. All feeds are keyless (v2.1.1).
 */
private val Context.behaviorDataStore by preferencesDataStore(name = "amar_behavior_prefs")

class BehaviorSettings(
    context: Context,
    private val behaviorDb: BehaviorDb = BehaviorDb.get(context),
) {
    private val appContext = context.applicationContext

    /** Live sensitivity (default NORMAL). */
    val sensitivityFlow: Flow<Sensitivity> = appContext.behaviorDataStore.data.map { prefs ->
        runCatching { Sensitivity.valueOf(prefs[KEY_SENSITIVITY] ?: "") }
            .getOrDefault(Sensitivity.NORMAL)
    }

    suspend fun sensitivity(): Sensitivity = sensitivityFlow.first()

    suspend fun setSensitivity(sensitivity: Sensitivity) {
        appContext.behaviorDataStore.edit { prefs ->
            prefs[KEY_SENSITIVITY] = sensitivity.name
        }
    }

    // -- Ignored apps (behavior findings only) --------------------------------

    /** Live ignored-package set (call [refreshIgnored] once before first use). */
    val ignoredFlow: StateFlow<Set<String>> = behaviorDb.ignoredAppsStore.ignoredFlow

    suspend fun refreshIgnored(): Set<String> = behaviorDb.ignoredAppsStore.refresh()

    suspend fun ignoredApps(): Set<String> = behaviorDb.ignoredAppsStore.ignored()

    suspend fun ignoreApp(packageName: String, note: String? = null) =
        behaviorDb.ignoredAppsStore.ignore(packageName, note)

    suspend fun unignoreApp(packageName: String) =
        behaviorDb.ignoredAppsStore.unignore(packageName)

    suspend fun ignoredEntries(): List<IgnoredAppsStore.IgnoredEntry> =
        behaviorDb.ignoredAppsStore.entries()

    companion object {
        private val KEY_SENSITIVITY = stringPreferencesKey("behavior_sensitivity")
    }
}
