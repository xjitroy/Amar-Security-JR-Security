package com.appcontrol.pro.ui.v2.theme

import android.content.Context
import androidx.datastore.preferences.core.stringPreferencesKey
import com.appcontrol.pro.ui.v2.v2Prefs
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

/**
 * The one design of Amar Security (v2.1.7, Jit 9 Dec 2026):
 * **Halo** — "এই যে এলো, হ্যালো, এটাকে use করো".
 *
 * Orbit and Classic were removed in v2.1.7. The enum keeps its
 * single [HALO] entry so a stored "ORBIT"/"CLASSIC" preference
 * from an older install fails [valueOf] and migrates to Halo
 * automatically (see [DashboardDesignStore]) — no crash, no
 * reset of any other setting. Theme mode (system/light/dark/
 * AMOLED) still applies; there is no design choice anymore.
 */
enum class DashboardDesign { HALO }

/**
 * Migration holder for the retired design choice. Reads the old
 * `dashboard_design` preference and maps every stored value to
 * [DashboardDesign.HALO]: "HALO" parses directly, "ORBIT" and
 * "CLASSIC" no longer parse and fall back to Halo.
 */
object DashboardDesignStore {
    private val KEY = stringPreferencesKey("dashboard_design")

    /** Stored design migrated to Halo; [DashboardDesign.HALO] when unset/corrupt. */
    fun designFlow(context: Context): Flow<DashboardDesign> =
        context.v2Prefs.data.map { prefs ->
            prefs[KEY]
                ?.let { name -> runCatching { DashboardDesign.valueOf(name) }.getOrNull() }
                ?: DashboardDesign.HALO
        }
}
