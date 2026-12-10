package com.appcontrol.pro.ui.v2.render

import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.ui.v2.theme.DashboardDesignStore
import com.appcontrol.pro.ui.v2.v2Prefs
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Theme migration (v2.1.7 Problem 3): installs that stored
 * ORBIT or CLASSIC migrate to Halo automatically — no crash,
 * no reset of other settings. Halo is the only design left.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class ThemeMigrationTest {

    private val key = stringPreferencesKey("dashboard_design")

    @Test
    fun storedOrbitMigratesToHalo() = runBlocking {
        val context = RuntimeEnvironment.getApplication()
        context.v2Prefs.edit { it[key] = "ORBIT" }
        assertEquals(
            DashboardDesign.HALO,
            DashboardDesignStore.designFlow(context).first(),
        )
    }

    @Test
    fun storedClassicMigratesToHalo() = runBlocking {
        val context = RuntimeEnvironment.getApplication()
        context.v2Prefs.edit { it[key] = "CLASSIC" }
        assertEquals(
            DashboardDesign.HALO,
            DashboardDesignStore.designFlow(context).first(),
        )
    }

    @Test
    fun unsetAndHaloStayHalo() = runBlocking {
        val context = RuntimeEnvironment.getApplication()
        context.v2Prefs.edit { it.remove(key) }
        assertEquals(
            DashboardDesign.HALO,
            DashboardDesignStore.designFlow(context).first(),
        )
        context.v2Prefs.edit { it[key] = "HALO" }
        assertEquals(
            DashboardDesign.HALO,
            DashboardDesignStore.designFlow(context).first(),
        )
    }

    @Test
    fun haloIsTheOnlyDesign() {
        assertEquals(listOf(DashboardDesign.HALO), DashboardDesign.entries.toList())
    }
}
