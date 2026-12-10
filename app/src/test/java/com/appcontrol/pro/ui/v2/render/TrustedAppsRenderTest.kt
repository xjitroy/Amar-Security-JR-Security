package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import com.appcontrol.pro.ui.v2.screens.TrustedAppsScreen
import com.appcontrol.pro.ui.v2.state.TrustedAppEntry
import com.appcontrol.pro.ui.v2.state.TrustedSource
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.InfoNote
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Unified Trusted apps list (v2.1.7 Problem 4): verified +
 * Safe List + user-trusted in ONE list with honest source tags;
 * behavior notes attached to their app; remove-from-trusted
 * only where removal is meaningful (never for verified apps);
 * search filters; empty state is calm.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class TrustedAppsRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun note(pkg: String, label: String) = InfoNote(
        id = "info-$pkg",
        packageName = pkg,
        appLabel = label,
        title = "Heavy background battery",
        reason = "Uses more battery in the background than usual.",
        evidence = "fixture",
        sourceKind = DangerKind.EXCESS_BG_BATTERY,
    )

    private val entries = listOf(
        TrustedAppEntry(
            "com.example.user", "User App", TrustedSource.USER,
            listOf(note("com.example.user", "User App")),
        ),
        TrustedAppEntry("com.example.safe", "Safe App", TrustedSource.SAFE_LIST),
        TrustedAppEntry(
            "com.example.verified", "Verified App", TrustedSource.VERIFIED,
            listOf(note("com.example.verified", "Verified App")),
        ),
    )

    private fun setScreen(
        list: List<TrustedAppEntry> = entries,
        onRemoveTrusted: (String) -> Unit = {},
    ) {
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            TrustedAppsScreen(
                entries = list,
                onBack = {},
                onRemoveTrusted = onRemoveTrusted,
            )
        }
    }

    private fun tagPresent(tag: String): Boolean =
        rule.onAllNodesWithTag(tag, useUnmergedTree = true)
            .fetchSemanticsNodes().isNotEmpty()

    @Test
    fun unifiedListShowsAllThreeSourcesWithGroups() {
        setScreen()
        assertTrue(tagPresent("trusted_group_USER"))
        assertTrue(tagPresent("trusted_group_SAFE_LIST"))
        assertTrue(tagPresent("trusted_group_VERIFIED"))
        assertTrue(tagPresent("trusted_row_com.example.user"))
        assertTrue(tagPresent("trusted_row_com.example.safe"))
        assertTrue(tagPresent("trusted_row_com.example.verified"))
    }

    @Test
    fun removeOfferedForUserAndSafeButNotVerified() {
        setScreen()
        assertTrue(tagPresent("trusted_remove_com.example.user"))
        assertTrue(tagPresent("trusted_remove_com.example.safe"))
        assertTrue(!tagPresent("trusted_remove_com.example.verified"))
    }

    @Test
    fun removeTapReportsPackage() {
        var removed: String? = null
        setScreen(onRemoveTrusted = { removed = it })
        rule.onNodeWithTag("trusted_remove_com.example.user", useUnmergedTree = true)
            .performClick()
        rule.settle()
        assertEquals("com.example.user", removed)
    }

    @Test
    fun searchFiltersRows() {
        setScreen()
        rule.onNodeWithTag("trusted_search", useUnmergedTree = true)
            .performTextInput("Safe")
        rule.settle()
        assertTrue(tagPresent("trusted_row_com.example.safe"))
        assertTrue(!tagPresent("trusted_row_com.example.user"))
        assertTrue(!tagPresent("trusted_row_com.example.verified"))
    }

    @Test
    fun emptyStateIsCalm() {
        setScreen(list = emptyList())
        assertTrue(tagPresent("trusted_apps_empty"))
    }

    @Test
    fun haloDarkRenders() {
        rule.setThemedContent(DashboardDesign.HALO, true, RenderConfigs.PHONE) {
            TrustedAppsScreen(entries = entries, onBack = {})
        }
        assertTrue(tagPresent("trusted_row_com.example.user"))
    }
}
