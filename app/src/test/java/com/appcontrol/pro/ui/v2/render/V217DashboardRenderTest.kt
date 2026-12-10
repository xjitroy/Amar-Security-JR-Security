package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.hasTestTag
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.TrustedAppEntry
import com.appcontrol.pro.ui.v2.state.TrustedSource
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.InfoNote
import com.appcontrol.pro.v2.domain.DangerKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * v2.1.7 simplified dashboard (Problems 1+3+4): one status
 * header with a single Scan/Stop button, actionable threats,
 * simple protection rows, ONE compact Trusted apps summary
 * card (never 25 full rows), Danger Mode at the bottom. Moved
 * sections (weekly summary, inline history, inline non-threat
 * list, advanced tools, DB line) are absent from the dashboard.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class V217DashboardRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()

    private fun note(id: String, pkg: String, label: String) = InfoNote(
        id = id,
        packageName = pkg,
        appLabel = label,
        title = "Heavy background battery",
        reason = "Uses more battery in the background than usual.",
        evidence = "fixture",
        sourceKind = DangerKind.EXCESS_BG_BATTERY,
    )

    private fun trustedState(): DashboardUiState {
        val entries = listOf(
            TrustedAppEntry(
                "com.example.user", "User App", TrustedSource.USER,
                listOf(note("n1", "com.example.user", "User App")),
            ),
            TrustedAppEntry(
                "com.example.safe", "Safe App", TrustedSource.SAFE_LIST,
            ),
            TrustedAppEntry(
                "com.example.verified", "Verified App", TrustedSource.VERIFIED,
                listOf(note("n2", "com.example.verified", "Verified App")),
            ),
        )
        return RenderFixtures.dashboardState(emptyList())
            .copy(trustedApps = entries)
    }

    private fun setDashboard(
        state: DashboardUiState,
        dark: Boolean = false,
        onOpenTrustedApps: () -> Unit = {},
        onOpenTracking: () -> Unit = {},
        onCancelScan: () -> Unit = {},
        onStopTargetedCheck: () -> Unit = {},
    ) {
        rule.setThemedContent(
            DashboardDesign.HALO, dark, RenderConfigs.PHONE,
        ) {
            DashboardScreen(
                state = state,
                onSmartScan = {},
                onCancelScan = onCancelScan,
                onStopTargetedCheck = onStopTargetedCheck,
                onDangerAction = { _, _ -> },
                onDangerTap = {},
                onIgnoreDangerApp = {},
                onDismissDangerDetail = {},
                onOpenNotifications = {},
                onOpenBattery = {},
                onOpenData = {},
                onOpenTracking = onOpenTracking,
                onOpenDns = {},
                onOpenSmartRun = {},
                onOpenPermanentDelete = {},
                onOpenThreatHistory = {},
                onMarkNonThreat = {},
                onOpenTrustedApps = onOpenTrustedApps,
                onOpenGlobalVpn = {},
                onOpenSettings = {},
                onGrantUsageAccess = {},
                onGrantNotificationAccess = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
                onShizukuManage = {},
            )
        }
    }

    private fun tagPresent(tag: String): Boolean =
        rule.onAllNodesWithTag(tag, useUnmergedTree = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun scrollTo(tag: String) {
        rule.onNodeWithTag("dashboard_list", useUnmergedTree = true)
            .performScrollToNode(hasTestTag(tag))
        rule.settle()
    }

    @Test
    fun simplifiedSectionsRenderAndMovedSectionsAbsent() {
        setDashboard(trustedState())
        assertTrue("status headline", tagPresent("dashboard_status"))
        assertTrue("scan button", tagPresent("dashboard_scan_button"))
        scrollTo("protection_row_notifications")
        assertTrue(tagPresent("protection_row_background_apps"))
        assertTrue(tagPresent("protection_row_background_data"))
        assertTrue(tagPresent("protection_row_network_protection"))
        assertTrue(tagPresent("protection_row_dns"))
        assertTrue(tagPresent("protection_row_auto_protection"))
        assertTrue(tagPresent("protection_row_global_vpn"))
        scrollTo("trusted_apps_summary")
        assertTrue(tagPresent("trusted_apps_count"))
        // Moved off the dashboard in v2.1.7 (still reachable
        // from their own screens / Settings): the weekly
        // summary card now lives on History, and the dashboard
        // carries no individual trusted-app rows — only the
        // one summary card above.
        assertTrue("no weekly summary on dashboard", !tagPresent("weekly_summary_card"))
        assertTrue(
            "no individual trusted rows on dashboard",
            rule.onAllNodesWithTag("trusted_row_com.example.user", useUnmergedTree = true)
                .fetchSemanticsNodes().isEmpty(),
        )
    }

    @Test
    fun trustedSummaryTapOpensTrustedApps() {
        var opened = false
        setDashboard(trustedState(), onOpenTrustedApps = { opened = true })
        scrollTo("trusted_apps_summary")
        rule.onNodeWithTag("trusted_apps_summary", useUnmergedTree = true)
            .performClick()
        rule.settle()
        assertTrue(opened)
    }

    @Test
    fun protectionRowNavigates() {
        var opened = false
        setDashboard(trustedState(), onOpenTracking = { opened = true })
        scrollTo("protection_row_network_protection")
        rule.onNodeWithTag("protection_row_network_protection", useUnmergedTree = true)
            .performClick()
        rule.settle()
        assertTrue(opened)
    }

    @Test
    fun emptyTrustedHidesSummary() {
        setDashboard(RenderFixtures.dashboardState(emptyList()))
        assertTrue(!tagPresent("trusted_apps_summary"))
    }

    @Test
    fun targetedCheckLineShowsStop() {
        var stopped = false
        val state = RenderFixtures.dashboardState(emptyList())
            .copy(targetedCheckLabel = "New App")
        setDashboard(state, onStopTargetedCheck = { stopped = true })
        assertTrue(tagPresent("targeted_check_line"))
        rule.onNodeWithTag("targeted_check_stop", useUnmergedTree = true)
            .performClick()
        rule.settle()
        assertTrue(stopped)
    }

    @Test
    fun haloDarkRenders() {
        setDashboard(trustedState(), dark = true)
        assertTrue(tagPresent("dashboard_status"))
        scrollTo("trusted_apps_summary")
        assertTrue(tagPresent("trusted_apps_summary"))
    }

    @Test
    fun trustedCountsAgree() {
        // Card count text is the unified entry count (3), and
        // the three source chips are present (one per source).
        setDashboard(trustedState())
        scrollTo("trusted_apps_summary")
        val countNode = rule.onNodeWithTag("trusted_apps_count", useUnmergedTree = true)
            .fetchSemanticsNode()
        val texts = countNode.config.getOrElse(
            androidx.compose.ui.semantics.SemanticsProperties.Text,
        ) { emptyList() }.map { it.text }
        assertTrue(
            "count text $texts must contain 3",
            texts.any { it.contains("3") },
        )
        assertEquals(
            3,
            rule.onAllNodesWithTag("trusted_apps_chips", useUnmergedTree = true)
                .fetchSemanticsNodes().size.let {
                    rule.onAllNodesWithTag("trusted_chip_0", useUnmergedTree = true)
                        .fetchSemanticsNodes().size +
                        rule.onAllNodesWithTag("trusted_chip_1", useUnmergedTree = true)
                            .fetchSemanticsNodes().size +
                        rule.onAllNodesWithTag("trusted_chip_2", useUnmergedTree = true)
                            .fetchSemanticsNodes().size
                },
        )
    }
}
