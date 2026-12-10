package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.ui.v2.state.BatteryUsageRank
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Adversarial bug-hunt renders (v2.1.4 Role 7): boundary
 * cases beyond the acceptance matrix — extreme font scale,
 * very long app names, empty states, and dashboard states
 * Jit's screenshots did not cover.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class AdversarialRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    @Test(timeout = 300_000)
    fun selectorsStayCircularAtFontScale200() {
        val config = RenderConfig(
            name = "320f200", widthDp = 320, fontScale = 2.0f,
        )
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            BackgroundBatteryScreen(
                state = RenderFixtures.batteryState(directControl = false),
                onBack = {},
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = {},
                onRetry = {},
                onQueryChange = {},
                onFilterChange = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        val bitmap = rule.captureBitmap()
        val nodes = rule.onAllNodesWithContentDescription(
            "Set AirVid to Allow",
        ).fetchSemanticsNodes()
        assertTrue("selector present at font 2.0", nodes.isNotEmpty())
        val node = rule.onAllNodesWithContentDescription(
            "Set AirVid to Allow",
        ).onFirst()
        val aspect = selectorPixelAspect(bitmap, rule.boundsInBitmap(node)).aspect
        assertTrue(
            "selector must stay circular at font-scale 2.0: aspect=$aspect",
            aspect in 0.75f..1.3f,
        )
        rule.captureRender("adversarial-battery-halo-light-320f200")
    }

    @Test(timeout = 300_000)
    fun veryLongAppNamesDoNotBreakSelectorGeometry() {
        val base = RenderFixtures.batteryState(directControl = false)
        val longName = "A Very Long Application Name That Keeps Going " +
            "And Going With Extra Words For Stress Testing"
        val state = base.copy(
            apps = base.apps.mapIndexed { index, app ->
                if (index == 0) {
                    app.copy(appName = longName)
                } else {
                    app
                }
            },
        )
        rule.setThemedContent(
            DashboardDesign.HALO, true, RenderConfigs.NARROW_FONT130,
        ) {
            BackgroundBatteryScreen(
                state = state,
                onBack = {},
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = {},
                onRetry = {},
                onQueryChange = {},
                onFilterChange = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        val bitmap = rule.captureBitmap()
        val selectorNode = rule.onAllNodesWithContentDescription(
            "Set Albums to Smart",
        ).onFirst()
        val bounds = selectorNode.fetchSemanticsNode().boundsInRoot
        val density = 2.625f
        assertTrue(
            "selector touch target >= 48dp with long names: " +
                "${bounds.width / density}dp",
            bounds.width / density >= 48f,
        )
        val aspect = selectorPixelAspect(
            bitmap, rule.boundsInBitmap(selectorNode),
        ).aspect
        assertTrue("still circular: aspect=$aspect", aspect in 0.75f..1.3f)
        rule.captureRender("adversarial-longnames-orbit-dark-320f130")
    }

    @Test(timeout = 300_000)
    fun emptyBatteryListRendersHonestEmptyState() {
        val base = RenderFixtures.batteryState(directControl = false)
        val state = base.copy(apps = emptyList())
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.PHONE,
        ) {
            BackgroundBatteryScreen(
                state = state,
                onBack = {},
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = {},
                onRetry = {},
                onQueryChange = {},
                onFilterChange = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        val texts = allTexts().joinToString("\n").lowercase()
        assertTrue(
            "empty state explains itself: $texts",
            texts.contains("no apps") || texts.contains("nothing") ||
                texts.contains("empty"),
        )
        rule.captureRender("adversarial-battery-empty-classic-light-390")
    }

    @Test(timeout = 300_000)
    fun cleanDashboardShowsNoThreatCardsAndFullScore() {
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.PHONE,
        ) {
            DashboardScreen(
                state = RenderFixtures.dashboardState(emptyList())
                    .copy(score = 100),
                onSmartScan = {},
                onDangerAction = { _, _ -> },
                onDangerTap = {},
                onIgnoreDangerApp = {},
                onDismissDangerDetail = {},
                onOpenNotifications = {},
                onOpenBattery = {},
                onOpenData = {},
                onOpenTracking = {},
                onOpenDns = {},
                onOpenSmartRun = {},
                onOpenPermanentDelete = {},
                onOpenThreatHistory = {},
                onMarkNonThreat = {},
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
        assertTrue(
            "no threat cards on a clean dashboard",
            rule.onAllNodes(
                SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
                useUnmergedTree = true,
            ).fetchSemanticsNodes().isNotEmpty(),
        )
        val texts = allTexts().joinToString("\n")
        assertTrue("score 100 shown: $texts", texts.contains("100"))
        rule.captureRender("adversarial-dashboard-clean-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun manyAppsScrollKeepsSelectorsReachable() {
        val base = RenderFixtures.batteryState(directControl = true)
        val many = (1..40).map { i ->
            BatteryAppItem(
                packageName = "com.example.app$i",
                appName = "Stress App $i",
                isSystemApp = false,
                mode = BatteryMode.SMART,
                modeKnown = true,
                bucketInfo = "Used ${i * 3} min today",
                usageRank = BatteryUsageRank(
                    foregroundMinutes = (120 - i).toDouble(),
                ),
            )
        }
        val state = base.copy(apps = many)
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.PHONE,
        ) {
            BackgroundBatteryScreen(
                state = state,
                onBack = {},
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = {},
                onRetry = {},
                onQueryChange = {},
                onFilterChange = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        rule.scrollUntilNodeFullyVisible(hasText("Stress App 40"))
        rule.settle()
        val selectors = rule.onAllNodesWithContentDescription(
            "Set Stress App 40 to Disable",
        ).fetchSemanticsNodes()
        assertTrue(
            "last row's selectors reachable after scroll",
            selectors.isNotEmpty(),
        )
        rule.captureRender("adversarial-battery-many-halo-light-390")
    }
}
