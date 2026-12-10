package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.ui.v2.ThreatPriority
import com.appcontrol.pro.ui.v2.screens.AllThreatsScreen
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.FixAllItemOutcome
import com.appcontrol.pro.ui.v2.state.FixAllItemResult
import com.appcontrol.pro.ui.v2.state.FixAllProgress
import com.appcontrol.pro.ui.v2.state.bulkFixPlan
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performSemanticsAction
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Capped-dashboard rendered tests (v2.1.4 Worker C): 7+
 * threats show 4 capped cards + View all across themes;
 * View all opens the complete All Threats list; bulk
 * "Fix all" confirmation (per-action counts, malware
 * excluded) + per-item results render; core system apps
 * absent from dangers.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class CappedDashboardRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()

    private val appNames = listOf(
        "Flashlight", "Albums", "FakeBank", "Chat App",
        "Music", "AirVid", "Sync App", "Writer",
    )

    private fun manyThreatsState(): DashboardUiState {
        val dangers = listOf(
            RenderFixtures.oemRevocableDanger(),
            RenderFixtures.albumsDanger(),
            RenderFixtures.malwareDanger(),
        )
        val findings = dangers.mapIndexed { index, danger ->
            RenderFixtures.finding(
                context, danger, true,
                scorePoints = 8, fixable = true,
            ).copy(
                id = "danger-$index",
                appName = appNames[index],
            )
        } + (3 until 8).map { index ->
            RenderFixtures.finding(
                context, RenderFixtures.oemRevocableDanger(), true,
                scorePoints = 4, fixable = true,
            ).copy(
                id = "danger-$index",
                appName = appNames[index],
                packageName = "com.example.app$index",
            )
        }
        return RenderFixtures.dashboardState(findings, shizukuConnected = true)
    }

    private fun setDashboard(
        state: DashboardUiState,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        onOpenAllThreats: () -> Unit = {},
        onFixAll: () -> Unit = {},
    ) {
        rule.setThemedContent(design, dark, RenderConfigs.PHONE) {
            DashboardScreen(
                state = state,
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
                onFixAll = onFixAll,
                onOpenAllThreats = onOpenAllThreats,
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

    private fun textPresent(fragment: String): Boolean =
        rule.onAllNodesWithText(fragment, substring = true, ignoreCase = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    private fun scrollToThreats() {
        rule.scrollUntilNodeFullyVisible(hasText("FakeBank"))
        rule.settle()
    }

    @Test(timeout = 300_000)
    fun capLogicShowsFourAndHasMore() {
        val state = manyThreatsState()
        assertEquals(8, state.displayedDangers.size)
        assertEquals(
            ThreatPriority.DASHBOARD_CAP,
            ThreatPriority.capped(state.displayedDangers).size,
        )
        assertTrue(ThreatPriority.hasMore(state.displayedDangers))
        // Malware first in priority order.
        assertEquals(
            "FakeBank",
            ThreatPriority.ordered(state.displayedDangers).first().appName,
        )
    }

    @Test(timeout = 300_000)
    fun cappedDashboardShowsFourCardsPlusViewAllAcrossThemes() {
        val failures = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                setDashboard(manyThreatsState(), design, dark)
                scrollToThreats()
                rule.captureRender(
                    "capped-dashboard-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-390",
                )
                val label = "${designName(design)}/${if (dark) "dark" else "light"}"
                val cards = rule.onAllNodesWithTag(
                    "threat_card", useUnmergedTree = true,
                ).fetchSemanticsNodes().size
                if (!tagPresent("threats_view_all_button")) {
                    rule.scrollUntilNodeFullyVisible(hasText("View all", substring = true))
                    rule.settle()
                }
                val viewAll = tagPresent("threats_view_all_button")
                val showing = allTexts().any {
                    it.contains("4") && it.contains("8")
                }
                if (cards > 4 || !viewAll || !showing) {
                    failures += "$label cards=$cards viewAll=$viewAll showing=$showing"
                }
            }
        }
        checkRendered(failures.isEmpty()) {
            "7+ threats must cap at 4 cards + View all with truthful count: $failures"
        }
    }

    @Test(timeout = 300_000)
    fun viewAllOpensCompleteList() {
        var opened = false
        setDashboard(
            manyThreatsState(),
            onOpenAllThreats = { opened = true },
        )
        scrollToThreats()
        rule.scrollUntilNodeFullyVisible(hasText("View all", substring = true))
        rule.settle()
        rule.onAllNodesWithTag("threats_view_all_button").onFirst()
            .performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        rule.settleStable()
        assertTrue("View all must route to All Threats", opened)

        // The complete list renders every threat.
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.PHONE,
        ) {
            AllThreatsScreen(
                state = manyThreatsState(),
                onBack = {},
                onDangerAction = { _, _ -> },
                onDangerTap = {},
                onIgnoreDangerApp = {},
                onDismissDangerDetail = {},
                onMarkNonThreat = {},
            )
        }
        rule.settle()
        rule.captureRender("capped-all-threats-halo-light-390")
        for (name in appNames) {
            if (!textPresent(name)) {
                rule.scrollUntilNodeFullyVisible(hasText(name))
                rule.settle()
            }
            checkRendered(textPresent(name)) {
                "All Threats list must contain $name"
            }
        }
    }

    @Test(timeout = 300_000)
    fun fixAllConfirmationAndPerItemResultsRender() {
        val base = manyThreatsState()
        val plan = bulkFixPlan(base.displayedDangers)
        assertEquals(
            "every threat accounted for exactly once",
            base.displayedDangers.size, plan.totalListed,
        )
        assertTrue(
            "malware excluded from bulk fix",
            plan.malwareExcluded.any { it.appName == "FakeBank" },
        )

        var fixAllTapped = false
        setDashboard(base, onFixAll = { fixAllTapped = true })
        scrollToThreats()
        checkRendered(tagPresent("fix_all_button")) {
            "Fix all button must render with multiple fixable threats"
        }
        rule.onAllNodesWithTag("fix_all_button").onFirst().performClick()
        rule.settle()
        assertTrue(fixAllTapped)

        // Confirmation state: per-action counts + malware note.
        setDashboard(base.copy(fixAllConfirmPlan = plan))
        rule.settle()
        rule.captureRender("capped-fix-all-confirm-halo-light-390")
        checkRendered(tagPresent("fix_all_confirm_run")) {
            "confirmation run action must render"
        }
        checkRendered(tagPresent("fix_all_confirm_malware")) {
            "confirmation must state the malware exclusion"
        }
        val confirmTexts = allTexts().joinToString("\n")
        checkRendered(
            confirmTexts.contains("FakeBank") ||
                confirmTexts.lowercase().contains("malware"),
        ) { "confirmation names the excluded malware: $confirmTexts" }

        // Results state: per-item outcomes.
        val results = listOf(
            FixAllItemResult("Flashlight", FixAllItemOutcome.FIXED),
            FixAllItemResult("Albums", FixAllItemOutcome.MITIGATED),
            FixAllItemResult(
                "FakeBank", FixAllItemOutcome.SKIPPED,
                "Malware is handled one app at a time",
            ),
            FixAllItemResult(
                "Music", FixAllItemOutcome.FAILED,
                "Could not verify the change",
            ),
        )
        setDashboard(
            base.copy(
                fixAllProgress = FixAllProgress(
                    total = 4,
                    done = 4,
                    currentAppName = "",
                    failed = 1,
                    results = results,
                    finished = true,
                ),
            ),
        )
        rule.settle()
        rule.captureRender("capped-fix-all-results-halo-light-390")
        checkRendered(tagPresent("fix_all_results")) {
            "per-item results must render"
        }
        val resultTexts = allTexts().joinToString("\n")
        for (name in listOf("Flashlight", "Albums", "FakeBank", "Music")) {
            checkRendered(resultTexts.contains(name)) {
                "results must list $name: $resultTexts"
            }
        }
        checkRendered(
            resultTexts.contains("Could not verify the change"),
        ) { "failed item carries its reason: $resultTexts" }
    }

    @Test(timeout = 300_000)
    fun coreSystemAppsAbsentFromDashboardDangers() {
        val state = RenderFixtures.dashboardState(
            listOf(
                RenderFixtures.finding(
                    context, RenderFixtures.oemRevocableDanger(), true,
                    scorePoints = 12, fixable = true,
                ),
            ),
            shizukuConnected = true,
        )
        setDashboard(state)
        rule.scrollUntilNodeFullyVisible(hasText("Flashlight"))
        rule.settle()
        for (core in listOf(
            "Dialer", "Phone Services", "Contacts Storage",
            "Fused Location", "Passpoint", "Shell", "Settings",
            "Edge Gallery", "Files", "Play Music",
        )) {
            checkRendered(!textPresent(core)) {
                "core system app $core must not appear as a danger"
            }
        }
        rule.captureRender("capped-core-absent-halo-light-390")
    }

    /**
     * #15: the bulk-fix results box has a FIXED height with
     * internal scrolling — 20 results do not grow the panel
     * or push the UI below it, and Stop stays visible.
     */
    @Test(timeout = 300_000)
    fun bulkFixPanelFixedHeightWithManyResults() {
        val results = (1..20).map { i ->
            com.appcontrol.pro.ui.v2.state.FixAllItemResult(
                appName = "App $i",
                outcome = if (i % 3 == 0) {
                    com.appcontrol.pro.ui.v2.state.FixAllItemOutcome.FAILED
                } else {
                    com.appcontrol.pro.ui.v2.state.FixAllItemOutcome.FIXED
                },
                reason = if (i % 3 == 0) {
                    "Could not fix — the phone maker protects it"
                } else {
                    ""
                },
            )
        }
        val state = RenderFixtures.dashboardState(
            listOf(
                RenderFixtures.finding(
                    context, RenderFixtures.oemRevocableDanger(), true,
                    scorePoints = 12, fixable = true,
                ),
            ),
            shizukuConnected = true,
        ).copy(
            fixAllProgress = com.appcontrol.pro.ui.v2.state.FixAllProgress(
                total = 31, done = 20, currentAppName = "App 21",
                failed = 6, results = results,
            ),
        )
        setDashboard(state)
        rule.scrollUntilNodeFullyVisible(hasTestTag("fix_all_progress"))
        rule.settle()
        val box = rule.onNodeWithTag("fix_all_results")
            .fetchSemanticsNode().boundsInRoot
        val density = rule.density.density
        val heightDp: Float = (box.bottom - box.top) / density
        checkRendered(heightDp in 150f..176f) {
            "results box must stay fixed-height, was $heightDp"
        }
        checkRendered(textPresent("Stop")) { "Stop stays visible" }
        checkRendered(!textPresent("android:system_alert_window")) {
            "no raw op text in the panel"
        }
        rule.captureRender("bulk-fix-fixed-panel-halo-light-390")
    }
}
