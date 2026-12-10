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
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.bulkRankScore
import com.appcontrol.pro.ui.v2.rankBulkApps
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.screens.BackgroundDataScreen
import com.appcontrol.pro.ui.v2.screens.NotificationControlScreen
import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.state.BatteryUiState
import com.appcontrol.pro.ui.v2.state.BatteryUsageRank
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.ui.v2.state.rankBatteryApps
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Usage-ranking + reversible-action tests (v2.1.4 Worker C):
 * most-used first in Background Apps / Background Data /
 * Notification Control, one unified order (a heavily-used
 * system app ranks above a rarely-used user app — no
 * system-at-bottom grouping), stable total order, search over
 * the ranked list preserves order, fallback ranking when
 * UsageStats is unavailable (section metric decides), and
 * reversible selection actions (restrict<->allow,
 * notifications off<->on) with readback-verified state chips
 * and direction-clear labels.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class RankingReversibleTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    // -- Pure ranking ----------------------------------------------------

    private fun batteryItem(
        name: String,
        pkg: String,
        system: Boolean,
        rank: BatteryUsageRank,
    ): BatteryAppItem = BatteryAppItem(
        packageName = pkg,
        appName = name,
        mode = BatteryMode.SMART,
        modeKnown = true,
        isSystemApp = system,
        usageRank = rank,
    )

    @Test(timeout = 300_000)
    fun batteryRankingMostUsedFirstSystemNotPushedDown() {
        val items = listOf(
            batteryItem(
                "Rare User App", "com.example.rare", false,
                BatteryUsageRank(foregroundMinutes = 2.0),
            ),
            batteryItem(
                "Heavy System App", "com.android.heavy", true,
                BatteryUsageRank(foregroundMinutes = 240.0),
            ),
            batteryItem(
                "Mid User App", "com.example.mid", false,
                BatteryUsageRank(foregroundMinutes = 60.0),
            ),
        )
        val ranked = rankBatteryApps(items)
        assertEquals(
            listOf("Heavy System App", "Mid User App", "Rare User App"),
            ranked.map { it.appName },
        )
    }

    @Test(timeout = 300_000)
    fun batteryRankingFallbackTiersAndStability() {
        val items = listOf(
            batteryItem("NoSignal", "com.example.none", false, BatteryUsageRank()),
            batteryItem(
                "BucketActive", "com.example.bucket", false,
                BatteryUsageRank(standbyBucket = 10),
            ),
            batteryItem(
                "EstimateHigh", "com.example.est", false,
                BatteryUsageRank(estimateScore = 90.0),
            ),
            batteryItem(
                "MeasuredLow", "com.example.meas", false,
                BatteryUsageRank(foregroundMinutes = 1.0),
            ),
        )
        val ranked = rankBatteryApps(items)
        assertEquals(
            "measured > estimate > bucket > none",
            listOf("MeasuredLow", "EstimateHigh", "BucketActive", "NoSignal"),
            ranked.map { it.appName },
        )
        // Stable: equal ranks keep name order across shuffles.
        val ties = listOf(
            batteryItem(
                "Beta", "com.example.beta", false,
                BatteryUsageRank(foregroundMinutes = 10.0, lastUsedMs = 5),
            ),
            batteryItem(
                "Alpha", "com.example.alpha", false,
                BatteryUsageRank(foregroundMinutes = 10.0, lastUsedMs = 5),
            ),
        )
        assertEquals(
            listOf("Alpha", "Beta"),
            rankBatteryApps(ties).map { it.appName },
        )
        assertEquals(
            rankBatteryApps(ties).map { it.appName },
            rankBatteryApps(ties.reversed()).map { it.appName },
        )
    }

    @Test(timeout = 300_000)
    fun bulkRankingBasisIsGlobalAndMetricFallback() {
        // Daily metric decides (Jit 10:56 IST: notifications/day,
        // data/day); foreground minutes break ties when measured.
        val withUsage = bulkRankScore(
            metricPerDay = 999.0, foregroundMinutes = 30.0,
            metricSecondary = 0.0,
        )
        assertEquals(999.0, withUsage.primary, 0.0)
        assertEquals(30.0, withUsage.secondary, 0.0)
        // Without foreground data, the section metric breaks ties;
        // an unmeasured daily metric ranks as 0.
        val fallback = bulkRankScore(
            metricPerDay = 999.0, foregroundMinutes = null,
            metricSecondary = 5.0,
        )
        assertEquals(999.0, fallback.primary, 0.0)
        assertEquals(5.0, fallback.secondary, 0.0)
        val unmeasured = bulkRankScore(
            metricPerDay = null, foregroundMinutes = null,
            metricSecondary = 5.0,
        )
        assertEquals(0.0, unmeasured.primary, 0.0)

        fun bulk(name: String, pkg: String, system: Boolean, p: Double) =
            BulkAppItem(
                packageName = pkg, appName = name,
                state = BulkAppState.ALLOWED,
                isSystemApp = system,
                rankPrimary = p, rankSecondary = 0.0,
            )
        val ranked = rankBulkApps(
            listOf(
                bulk("Rare User", "com.example.rare", false, 1.0),
                bulk("Heavy System", "com.android.heavy", true, 500.0),
                bulk("Mid User", "com.example.mid", false, 50.0),
            ),
        )
        assertEquals(
            listOf("Heavy System", "Mid User", "Rare User"),
            ranked.map { it.appName },
        )
    }

    @Test(timeout = 300_000)
    fun searchPreservesRankedOrder() {
        val state = BatteryUiState(
            apps = rankBatteryApps(
                listOf(
                    batteryItem(
                        "Chat Alpha", "com.example.ca", false,
                        BatteryUsageRank(foregroundMinutes = 5.0),
                    ),
                    batteryItem(
                        "Chat Beta", "com.example.cb", false,
                        BatteryUsageRank(foregroundMinutes = 50.0),
                    ),
                    batteryItem(
                        "Other", "com.example.other", false,
                        BatteryUsageRank(foregroundMinutes = 500.0),
                    ),
                ),
            ),
            query = "chat",
        )
        assertEquals(
            listOf("Chat Beta", "Chat Alpha"),
            state.visibleApps.map { it.appName },
        )
        val bulkState = BulkUiState(
            apps = rankBulkApps(
                listOf(
                    BulkAppItem(
                        "com.example.ca", "Chat Alpha",
                        rankPrimary = 5.0,
                    ),
                    BulkAppItem(
                        "com.example.cb", "Chat Beta",
                        rankPrimary = 50.0,
                    ),
                ),
            ),
            query = "chat",
        )
        assertEquals(
            listOf("Chat Beta", "Chat Alpha"),
            bulkState.visibleApps.map { it.appName },
        )
    }

    // -- Rendered order ----------------------------------------------------

    private fun nameY(name: String): Float {
        val nodes = rule.onAllNodesWithText(name).fetchSemanticsNodes()
        assertTrue("$name must be rendered", nodes.isNotEmpty())
        return nodes.first().boundsInRoot.top
    }

    @Test(timeout = 300_000)
    fun batteryRenderShowsRankedOrderWithSystemApps() {
        val state = BatteryUiState(
            shizukuStatus = ShizukuStatus.NotRunning,
            directControl = false,
            showSystemApps = true,
            apps = rankBatteryApps(
                listOf(
                    batteryItem(
                        "Rare User App", "com.example.rare", false,
                        BatteryUsageRank(foregroundMinutes = 2.0),
                    ),
                    batteryItem(
                        "Heavy System App", "com.android.heavy", true,
                        BatteryUsageRank(foregroundMinutes = 240.0),
                    ),
                    batteryItem(
                        "Mid User App", "com.example.mid", false,
                        BatteryUsageRank(foregroundMinutes = 60.0),
                    ),
                ),
            ),
        )
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.PHONE,
        ) {
            BackgroundBatteryScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onFilterChange = {},
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = {},
                onRetry = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        rule.settle()
        rule.captureRender("ranking-battery-halo-light-390")
        assertTrue(
            "heavily-used system app ranks above rarely-used user app",
            nameY("Heavy System App") < nameY("Mid User App") &&
                nameY("Mid User App") < nameY("Rare User App"),
        )
    }

    private fun bulkItem(
        name: String,
        pkg: String,
        state: BulkAppState,
        primary: Double,
        alreadyApplied: Boolean = false,
        canRestore: Boolean = false,
        system: Boolean = false,
    ): BulkAppItem = BulkAppItem(
        packageName = pkg,
        appName = name,
        state = state,
        detailLabel = "Used 1 h today",
        alreadyApplied = alreadyApplied,
        canRestore = canRestore,
        isSystemApp = system,
        rankPrimary = primary,
        rankSecondary = 0.0,
    )

    private fun setBulk(
        kind: String,
        state: BulkUiState,
        onRestoreOne: (String) -> Unit = {},
    ) {
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.PHONE,
        ) {
            val common: @androidx.compose.runtime.Composable () -> Unit = {
                if (kind == "data") {
                    BackgroundDataScreen(
                        state = state,
                        onBack = {},
                        onQueryChange = {},
                        onShowSystemChange = {},
                        onToggleApp = {},
                        onSelectAllVisible = {},
                        onClearSelection = {},
                        onConfirmApply = {},
                        onRetry = {},
                        onDismissResults = {},
                        onRestoreOne = onRestoreOne,
                        onOpenAppSettings = {},
                        onToggleWalkthroughDone = {},
                        onShizukuDownload = {},
                        onShizukuStart = {},
                        onShizukuAuthorize = {},
                    )
                } else {
                    NotificationControlScreen(
                        state = state,
                        onBack = {},
                        onQueryChange = {},
                        onShowSystemChange = {},
                        onToggleApp = {},
                        onSelectAllVisible = {},
                        onClearSelection = {},
                        onConfirmApply = {},
                        onRetry = {},
                        onDismissResults = {},
                        onRestoreOne = onRestoreOne,
                        onOpenAppSettings = {},
                        onToggleWalkthroughDone = {},
                        onShizukuDownload = {},
                        onShizukuStart = {},
                        onShizukuAuthorize = {},
                    )
                }
            }
            common()
        }
    }

    @Test(timeout = 300_000)
    fun bulkRenderShowsRankedOrder() {
        val state = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(2000, 13, true),
            directControl = true,
            showSystemApps = true,
            apps = rankBulkApps(
                listOf(
                    bulkItem("Rare User", "com.example.rare", BulkAppState.ALLOWED, 1.0),
                    bulkItem(
                        "Heavy System", "com.android.heavy",
                        BulkAppState.ALLOWED, 500.0, system = true,
                    ),
                    bulkItem("Mid User", "com.example.mid", BulkAppState.ALLOWED, 50.0),
                ),
            ),
        )
        setBulk("data", state)
        rule.settle()
        rule.captureRender("ranking-data-halo-light-390")
        assertTrue(
            nameY("Heavy System") < nameY("Mid User") &&
                nameY("Mid User") < nameY("Rare User"),
        )
    }

    // -- Reversible actions --------------------------------------------------

    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    @Test(timeout = 300_000)
    fun bgDataRestrictAllowRoundTripWithVerifiedChip() {
        var state = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(2000, 13, true),
            directControl = true,
            apps = listOf(
                bulkItem(
                    "AirVid", "com.example.airvid",
                    BulkAppState.RESTRICTED, 100.0,
                    alreadyApplied = true, canRestore = true,
                ),
            ),
        )
        val restored = mutableListOf<String>()
        setBulk("data", state) { pkg ->
            restored += pkg
            // Readback-verified flip: state re-reads as ALLOWED.
            state = state.copy(
                apps = state.apps.map {
                    it.copy(
                        state = BulkAppState.ALLOWED,
                        alreadyApplied = false, canRestore = false,
                    )
                },
            )
        }
        rule.settle()
        rule.captureRender("reversible-data-restricted-halo-light-390")
        val before = allTexts().joinToString("\n")
        assertTrue(
            "restricted chip + direction-clear restore: $before",
            before.contains("Restricted") &&
                (before.contains("Restore") || before.contains("Allow")),
        )
        rule.onAllNodesWithText("Restore", substring = true)
            .fetchSemanticsNodes().ifEmpty {
                rule.onAllNodesWithText("Allow", substring = true)
                    .fetchSemanticsNodes()
            }
        val restoreNodes = rule.onAllNodesWithText("Restore", substring = true)
            .fetchSemanticsNodes()
        if (restoreNodes.isNotEmpty()) {
            rule.onAllNodesWithText("Restore", substring = true)
                .onFirst().performClick()
        } else {
            rule.onAllNodesWithText("Allow", substring = true)
                .onFirst().performClick()
        }
        rule.settle()
        assertEquals(listOf("com.example.airvid"), restored)
        // Re-render with the readback state: chip now Allowed and
        // the row is selectable again (restrict direction back).
        setBulk("data", state)
        rule.settle()
        rule.captureRender("reversible-data-allowed-halo-light-390")
        val after = allTexts().joinToString("\n")
        assertTrue(
            "chip reflects verified ALLOWED state: $after",
            after.contains("Allowed"),
        )
        assertTrue(
            "restore action gone once allowed: $after",
            !after.contains("Restore"),
        )
    }

    @Test(timeout = 300_000)
    fun notificationOffOnRoundTripWithVerifiedChip() {
        var state = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(2000, 13, true),
            directControl = true,
            apps = listOf(
                bulkItem(
                    "Chat App", "com.example.chat",
                    BulkAppState.DISABLED, 100.0,
                    alreadyApplied = true, canRestore = true,
                ),
            ),
        )
        val restored = mutableListOf<String>()
        setBulk("notif", state) { pkg ->
            restored += pkg
            state = state.copy(
                apps = state.apps.map {
                    it.copy(
                        state = BulkAppState.ENABLED,
                        alreadyApplied = false, canRestore = false,
                    )
                },
            )
        }
        rule.settle()
        rule.captureRender("reversible-notif-off-halo-light-390")
        val before = allTexts().joinToString("\n")
        assertTrue(
            "off chip + turn-back-on action: $before",
            (before.contains("Off") || before.contains("Disabled")) &&
                (before.contains("Restore") || before.contains("Turn on")),
        )
        val restoreNodes = rule.onAllNodesWithText("Restore", substring = true)
            .fetchSemanticsNodes()
        if (restoreNodes.isNotEmpty()) {
            rule.onAllNodesWithText("Restore", substring = true)
                .onFirst().performClick()
        } else {
            rule.onAllNodesWithText("Turn on", substring = true)
                .onFirst().performClick()
        }
        rule.settle()
        assertEquals(listOf("com.example.chat"), restored)
        setBulk("notif", state)
        rule.settle()
        rule.captureRender("reversible-notif-on-halo-light-390")
        val after = allTexts().joinToString("\n")
        assertTrue(
            "chip reflects verified ON state: $after",
            after.contains("On") || after.contains("Enabled"),
        )
    }

    @Test(timeout = 300_000)
    fun directionClearModeLabelsRender() {
        // Restrict/Allow (data) and Turn off/Turn on (notif)
        // labels make the action direction unambiguous.
        val dataState = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(2000, 13, true),
            directControl = true,
            apps = listOf(
                bulkItem("AirVid", "com.example.airvid", BulkAppState.ALLOWED, 10.0),
            ),
        )
        setBulk("data", dataState)
        rule.settle()
        val dataTexts = allTexts().joinToString("\n")
        assertTrue(
            "data direction label present: $dataTexts",
            dataTexts.contains("Restrict") || dataTexts.contains("Allow"),
        )
        rule.captureRender("reversible-data-labels-halo-light-390")
    }
}
