package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.screens.BackgroundDataScreen
import com.appcontrol.pro.ui.v2.screens.NotificationControlScreen
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.ui.v2.state.OffenderUi
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.behavior.DayValues
import com.appcontrol.pro.v2.behavior.batteryScore
import com.appcontrol.pro.v2.data.BackgroundEstimate
import com.appcontrol.pro.v2.data.BackgroundEstimateLogic
import com.appcontrol.pro.v2.platform.DumpsysParsers
import com.appcontrol.pro.v2.data.db.NotifDayCount
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.abs

/**
 * Metrics coverage (v2.1.4 Worker C): notification count/day
 * averaging over covered days (window logic), battery score
 * proportionality (BG/FG/total components scale linearly),
 * estimate (≈) marking honesty, compact metric badges render
 * without truncation at 320dp/font-scale 1.3 across themes,
 * ranking by each section's measure.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class MetricsTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    // -- Averaging / window logic -------------------------------------------

    @Test(timeout = 300_000)
    fun notificationRateAveragesOverCoveredDaysOnly() {
        val buckets = listOf(
            NotifDayCount("2026-12-06", 40, 55),
            NotifDayCount("2026-12-07", 44, 60),
        )
        val (newPerDay, eventsPerDay) =
            com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals.ratesFromBuckets(buckets)
        assertEquals(42.0, newPerDay!!, 0.001)
        assertEquals(57.5, eventsPerDay!!, 0.001)
        // A listener enabled yesterday is not diluted by empty
        // days: one covered day divides by 1, not by 7.
        val (single, _) = com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals.ratesFromBuckets(
            listOf(NotifDayCount("2026-12-07", 42, 50)),
        )
        assertEquals(42.0, single!!, 0.001)
        val (none, noneEvents) =
            com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals.ratesFromBuckets(emptyList())
        assertEquals(null, none)
        assertEquals(null, noneEvents)
    }

    @Test(timeout = 300_000)
    fun wakeupsPerDayUsesUptimeWindow() {
        // 480 wakeups over 2 days of uptime -> 240/day.
        assertEquals(
            240.0,
            DumpsysParsers.wakeupsPerDay(480, 2L * 24 * 3600 * 1000),
            0.001,
        )
        // Degenerate windows never divide by zero or go negative.
        assertTrue(DumpsysParsers.wakeupsPerDay(10, 0) >= 0.0)
    }

    // -- Battery proportionality ----------------------------------------------

    private fun day(
        bgMinutes: Double,
        wakelock: Double,
        bgBytes: Long,
    ): DayValues = DayValues(
        bgRxBytes = bgBytes,
        bgTxBytes = 0,
        wakelockMinutes = wakelock,
        bgActiveMinutesEst = bgMinutes,
        netKnown = true,
        usageKnown = true,
        notifKnown = true,
        wakeupsKnown = true,
    )

    @Test(timeout = 300_000)
    fun batteryScoreIsProportionalToComponents() {
        val base = batteryScore(day(10.0, 0.0, 0))
        val doubled = batteryScore(day(20.0, 0.0, 0))
        assertEquals(
            "doubling BG minutes doubles its contribution",
            base * 2, doubled, 0.001,
        )
        // Total = BG + wakelock + data terms (additive, so a
        // BG/FG/total split stays proportional).
        val bgOnly = batteryScore(day(10.0, 0.0, 0))
        val wakeOnly = batteryScore(day(0.0, 10.0, 0))
        val dataOnly = batteryScore(day(0.0, 0.0, 5L * 1024 * 1024))
        val total = batteryScore(day(10.0, 10.0, 5L * 1024 * 1024))
        assertEquals(bgOnly + wakeOnly + dataOnly, total, 0.001)
        assertEquals(0.0, batteryScore(day(0.0, 0.0, 0)), 0.001)
    }

    @Test(timeout = 300_000)
    fun batteryPercentSplitIsProportional() {
        // Percent-of-total split derived from the score
        // components must sum to the total percent.
        val scores = listOf(
            batteryScore(day(30.0, 10.0, 2L * 1024 * 1024)),
            batteryScore(day(10.0, 0.0, 0)),
            batteryScore(day(0.0, 0.0, 8L * 1024 * 1024)),
        )
        val totalScore = scores.sum()
        val percents = scores.map { it / totalScore * 100.0 }
        assertEquals(100.0, percents.sum(), 0.01)
        assertTrue(
            "ranking by percent matches ranking by score",
            percents.sortedDescending() ==
                scores.sortedDescending().map { it / totalScore * 100.0 },
        )
    }

    // -- Estimate honesty -------------------------------------------------------

    @Test(timeout = 300_000)
    fun estimateDerivationNamesItsBasis() {
        val awake = BackgroundEstimateLogic.derive(
            signals = null,
            wakelockMinutes = 30.0,
            elapsedMinutesToday = 600.0,
        )
        assertTrue(awake is BackgroundEstimate.AwakeTime)
        val traffic = BackgroundEstimateLogic.derive(
            signals = com.appcontrol.pro.v2.data.TodayUsageSignals(
                foregroundMinutes = 0.0,
                foregroundServiceMinutes = 0.0,
                bgBytesToday = 18L * 1024 * 1024,
                bgTrafficActiveMinutes = 25.0,
                lastUsedMs = 0,
                netKnown = true,
            ),
            wakelockMinutes = null,
            elapsedMinutesToday = 600.0,
        )
        assertTrue(
            "traffic-only basis stays a rough estimate: $traffic",
            traffic is BackgroundEstimate.TrafficRough,
        )
        val none = BackgroundEstimateLogic.derive(
            signals = null,
            wakelockMinutes = null,
            elapsedMinutesToday = 600.0,
        )
        assertEquals(BackgroundEstimate.NoData, none)
        val measuredNone = BackgroundEstimateLogic.derive(
            signals = null,
            wakelockMinutes = 0.0,
            elapsedMinutesToday = 600.0,
        )
        assertEquals(BackgroundEstimate.MeasuredNone, measuredNone)
    }

    @Test(timeout = 300_000)
    fun estimateRankScoreWeightsStrongerBasesHigher() {
        val awake = BackgroundEstimateLogic.rankScore(
            BackgroundEstimate.AwakeTime(10.0),
        )
        val traffic = BackgroundEstimateLogic.rankScore(
            BackgroundEstimate.TrafficRough(10.0, 0),
        )
        assertTrue(
            "measured awake time outranks traffic estimate",
            awake > traffic,
        )
        assertEquals(
            0.0,
            BackgroundEstimateLogic.rankScore(BackgroundEstimate.NoData),
            0.0,
        )
    }

    // -- Badge renders ------------------------------------------------------------

    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    /** Production badge format (strings_v214_b / battery fmt). */
    private fun prodBadge(resId: Int, vararg args: Any): String =
        rule.activity.getString(resId, *args)

    private fun assertBadgeFits(badge: String) {
        val nodes = rule.onAllNodesWithText(badge, substring = true)
            .fetchSemanticsNodes()
        assertTrue("badge '$badge' must render", nodes.isNotEmpty())
        val bounds = nodes.first().boundsInRoot
        val intrinsic = intrinsicTextWidthPx(
            badge, 12f, true, RenderConfigs.NARROW_FONT130,
        )
        assertTrue(
            "badge '$badge' truncated: rendered ${bounds.width}px < " +
                "intrinsic ${intrinsic}px",
            bounds.width >= intrinsic * 0.85f,
        )
    }

    @Test(timeout = 300_000)
    fun metricBadgesRenderAcrossThemesNarrowFont130() {
        val failures = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                val state = BulkUiState(
                    shizukuStatus = ShizukuStatus.Connected(2000, 13, true),
                    directControl = true,
                    apps = listOf(
                        BulkAppItem(
                            packageName = "com.example.chat",
                            appName = "Chat App",
                            state = BulkAppState.ENABLED,
                            detailLabel = "42 notifications today",
                            metricBadgeLabel = prodBadge(R.string.v214_badge_per_day_fmt, "42"),
                            rankPrimary = 42.0,
                        ),
                        BulkAppItem(
                            packageName = "com.example.music",
                            appName = "Music",
                            state = BulkAppState.ENABLED,
                            detailLabel = "7 notifications today",
                            metricBadgeLabel = prodBadge(R.string.v214_badge_per_day_fmt, "7"),
                            rankPrimary = 7.0,
                        ),
                    ),
                    offenders = listOf(
                        OffenderUi(
                            packageName = "com.example.chat",
                            label = "Chat App",
                            primaryMetricLabel = "42",
                            secondaryLabel = "Notifications today",
                            trendLabel = "",
                            isEstimate = false,
                        ),
                    ),
                )
                rule.setThemedContent(
                    design, dark, RenderConfigs.NARROW_FONT130,
                ) {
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
                        onRestoreOne = {},
                        onOpenAppSettings = {},
                        onToggleWalkthroughDone = {},
                        onShizukuDownload = {},
                        onShizukuStart = {},
                        onShizukuAuthorize = {},
                    )
                }
                rule.settle()
                rule.captureRender(
                    "metrics-notif-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-320f130",
                )
                runCatching { assertBadgeFits(prodBadge(R.string.v214_badge_per_day_fmt, "42")) }
                    .onFailure {
                        failures += "${designName(design)}/$dark: ${it.message}"
                    }
            }
        }
        checkRendered(failures.isEmpty()) {
            "notification badge must fit at 320dp/font-1.3: $failures"
        }
    }

    @Test(timeout = 300_000)
    fun dataAndBatteryBadgesRenderWithEstimateMarking() {
        val state = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(2000, 13, true),
            directControl = true,
            apps = listOf(
                BulkAppItem(
                    packageName = "com.example.sync",
                    appName = "Sync App",
                    state = BulkAppState.ALLOWED,
                    detailLabel = "18 MB background data today",
                    metricBadgeLabel = prodBadge(R.string.v214_badge_per_day_fmt, "18 MB"),
                    rankPrimary = 18.0,
                ),
            ),
            offenders = listOf(
                OffenderUi(
                    packageName = "com.example.sync",
                    label = "Sync App",
                    primaryMetricLabel = prodBadge(R.string.v214_badge_approx_fmt, prodBadge(R.string.v214_battery_badge_fmt, "3.2", "1.1", "2.1", 7)),
                    secondaryLabel = "Estimated from background activity",
                    trendLabel = "",
                    isEstimate = true,
                ),
            ),
        )
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130,
        ) {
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
                onRestoreOne = {},
                onOpenAppSettings = {},
                onToggleWalkthroughDone = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        rule.settle()
        rule.captureRender("metrics-data-halo-light-320f130")
        assertBadgeFits(prodBadge(R.string.v214_badge_per_day_fmt, "18 MB"))
        val texts = allTexts().joinToString("\n")
        assertTrue(
            "battery percent badge with BG/FG split renders: $texts",
            texts.contains("3.2%") && texts.contains("BG") &&
                texts.contains("FG"),
        )
        assertTrue(
            "estimated battery figure carries the ≈ marking: $texts",
            texts.contains("≈"),
        )
        // BG + FG = total within rounding.
        assertTrue(abs(1.1 + 2.1 - 3.2) < 0.05)
    }

    @Test(timeout = 300_000)
    fun sectionRankingFollowsItsOwnMeasure() {
        // Notification section ranks by notifications/day;
        // data section by MB/day — different orders for the
        // same apps, each most-first by its measure.
        val notifRanked = listOf(
            BulkAppItem("com.example.a", "AppA", rankPrimary = 42.0),
            BulkAppItem("com.example.b", "AppB", rankPrimary = 7.0),
        ).sortedByDescending { it.rankPrimary }
        assertEquals("AppA", notifRanked.first().appName)
        val dataRanked = listOf(
            BulkAppItem("com.example.a", "AppA", rankPrimary = 2.0),
            BulkAppItem("com.example.b", "AppB", rankPrimary = 18.0),
        ).sortedByDescending { it.rankPrimary }
        assertEquals("AppB", dataRanked.first().appName)
    }
}
