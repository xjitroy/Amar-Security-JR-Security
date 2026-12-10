package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithText
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.state.BatteryUiState
import com.appcontrol.pro.ui.v2.state.BatteryUsageRank
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Rule
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Battery-% badge rendering (v2.1.4 Worker A): the compact
 * chip ("3.2% · BG 1.1% · FG 2.1% · 7d", "≈" when estimated)
 * must render whole and compact in every theme × light/dark
 * × width/font-scale, and rows without an honest figure show
 * no badge.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class BatteryBadgeRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun badgeState(): BatteryUiState = BatteryUiState(
        directControl = false,
        apps = listOf(
            BatteryAppItem(
                packageName = "com.airvid.app",
                appName = "AirVid",
                mode = BatteryMode.SMART,
                bucketInfo = "Used 45 m today",
                usageRank = BatteryUsageRank(
                    foregroundMinutes = 45.0,
                    batteryBgPercent = 1.1,
                    batteryFgPercent = 2.1,
                    batteryEstimated = false,
                    batteryWindowDays = 7,
                ),
            ),
            BatteryAppItem(
                packageName = "com.example.sync",
                appName = "Sync Service",
                mode = BatteryMode.DISABLE,
                bucketInfo = "Used 5 m today",
                usageRank = BatteryUsageRank(
                    foregroundMinutes = 5.0,
                    batteryBgPercent = 0.8,
                    batteryFgPercent = 0.1,
                    batteryEstimated = true,
                    batteryWindowDays = 3,
                ),
            ),
            BatteryAppItem(
                packageName = "com.example.quiet",
                appName = "Quiet App",
                mode = BatteryMode.SMART,
                bucketInfo = "",
            ),
        ),
    )

    private fun setScreen(
        design: DashboardDesign,
        dark: Boolean,
        config: RenderConfig,
    ) {
        rule.setThemedContent(design, dark, config) {
            BackgroundBatteryScreen(
                state = badgeState(),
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
    }

    @Test(timeout = 300_000)
    fun badgeRendersCompactInAllThemes() {
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in RenderConfigs.ASSERTION_SET) {
                    setScreen(design, dark, config)
                    val label = "${designName(design)}/${if (dark) "dark" else "light"}/${config.name}"

                    // Measure the badge chip itself, not the
                    // merged clickable row node: onNodeWithText on
                    // the merged tree returns the whole battery
                    // card (~322 px), which is not the badge
                    // (checker r4 test-defect finding). The
                    // production badge carries a testTag; measure
                    // that node on the unmerged tree.
                    val badge = rule.onAllNodesWithTag(
                        "battery_percent_badge",
                        useUnmergedTree = true,
                    )[0]
                    badge.assertExists()
                    rule.onNodeWithText("3.2% · BG 1.1% · FG 2.1% · 7d")
                        .assertExists()
                    val bounds = badge.bounds()
                    checkRendered(bounds.height <= config.dpToPx(30f)) {
                        "$label: badge height ${bounds.height}px exceeds compact 30dp"
                    }
                    checkRendered(bounds.width <= config.dpToPx(280f)) {
                        "$label: badge width ${bounds.width}px too wide for a card row"
                    }

                    // Estimated figures are visibly marked.
                    rule.onNodeWithText("≈ 0.9% · BG 0.8% · FG 0.1% · 3d").assertExists()

                    // No honest figure -> no badge (only two badges total).
                    val badges = rule.displayedTexts().count { "BG " in it && "FG " in it }
                    checkRendered(badges == 2) {
                        "$label: expected exactly 2 battery badges, saw $badges"
                    }
                }
            }
        }
    }

    @Test(timeout = 300_000)
    fun badgeFormatStringsAreValid() {
        // Checker A-6 regression: bare "%" in the badge format
        // threw UnknownFormatConversionException. Every badge
        // format must format cleanly and keep its percent signs.
        val ctx = rule.activity
        val badge = ctx.getString(
            com.appcontrol.pro.R.string.v214_battery_badge_fmt,
            "3.2", "1.1", "2.1", 7,
        )
        assertTrue(badge.contains("3.2%"))
        assertTrue(badge.contains("BG 1.1%"))
        assertTrue(badge.contains("FG 2.1%"))
        val desc = ctx.getString(
            com.appcontrol.pro.R.string.v214_battery_badge_desc,
            "3.2", "1.1", "2.1", 7,
        )
        assertTrue(desc.contains("3.2"))
        val descEst = ctx.getString(
            com.appcontrol.pro.R.string.v214_battery_badge_desc_estimated,
            "0.9", "0.8", "0.1", 3,
        )
        assertTrue(descEst.contains("0.9"))
        // BN twin: the Bengali format carried the same bare
        // "%" (A-6) — format it in a BN configuration too.
        val bnCtx = ctx.createConfigurationContext(
            android.content.res.Configuration(ctx.resources.configuration).apply {
                setLocale(java.util.Locale.forLanguageTag("bn"))
            },
        )
        val bnBadge = bnCtx.getString(
            com.appcontrol.pro.R.string.v214_battery_badge_fmt,
            "3.2", "1.1", "2.1", 7,
        )
        assertTrue(bnBadge.contains("3.2%"))
        assertTrue(bnBadge.contains("BG 1.1%"))
        assertTrue(bnBadge.contains("FG 2.1%"))
    }

    @Test(timeout = 300_000)
    fun badgeRendersMatrix() {
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                setScreen(design, dark, RenderConfigs.PHONE)
                rule.captureRender(
                    "battery-badge-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-390",
                )
            }
        }
    }
}
