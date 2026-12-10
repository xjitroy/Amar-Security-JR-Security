package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.ui.v2.screens.SettingsScreen
import com.appcontrol.pro.ui.v2.state.FeedSourceUi
import com.appcontrol.pro.ui.v2.state.SettingsUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Feeds list rendered tests (v2.1.4 Worker C): no clipped
 * fragment at the top of the feeds card, updated/entries/
 * next-check lines readable, failure row compact with Retry,
 * across themes x light/dark at 320dp/font-scale 1.3.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class FeedsRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun feedState(): SettingsUiState = SettingsUiState(
        feedSources = listOf(
            FeedSourceUi(
                name = "Block List Project — phishing",
                license = "The Unlicense (public domain)",
                attribution = "Phishing list: The Block List Project.",
                statusLabel = "Updated 3 h ago · 190,215 entries",
                feedId = "blocklist_project",
                failed = false,
                detailLabel = "Next automatic check in 21 h",
            ),
            FeedSourceUi(
                name = "Spamhaus DROP",
                license = "Spamhaus terms",
                attribution = "Spamhaus DROP list.",
                statusLabel = "Update failed — Downloaded list was empty",
                feedId = "spamhaus_drop",
                failed = true,
                detailLabel = "Last good data still in use · Next check due",
            ),
            FeedSourceUi(
                name = "CERT Polska warning list",
                license = "CC BY 4.0",
                attribution = "CERT Polska.",
                statusLabel = "Not downloaded yet",
                feedId = "cert_pl",
                failed = false,
                detailLabel = "Downloads automatically",
            ),
        ),
    )

    private fun setSettings(
        design: DashboardDesign,
        dark: Boolean,
        config: RenderConfig,
    ) {
        rule.setThemedContent(design, dark, config) {
            SettingsScreen(
                state = feedState(),
                onBack = {},
                onLanguageChange = {},
                onThemeModeChange = {},
                onIslandAlertsChange = {},
                onMalwareSoundChange = {},
                onMalwareVibrationChange = {},
                onScanIntervalChange = {},
                onSensitivityChange = {},
                onRefreshFeeds = {},
                onUnignoreApp = {},
            )
        }
    }

    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    private fun scrollToFeeds() {
        rule.scrollUntilNodeFullyVisible(hasText("Block List Project — phishing"))
        rule.settle()
    }

    @Test(timeout = 300_000)
    fun feedsListRendersAcrossThemesNarrowFont130() {
        val failures = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                setSettings(design, dark, RenderConfigs.NARROW_FONT130)
                scrollToFeeds()
                // Scroll each asserted line into the composed
                // viewport before collecting texts: at
                // 320dp/font-1.3 the status/detail lines sit
                // below the fold and LazyColumn may not have
                // composed them yet (role7-d2-feeds-hl).
                runCatching {
                    rule.scrollUntilNodeFullyVisible(
                        hasText("190,215 entries", substring = true),
                    )
                }
                val seen = allTexts().toMutableSet()
                runCatching {
                    rule.scrollUntilNodeFullyVisible(
                        hasText("Next automatic check", substring = true),
                    )
                }
                seen += allTexts()
                rule.captureRender(
                    "feeds-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-320f130",
                )
                val texts = seen.joinToString("\n")
                val label = "${designName(design)}/${if (dark) "dark" else "light"}"
                if (!texts.contains("190,215 entries")) {
                    failures += "$label entries line missing"
                }
                if (!texts.contains("Next automatic check")) {
                    failures += "$label next-check line missing"
                }
                if (!texts.contains("Retry")) {
                    failures += "$label failure Retry missing"
                }
            }
        }
        checkRendered(failures.isEmpty()) {
            "feeds lines must render in every theme: $failures"
        }
    }

    @Test(timeout = 300_000)
    fun firstFeedRowNotClippedAtTop() {
        setSettings(
            DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130,
        )
        scrollToFeeds()
        val root = rule.onAllNodesWithText("Block List Project — phishing")
            .fetchSemanticsNodes().first().boundsInRoot
        val rootBounds = rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).onFirst().bounds()
        assertTrue(
            "first feed name fully inside the render root: $root",
            root.top >= 0f && root.height > 0f,
        )
        // Name not truncated: rendered width fits intrinsic.
        val intrinsic = intrinsicTextWidthPx(
            "Block List Project — phishing", 14f, false,
            RenderConfigs.NARROW_FONT130,
        )
        assertTrue(
            "feed name truncated: ${root.width} < $intrinsic",
            root.width >= intrinsic * 0.85f,
        )
        rule.captureRender("feeds-first-row-halo-light-320f130")
    }

    @Test(timeout = 300_000)
    fun failureRowIsCompact() {
        setSettings(DashboardDesign.HALO, false, RenderConfigs.PHONE)
        scrollToFeeds()
        val nameBounds = rule.onAllNodesWithText("Spamhaus DROP")
            .fetchSemanticsNodes().first().boundsInRoot
        val retryBounds = rule.onAllNodesWithText("Retry")
            .fetchSemanticsNodes().first().boundsInRoot
        val density = 2.625f
        val rowSpanDp = (retryBounds.bottom - nameBounds.top) / density
        assertTrue(
            "failure row must stay compact (span ${rowSpanDp}dp)",
            rowSpanDp <= 140f,
        )
        val texts = allTexts().joinToString("\n")
        assertTrue(
            "failure reason readable: $texts",
            texts.contains("Downloaded list was empty"),
        )
        rule.captureRender("feeds-failure-halo-light-390")
    }
}
