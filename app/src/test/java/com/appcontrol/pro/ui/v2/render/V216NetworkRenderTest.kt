package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.appcontrol.pro.ui.v2.screens.BlockedCountriesSection
import com.appcontrol.pro.ui.v2.screens.LiveFeedBox
import com.appcontrol.pro.ui.v2.screens.NetworkDecisionCard
import com.appcontrol.pro.ui.v2.state.AppCountryAllowUi
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.engine.CountryBlockState
import com.appcontrol.pro.v2.platform.AndroidLiveIslandStrings
import com.appcontrol.pro.v2.platform.LiveDisplayOptions
import com.appcontrol.pro.v2.platform.LiveFeedEntry
import com.appcontrol.pro.v2.platform.LiveVerdict
import com.appcontrol.pro.v2.vpnmode.DashboardAppRow
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.DashboardDestination
import com.appcontrol.pro.v2.vpnmode.DestinationStatus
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
 * v2.1.6 rendered tests (Jit, 9 Dec 2026): the compact
 * live feed (newest first, blocked rows distinct +
 * tappable), the Blocked countries section (defaults,
 * picker add), and Review vs Blocked decision cards.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class V216NetworkRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()

    private fun entry(
        ip: String,
        verdict: LiveVerdict,
        atMs: Long,
        app: String = "Chrome",
        country: String = "US",
    ) = LiveFeedEntry(
        destKey = "|$ip",
        packageName = "com.android.chrome",
        appLabel = app,
        host = null,
        ip = ip,
        countryCode = country,
        verdict = verdict,
        lastSeenMs = atMs,
        entryKey = null,
    )

    @Test
    fun feedRowsNewestFirstBlockedDistinctAndTappable() {
        var tapped: String? = null
        val strings = AndroidLiveIslandStrings(context)
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            LiveFeedBox(
                entries = listOf(
                    entry("203.0.113.50", LiveVerdict.FLAGGED_BLOCKED, 3_000L, "WhatsApp", "CN"),
                    entry("203.0.113.9", LiveVerdict.NORMAL, 2_000L, "Instagram", "IN"),
                    entry("142.250.1.2", LiveVerdict.NORMAL, 1_000L, "Chrome", "US"),
                ),
                monitoringActive = true,
                options = LiveDisplayOptions(),
                strings = strings,
                onRowTap = { tapped = it },
            )
        }
        rule.settle()
        // Newest (blocked) row on top with the blocked tag.
        val blockedBounds = rule.onNodeWithTag("live_feed_row_blocked_|203.0.113.50")
            .fetchSemanticsNode().boundsInRoot
        val safeBounds = rule.onNodeWithTag("live_feed_row_|203.0.113.9")
            .fetchSemanticsNode().boundsInRoot
        assertTrue(
            "newest row must be above older rows",
            blockedBounds.top < safeBounds.top,
        )
        rule.onNodeWithTag("live_feed_row_blocked_|203.0.113.50").performClick()
        rule.settle()
        assertEquals("|203.0.113.50", tapped)
    }

    @Test
    fun blockedCountriesSectionDefaultsAndPicker() {
        var toggled: Pair<String, Boolean>? = null
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            BlockedCountriesSection(
                blockState = CountryBlockState().withBlocked("BD", true),
                blockedCounts = mapOf("CN" to 3),
                appAllows = listOf(
                    AppCountryAllowUi("com.example.chat", "Chat", "CN"),
                ),
                monitoringActive = true,
                onSetCountryBlocked = { code, blocked -> toggled = code to blocked },
                onRemoveAppAllow = { _, _ -> },
            )
        }
        rule.settle()
        for (code in listOf("CN", "KP", "RU", "IR", "BD")) {
            rule.onNodeWithTag("blocked_country_$code").assertExists()
        }
        rule.onNodeWithTag("country_allow_com.example.chat_CN").assertExists()
        // Unblocking a default fires the callback.
        rule.onNodeWithTag("blocked_country_switch_CN").performClick()
        rule.settle()
        assertEquals("CN" to false, toggled)
        // Picker opens and adds a country (search first:
        // the rendered list is capped, search narrows it).
        rule.onNodeWithTag("blocked_countries_add").performClick()
        rule.settleStable()
        rule.onNodeWithTag("country_picker_search").assertExists()
        rule.onNodeWithTag("country_picker_search").performTextInput("Germ")
        rule.settleStable()
        rule.onNodeWithTag("country_picker_DE").performClick()
        rule.settleStable()
        assertEquals("DE" to true, toggled)
    }

    @Test
    fun feedFilterChipsFilterRows() {
        val entries = listOf(
            entry("203.0.113.9", LiveVerdict.FLAGGED_BLOCKED, 3_000L, country = "CN"),
            entry("142.250.1.2", LiveVerdict.NORMAL, 2_000L),
            entry("198.51.100.5", LiveVerdict.RISKY_UNBLOCKED, 1_000L, country = "RU"),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
                LiveFeedBox(
                    entries = entries,
                    monitoringActive = true,
                    options = LiveDisplayOptions(),
                    strings = AndroidLiveIslandStrings(context),
                    onRowTap = {},
                )
        }
        rule.onNodeWithTag("live_feed_row_|142.250.1.2").assertExists()
        rule.onNodeWithTag("feed_filter_blocked").performClick()
        rule.settleStable()
        rule.onNodeWithTag("live_feed_row_blocked_|203.0.113.9").assertExists()
        rule.onNodeWithTag("live_feed_row_|142.250.1.2").assertDoesNotExist()
        rule.onNodeWithTag("feed_filter_review").performClick()
        rule.settleStable()
        rule.onNodeWithTag("live_feed_row_|198.51.100.5").assertExists()
        rule.onNodeWithTag("live_feed_row_blocked_|203.0.113.9").assertDoesNotExist()
        rule.onNodeWithTag("feed_filter_all").performClick()
        rule.settleStable()
        rule.onNodeWithTag("live_feed_row_|142.250.1.2").assertExists()
    }

    @Test
    fun calmEmptyCardsAndWeeklySummaryRender() {
        var historyOpened = false
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
                Column {
                    com.appcontrol.pro.ui.v2.screens.CalmEmptyCard(
                        text = "All clear — nothing waiting for review.",
                        testTag = "review_empty",
                    )
                    com.appcontrol.pro.ui.v2.screens.WeeklySummaryCard(
                        blocked = 12, reviews = 3, malware = 1,
                        onOpenHistory = { historyOpened = true },
                    )
                }
        }
        rule.onNodeWithTag("review_empty").assertExists()
        rule.onNodeWithText("12 blocked · 3 reviews · 1 malware", substring = true)
            .assertExists()
        rule.onNodeWithTag("weekly_summary_card").performClick()
        assertTrue(historyOpened)
    }

    @Test
    fun dangerModeProgressSheetShowsPercentAndResults() {
        val state = com.appcontrol.pro.ui.v2.state.DangerModeUiState(
            phase = com.appcontrol.pro.ui.v2.state.DangerModePhase.RUNNING,
            progress = com.appcontrol.pro.v2.engine.DangerModeProgress(
                category = com.appcontrol.pro.v2.engine.DangerModeCategory.PERMISSIONS,
                done = 42, total = 100, currentLabel = "WhatsApp",
            ),
            results = listOf(
                com.appcontrol.pro.v2.platform.DangerModeResultLine(
                    packageName = "com.example.a", label = "App A",
                    categoryName = "PERMISSIONS",
                    status = com.appcontrol.pro.v2.engine.DangerModeItemStatus.DONE,
                    detail = "", atMs = 1L,
                ),
                com.appcontrol.pro.v2.platform.DangerModeResultLine(
                    packageName = "com.example.b", label = "App B",
                    categoryName = "BACKGROUND_DATA",
                    status = com.appcontrol.pro.v2.engine.DangerModeItemStatus.SKIPPED,
                    detail = "", atMs = 2L,
                ),
            ),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
                com.appcontrol.pro.ui.v2.screens.DangerModeSheets(
                    state = state,
                    onConfirm = {}, onCancelConfirmation = {},
                    onCancelRun = {}, onDismissReport = {},
                    onRestore = {}, onDismissRestoreReport = {},
                    onDismissGuidance = {}, onShizukuConnect = {},
                )
        }
        rule.onNodeWithTag("danger_mode_percent").assertExists()
        rule.onNodeWithText("42%").assertExists()
        rule.onNodeWithTag("danger_mode_current_app").assertExists()
        rule.onNodeWithTag("danger_mode_result_com.example.a_PERMISSIONS")
            .assertExists()
        rule.onNodeWithTag("danger_mode_background_button").assertExists()
        rule.onNodeWithTag("danger_mode_progress_cancel_button").assertExists()
    }

    @Test
    fun reviewAndBlockedCardsRenderWithDistinctTags() {
        var taps = 0
        val row = DashboardAppRow(
            packageName = "com.android.chrome",
            appName = "Chrome",
            destinations = emptyList(),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            Column {
                NetworkDecisionCard(
                    row = row,
                    destination = DashboardDestination(
                        host = null, ip = "185.220.101.4", countryCode = "RU",
                        status = DestinationStatus.REVIEW,
                        bytesLabel = "30 B", lastSeenLabel = "now",
                        viaTunnel = false, decision = DestinationDecision.NONE,
                    ),
                    onTap = { taps++ },
                )
                NetworkDecisionCard(
                    row = row,
                    destination = DashboardDestination(
                        host = null, ip = "203.0.113.50", countryCode = "CN",
                        status = DestinationStatus.BLOCKED,
                        bytesLabel = "30 B", lastSeenLabel = "now",
                        viaTunnel = false, decision = DestinationDecision.NONE,
                    ),
                    onTap = { taps++ },
                )
            }
        }
        rule.settle()
        rule.onNodeWithTag("review_card_null|185.220.101.4").assertExists()
        rule.onNodeWithTag("blocked_card_null|203.0.113.50").assertExists()
        rule.onNodeWithTag("review_card_null|185.220.101.4").performClick()
        rule.settle()
        assertEquals(1, taps)
    }
}
