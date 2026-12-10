package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.click
import androidx.compose.ui.test.performTouchInput
import com.appcontrol.pro.ui.v2.screens.PermanentDeleteScreen
import com.appcontrol.pro.ui.v2.state.PermanentDeleteUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * v2.1.8 (Jit, 9 Dec 2026 22:04 IST): Permanent Delete clarity —
 * the two plain lines (current files safe; already-deleted data
 * erased forever) on the screen and in the confirmation dialog,
 * and the "How it works" points collapsed by default, expanding
 * on tap.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class V218PermanentDeleteRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun scrollToText(text: String) {
        rule.scrollUntilNodeFullyVisible(hasText(text))
        rule.settle()
    }

    private fun renderScreen() {
        var state by mutableStateOf(
            PermanentDeleteUiState(
                totalBytes = 128_000_000_000L,
                freeBytes = 40_000_000_000L,
            ),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130) {
            PermanentDeleteScreen(
                state = state,
                onBack = {},
                onModeSelect = { mode -> state = state.copy(selectedMode = mode) },
                onStartTap = { state = state.copy(showConfirm = true) },
                onDismissConfirm = { state = state.copy(showConfirm = false) },
                onConfirmStart = {},
                onCancelWipe = {},
                onDismissReport = {},
            )
        }
        rule.settle()
    }

    @Test(timeout = 300_000)
    fun howItWorksCollapsedByDefaultAndExpandsOnTap() {
        renderScreen()

        // Header is present; the points are not composed while
        // collapsed (default state).
        rule.onNodeWithTag("pd_how_it_works").assertExists()
        rule.onNodeWithText("How it works").assertExists()
        checkRendered(
            rule.onAllNodesWithText(
                "Finds the storage space left behind",
                substring = true,
            ).fetchSemanticsNodes().isEmpty(),
        ) { "How-it-works points must start collapsed" }

        // Tap expands: all four points appear. Scroll the
        // header fully into view first — a click on a
        // below-the-fold node misses in the harness.
        rule.scrollUntilNodeFullyVisible(
            androidx.compose.ui.test.hasTestTag("pd_how_it_works"),
        )
        rule.settle()
        // Touch-click the header text (the proven harness
        // pattern for collapsible headers in this suite).
        rule.onNodeWithText("How it works")
            .performTouchInput { click() }
        rule.settle()
        rule.onNodeWithTag("pd_how_points").assertExists()
        rule.onNodeWithText(
            "Finds the storage space left behind by items you already deleted.",
        ).assertExists()
        rule.onNodeWithText(
            "Overwrites that space deeply",
            substring = true,
        ).assertExists()
        rule.onNodeWithText(
            "can never be recovered — by anyone.",
            substring = true,
        ).assertExists()
        rule.onNodeWithText(
            "Your current files, photos and apps are never touched.",
        ).assertExists()

        // Tap again collapses.
        rule.onNodeWithText("How it works")
            .performTouchInput { click() }
        rule.settle()
        checkRendered(
            rule.onAllNodesWithText(
                "Finds the storage space left behind",
                substring = true,
            ).fetchSemanticsNodes().isEmpty(),
        ) { "How-it-works points must collapse on second tap" }
        rule.captureRender("permanentdelete-howitworks-halo-light-320-font130")
    }

    @Test(timeout = 300_000)
    fun clarityLinesOnScreenAndInConfirmDialog() {
        renderScreen()

        // Both clarity lines on the screen itself.
        rule.onNodeWithText(
            "Your current files are safe — nothing existing will be deleted.",
        ).assertExists()
        rule.onNodeWithText(
            "Already-deleted data will be erased permanently and can never be recovered.",
        ).assertExists()

        // And again inside the confirmation dialog. (The
        // LazyColumn disposes the hero while scrolled to the
        // bottom, so dialog presence is asserted on its own;
        // screen presence was asserted above at the top.)
        scrollToText("Start Secure Wipe")
        rule.onNodeWithText("Start Secure Wipe").performClick()
        rule.settle()
        rule.onNodeWithText(
            "Your current files are safe — nothing existing will be deleted.",
        ).assertExists()
        rule.onNodeWithText(
            "Already-deleted data will be erased permanently and can never be recovered.",
        ).assertExists()
        rule.onNodeWithText(
            "This does not delete or clean up any of your files.",
            substring = true,
        ).assertExists()
        rule.captureRender("permanentdelete-clarity-confirm-halo-light-320-font130")
    }
}
