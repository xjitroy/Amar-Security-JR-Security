package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import com.appcontrol.pro.ui.v2.screens.DangerModeSection
import com.appcontrol.pro.ui.v2.state.DangerModeUiState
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
 * v2.1.8 addendum (Jit, 9 Dec 2026 22:21 IST): the big red
 * Danger Mode card at the dashboard bottom is moderately
 * compact — clearly prominent and tappable, no longer
 * oversized. Before: 18dp padding, 48dp icon box, 56dp
 * connection slot, 52dp buttons. After: 14dp / 40dp / 44dp /
 * 48dp.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class V218DangerModeCompactRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun dangerModeCardRendersCompactAndTappable() {
        var starts = 0
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130) {
            // Column parent (like the dashboard LazyColumn
            // item): the card wraps its content height
            // instead of filling the window.
            androidx.compose.foundation.layout.Column {
                DangerModeSection(
                    state = DangerModeUiState(),
                    shizukuConnected = false,
                    onStart = { starts++ },
                    onRestore = {},
                    onViewReport = {},
                    onDismissError = {},
                )
            }
        }
        rule.settle()

        val section = rule.onNodeWithTag("danger_mode_section")
        section.assertIsDisplayed()
        // Content extent: card top → start-button bottom.
        // (The harness root gives the card exact-size
        // constraints, so raw node size reads as the full
        // window; the content extent is the honest card
        // height a user sees in the dashboard list.)
        val density = RenderConfigs.NARROW_FONT130.density
        val sectionTop = section.fetchSemanticsNode().boundsInRoot.top
        val startButton = rule.onNodeWithTag("danger_mode_start_button")
        startButton.assertIsDisplayed()
        val buttonBottom = startButton.fetchSemanticsNode().boundsInRoot.bottom
        val heightDp = (buttonBottom - sectionTop) / density
        // Compact bound: the pre-v2.1.8 card measured ~330dp+
        // at this config (18dp padding + 56dp slot + 52dp
        // buttons); the compact card stays well under it
        // while remaining a large, clear tap target.
        assertTrue(
            "Danger Mode card must be compact (was oversized), height=${heightDp}dp",
            heightDp < 320f,
        )

        val buttonDp = startButton.fetchSemanticsNode().size.height / density
        assertTrue(
            "start button keeps a ≥48dp tap target, height=${buttonDp}dp",
            buttonDp >= 48f,
        )
        startButton.performClick()
        assertEquals(1, starts)

        rule.captureRender("dangermode-compact-halo-light-320-font130")
    }
}
