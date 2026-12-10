package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

/**
 * AA contrast spot-checks (v2.1.4 Worker C, audit §B.9/§G.6):
 * the exact foreground/background pairs DangerRow and
 * SeverityChip render, across 3 themes × light/dark, must meet
 * WCAG AA 4.5:1 for normal text. Card backgrounds composite
 * the category tint over the theme surface, mirroring
 * GlassCard rendering.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class ContrastSpotCheckTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun luminance(color: Color): Double {
        fun channel(c: Float): Double {
            val v = c.toDouble()
            return if (v <= 0.03928) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * channel(color.red) +
            0.7152 * channel(color.green) +
            0.0722 * channel(color.blue)
    }

    private fun contrast(a: Color, b: Color): Double {
        val la = luminance(a)
        val lb = luminance(b)
        return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
    }

    private fun assertAa(fg: Color, bg: Color, label: String) {
        val ratio = contrast(fg, bg)
        checkRendered(ratio >= 4.5) {
            "$label contrast ${"%.2f".format(ratio)}:1 below AA 4.5:1 (fg=$fg bg=$bg)"
        }
    }

    @Test(timeout = 300_000)
    fun threatCardTextPairsMeetAa() {
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                var surface = Color.Unspecified
                var onSurface = Color.Unspecified
                var onSurfaceVariant = Color.Unspecified
                var error = Color.Unspecified
                var errorContainer = Color.Unspecified
                var onErrorContainer = Color.Unspecified
                var primary = Color.Unspecified
                var onPrimary = Color.Unspecified
                var isDark = dark
                rule.setThemedContent(design, dark, RenderConfigs.PHONE) {
                    val scheme = MaterialTheme.colorScheme
                    surface = scheme.surface
                    onSurface = scheme.onSurface
                    onSurfaceVariant = scheme.onSurfaceVariant
                    error = scheme.error
                    errorContainer = scheme.errorContainer
                    onErrorContainer = scheme.onErrorContainer
                    primary = scheme.primary
                    onPrimary = scheme.onPrimary
                    isDark = LocalGlassTokens.current.isDark
                }
                val label = "${designName(design)}/${if (dark) "dark" else "light"}"
                // DangerRow fillOverride: accent wash (Warning / error)
                // at 0.18 alpha over the card surface.
                val warningCardBg = ScoreColors.Warning.copy(alpha = 0.18f).compositeOver(surface)
                val malwareCardBg = error.copy(alpha = 0.18f).compositeOver(surface)
                val errorWellBg = errorContainer.copy(alpha = 0.7f).compositeOver(surface)

                assertAa(onSurface, surface, "$label body on surface")
                assertAa(onSurfaceVariant, surface, "$label secondary on surface")
                assertAa(onSurface, warningCardBg, "$label card WHY on warning card")
                assertAa(onSurface, malwareCardBg, "$label card WHY on malware card")
                assertAa(onSurface, warningCardBg, "$label points line on warning card")
                assertAa(
                    ScoreColors.goodText(isDark), warningCardBg,
                    "$label mitigated status on warning card",
                )
                assertAa(onErrorContainer, errorWellBg, "$label action-error text")

                // Severity chips: AA-safe text over the vivid wash on the card.
                val chipPairs = listOf(
                    "Critical" to (ScoreColors.criticalText(isDark) to ScoreColors.Critical),
                    "High" to (ScoreColors.highText(isDark) to ScoreColors.High),
                    "Medium" to (ScoreColors.warningText(isDark) to ScoreColors.Warning),
                    "Low" to (ScoreColors.goodText(isDark) to ScoreColors.Good),
                )
                for ((name, pair) in chipPairs) {
                    val (text, vivid) = pair
                    val chipBg = vivid.copy(alpha = 0.16f).compositeOver(warningCardBg)
                    assertAa(text, chipBg, "$label $name chip")
                }

                // Action buttons: filled primary (onPrimary on primary)
                // and outlined secondary (primary text on the card wash).
                assertAa(onPrimary, primary, "$label primary button label")
                assertAa(primary, warningCardBg, "$label outlined button on warning card")
                assertAa(primary, malwareCardBg, "$label outlined button on malware card")
            }
        }
    }
}
