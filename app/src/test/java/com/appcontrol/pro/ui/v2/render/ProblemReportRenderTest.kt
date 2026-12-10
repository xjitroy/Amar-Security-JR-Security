package com.appcontrol.pro.ui.v2.render

import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import com.appcontrol.pro.ui.v2.screens.ProblemReportCard
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Settings Problem Report card (Jit, 9 Dec 2026): renders
 * status + Run quick check + Copy report; copy callback
 * fires with the structured report.
 */
@RunWith(RobolectricTestRunner::class)
class ProblemReportRenderTest {

    @get:org.junit.Rule
    val rule = androidx.compose.ui.test.junit4.createAndroidComposeRule<androidx.activity.ComponentActivity>()

    @Test
    fun problemReportCardRendersAndCopyFires() {
        var copied: String? = null
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            ProblemReportCard(onCopyReport = { copied = it })
        }
        rule.settleStable()
        rule.onNodeWithTag("problem_report_card").assertExists()
        rule.onNodeWithTag("problem_report_status").assertExists()
        rule.onNodeWithTag("problem_report_run_check").assertExists()
        rule.onNodeWithTag("problem_report_copy").assertExists()
        rule.onNodeWithTag("problem_report_copy").performClick()
        rule.settleStable()
        assertTrue(
            "copy callback must fire with the report: $copied",
            copied?.contains("Amar Security Problem Report") == true,
        )
        rule.onNodeWithTag("problem_report_copied").assertExists()
    }
}
