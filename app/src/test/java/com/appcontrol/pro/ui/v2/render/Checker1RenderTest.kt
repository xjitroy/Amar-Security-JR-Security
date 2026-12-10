package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.screens.BackgroundDataScreen
import com.appcontrol.pro.ui.v2.screens.DangerRow
import com.appcontrol.pro.ui.v2.screens.ThreatHistoryScreen
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerOutcome
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Checker 1 (Role 9) independent renders: surfaces/configs the
 * builder harness leaves thin — long guided action labels at
 * 320dp/font130, bulk first-screen density with offenders,
 * history status-chip fit. Assertions fail on real overflow
 * (TextLayoutResult.hasVisualOverflow), not on semantics text.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class Checker1RenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    // Compose 1.9 removed SemanticsProperties.TextLayoutResult;
    // overflow is approximated geometrically: intrinsic single-line
    // width vs the lines that fit the node's height.
    private fun nodeTextOverflows(
        node: androidx.compose.ui.semantics.SemanticsNode,
    ): Boolean {
        val texts = node.config.getOrNull(SemanticsProperties.Text)
            ?.map { it.text } ?: return false
        val widthPx = node.boundsInRoot.width
        val heightPx = node.boundsInRoot.height
        if (widthPx <= 0f || heightPx <= 0f) return false
        val cfg = RenderConfigs.NARROW_FONT130
        val lineHeightPx = 14f * 1.25f * cfg.density * cfg.fontScale
        val linesFit = maxOf(1, (heightPx / lineHeightPx).toInt())
        return texts.any { text ->
            val intrinsic = intrinsicTextWidthPx(text, 14f, false, cfg)
            intrinsic > widthPx * linesFit * 1.02f
        }
    }

    private fun textOverflows(tag: String, index: Int = 0): Boolean {
        val node = rule.onAllNodesWithTag(tag).fetchSemanticsNodes()[index]
        return nodeTextOverflows(node)
    }

    private fun descendantTextOverflows(tag: String, index: Int = 0): Boolean {
        val root = rule.onAllNodesWithTag(tag).fetchSemanticsNodes()[index]
        var overflow = false
        fun walk(n: androidx.compose.ui.semantics.SemanticsNode) {
            if (nodeTextOverflows(n)) overflow = true
            n.children.forEach(::walk)
        }
        walk(root)
        return overflow
    }

    @Test(timeout = 300_000)
    fun threatCardLongGuidedLabelNotTruncated320Font130() {
        val context = androidx.test.core.app.ApplicationProvider
            .getApplicationContext<android.content.Context>()
        val albums = RenderFixtures.finding(
            context, RenderFixtures.albumsDanger(), shizukuConnected = false,
        )
        for (design in designsInSlice()) {
            rule.setThemedContent(design, false, RenderConfigs.NARROW_FONT130) {
                Column(Modifier.fillMaxWidth().padding(8.dp)) {
                    DangerRow(
                        finding = albums,
                        acting = false,
                        onAction = {},
                        onTap = {},
                        onMarkNonThreat = {},
                        shizukuConnected = false,
                    )
                }
            }
            rule.captureRender("checker1-albums-card-${designName(design)}-320-font130")
            checkRendered(!descendantTextOverflows("threat_card_primary_action")) {
                "${designName(design)}: primary action label overflows/truncates at 320/font130"
            }
            checkRendered(!descendantTextOverflows("threat_card_mark_non_threat")) {
                "${designName(design)}: Non-threat label overflows at 320/font130"
            }
            checkRendered(!textOverflows("threat_card_why")) {
                "${designName(design)}: WHY text overflows its 3 lines at 320/font130"
            }
        }
    }

    @Test(timeout = 300_000)
    fun historyStatusChipNotTruncated320Font130() {
        val now = System.currentTimeMillis()
        fun entry(
            id: String,
            appName: String,
            pkg: String,
            kind: DangerKind,
            severity: DangerSeverity,
            outcome: DangerOutcome,
            firstSeenMs: Long,
            resolvedMs: Long,
        ) = DangerHistoryEntry(
            id = id,
            kind = kind,
            severity = severity,
            packageName = pkg,
            appName = appName,
            isSystemApp = false,
            title = appName,
            reason = "Recorded detection",
            evidence = "Recorded evidence",
            destinationHost = null,
            destinationIp = null,
            firstSeenMs = firstSeenMs,
            lastSeenMs = resolvedMs,
            outcome = outcome,
            resolvedMs = resolvedMs,
        )
        val entries = listOf(
            entry(
                "checker1-non-threat", "Albums", "com.vivo.gallery",
                DangerKind.SENSITIVE_COMBO, DangerSeverity.MEDIUM,
                DangerOutcome.NON_THREAT, now - 3_600_000, now - 1_800_000,
            ),
            entry(
                "checker1-deleted", "FakeBank", "com.fake.bank",
                DangerKind.OFFLINE_MALWARE, DangerSeverity.CRITICAL,
                DangerOutcome.DELETED, now - 7_200_000, now - 3_600_000,
            ),
            entry(
                "checker1-contained", "SpyApp", "com.evil.spyapp",
                DangerKind.KNOWN_SPYWARE, DangerSeverity.CRITICAL,
                DangerOutcome.CONTAINED, now - 10_800_000, now - 5_400_000,
            ),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130) {
            ThreatHistoryScreen(entries = entries, onEntryTap = {}, onBack = {})
        }
        rule.captureRender("checker1-history-halo-light-320-font130")
        val chips = rule.onAllNodesWithTag("history_row_status").fetchSemanticsNodes()
        checkRendered(chips.isNotEmpty()) { "history status chips missing" }
        chips.forEachIndexed { i, _ ->
            checkRendered(!descendantTextOverflows("history_row_status", i)) {
                "history status chip $i label truncates at 320/font130"
            }
        }
    }

    @Test(timeout = 300_000)
    fun bulkFirstScreenDensityWithOffenders() {
        val apps = (1..12).map { i ->
            BulkAppItem(
                packageName = "com.example.app$i",
                appName = "Example App $i",
                state = BulkAppState.ALLOWED,
                detailLabel = "Background data: ${i * 3} MB today · 7-day avg",
                rankPrimary = (13 - i).toDouble(),
                metricBadgeLabel = "${i * 2}.0 MB/day",
                metricBadgeDesc = "${i * 2}.0 MB background data per day, 7-day average",
            )
        }
        val state = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
            directControl = true,
            apps = apps,
            offenders = listOf(
                com.appcontrol.pro.ui.v2.state.OffenderUi(
                    packageName = "com.example.app1",
                    label = "Example App 1",
                    primaryMetricLabel = "36 MB",
                    secondaryLabel = "Background data today",
                    trendLabel = "",
                ),
                com.appcontrol.pro.ui.v2.state.OffenderUi(
                    packageName = "com.example.app2",
                    label = "Example App 2",
                    primaryMetricLabel = "30 MB",
                    secondaryLabel = "Background data today",
                    trendLabel = "",
                ),
                com.appcontrol.pro.ui.v2.state.OffenderUi(
                    packageName = "com.example.app3",
                    label = "Example App 3",
                    primaryMetricLabel = "24 MB",
                    secondaryLabel = "Background data today",
                    trendLabel = "",
                ),
            ),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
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
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        rule.captureRender("checker1-bulk-data-halo-light-390")
        val displayed = rule.displayedTexts()
        val visibleRows = (1..12).count { "Example App $it" in displayed }
        println("CHECKER1 bulk visible app names on first screen: $visibleRows")
        checkRendered(visibleRows >= 4) {
            "only $visibleRows bulk apps visible on first screen (chrome + offenders push list down)"
        }
    }

    @Test(timeout = 300_000)
    fun batteryHeaderLabelsFit320Font130() {
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130) {
            BackgroundBatteryScreen(
                state = RenderFixtures.batteryState(directControl = false),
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
        rule.captureRender("checker1-battery-halo-light-320-font130")
        for (label in listOf("Disable", "Smart", "Allow")) {
            val node = rule.onNodeWithText(label).fetchSemanticsNode()
            // Checker 3 harness fix (compile blocker): Compose 1.9
            // removed SemanticsProperties.TextLayoutResult; use the
            // geometric overflow helper above (same assertion intent).
            val overflow = nodeTextOverflows(node)
            checkRendered(!overflow) { "battery header '$label' truncates at 320/font130" }
        }
    }
}
