package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.screens.DangerRow
import com.appcontrol.pro.ui.v2.screens.SafeListPickerSheet
import com.appcontrol.pro.ui.v2.screens.ThreatHistoryScreen
import com.appcontrol.pro.ui.v2.state.SafeListPickerAppUi
import com.appcontrol.pro.ui.v2.state.SafeListUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerOutcome
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Checker 1 (Role 9) Bengali renders: Jit's default language has
 * no builder render coverage. 320dp / font-scale 1.3 overflow
 * checks on the surfaces with the longest BN labels.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "bn-w420dp-h900dp-xhdpi")
class Checker1BnRenderTest {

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

    private fun textNodeOverflows(text: String): Boolean =
        nodeTextOverflows(rule.onNodeWithText(text).fetchSemanticsNode())

    @Test(timeout = 300_000)
    fun bnBatteryHeaderAndFiltersFit320Font130() {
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
        rule.captureRender("checker1-bn-battery-halo-light-320-font130")
        for (label in listOf("বন্ধ", "Smart", "অনুমতি")) {
            checkRendered(!textNodeOverflows(label)) {
                "BN battery header '$label' truncates at 320/font130"
            }
        }
    }

    @Test(timeout = 300_000)
    fun bnThreatCardButtonsFit320Font130() {
        val context = androidx.test.core.app.ApplicationProvider
            .getApplicationContext<android.content.Context>()
        val albums = RenderFixtures.finding(
            context, RenderFixtures.albumsDanger(), shizukuConnected = false,
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130) {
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
        rule.captureRender("checker1-bn-albums-card-halo-light-320-font130")
        checkRendered(!descendantTextOverflows("threat_card_primary_action")) {
            "BN primary action label truncates at 320/font130"
        }
        checkRendered(!descendantTextOverflows("threat_card_mark_non_threat")) {
            "BN Non-threat label truncates at 320/font130"
        }
    }

    @Test(timeout = 300_000)
    fun bnHistoryChipsAndFiltersFit320Font130() {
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
                "bn-non-threat", "Albums", "com.vivo.gallery",
                DangerKind.SENSITIVE_COMBO, DangerSeverity.MEDIUM,
                DangerOutcome.NON_THREAT, now - 3_600_000, now - 1_800_000,
            ),
            entry(
                "bn-solved", "Flashlight", "com.oem.flashlight",
                DangerKind.SENSITIVE_COMBO, DangerSeverity.HIGH,
                DangerOutcome.SOLVED, now - 7_200_000, now - 3_600_000,
            ),
            entry(
                "bn-deleted", "FakeBank", "com.fake.bank",
                DangerKind.OFFLINE_MALWARE, DangerSeverity.CRITICAL,
                DangerOutcome.DELETED, now - 10_800_000, now - 5_400_000,
            ),
            entry(
                "bn-contained", "SpyApp", "com.evil.spyapp",
                DangerKind.KNOWN_SPYWARE, DangerSeverity.CRITICAL,
                DangerOutcome.CONTAINED, now - 14_400_000, now - 7_200_000,
            ),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130) {
            ThreatHistoryScreen(entries = entries, onEntryTap = {}, onBack = {})
        }
        rule.captureRender("checker1-bn-history-halo-light-320-font130")
        val chips = rule.onAllNodesWithTag("history_row_status").fetchSemanticsNodes()
        checkRendered(chips.isNotEmpty()) { "BN history status chips missing" }
        chips.forEachIndexed { i, _ ->
            checkRendered(!descendantTextOverflows("history_row_status", i)) {
                "BN history status chip $i truncates at 320/font130"
            }
        }
        // BN Deleted/Contained outcome strings must not leak English.
        val texts = rule.displayedTexts()
        checkRendered(texts.none { it == "Deleted" || it == "Contained" }) {
            "BN history shows English outcome label: $texts"
        }
        // Meta line (now two lines after checker I-5): points must not clip.
        val metaNode = rule.onNodeWithText("পয়েন্ট", substring = true)
            .fetchSemanticsNode()
        checkRendered(!nodeTextOverflows(metaNode)) {
            "BN history meta line clips points at 320/font130"
        }
    }

    @Test(timeout = 300_000)
    fun bnSafeListPickerFits320Font130() {
        val state = SafeListUiState(
            pickerOpen = true,
            pickerApps = listOf(
                SafeListPickerAppUi(
                    packageName = "com.example.music",
                    label = "Music Player Pro",
                    isSystemApp = false,
                    hasLauncher = true,
                    safeListed = false,
                    malwareMatched = false,
                ),
                SafeListPickerAppUi(
                    packageName = "com.vivo.flashlight",
                    label = "Flashlight",
                    isSystemApp = true,
                    hasLauncher = true,
                    safeListed = true,
                    malwareMatched = false,
                ),
                SafeListPickerAppUi(
                    packageName = "com.fake.bank",
                    label = "FakeBank",
                    isSystemApp = false,
                    hasLauncher = true,
                    safeListed = false,
                    malwareMatched = true,
                ),
            ),
            showSystemApps = true,
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130) {
            SafeListPickerSheet(
                state = state,
                onQueryChange = {},
                onToggleSystemApps = {},
                onAdd = {},
                onRemove = {},
                onDismiss = {},
            )
        }
        rule.captureRender("checker1-bn-safelist-picker-halo-light-320-font130")
        for (pkg in listOf("com.example.music", "com.vivo.flashlight", "com.fake.bank")) {
            checkRendered(!descendantTextOverflows("safe_list_add_$pkg")) {
                "BN picker action button truncates for $pkg at 320/font130"
            }
        }
        checkRendered(!descendantTextOverflows("safe_list_done_button")) {
            "BN picker Done button truncates at 320/font130"
        }
        val texts = rule.displayedTexts()
        checkRendered(texts.any { it.contains("নিরাপদ রাখুন") }) {
            "BN picker Add label missing: $texts"
        }
        checkRendered(texts.any { it.contains("সরান") }) {
            "BN picker Remove label missing: $texts"
        }
    }
}
