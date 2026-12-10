package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.click
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.state.BatteryUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.abs

/**
 * Background Apps selector-row regression tests (v2.1.4 Worker C).
 *
 * Encodes Jit's 8 Dec 2026 screenshot defects as rendered
 * assertions:
 *  (a) all three selectors render as equal circles — the
 *      v2.1.3 Allow selector was squeezed into a thin oval;
 *  (b) header labels center over their selector columns — the
 *      v2.1.3 header sat shifted left of the circles;
 *  (c) no header truncation at 320 dp / font-scale 1.3 — the
 *      v2.1.3 "Application" label collapsed to "A…";
 *  (d) taps act: Shizuku applies + readback moves selection,
 *      No-Shizuku opens the guided settings path (never a dead
 *      tap, never a blind jump).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class SelectorRowRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun setBatteryScreen(
        state: BatteryUiState,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        onModeChange: (String, BatteryMode) -> Unit = { _, _ -> },
        onOpenSettings: (String) -> Unit = {},
    ) {
        rule.setThemedContent(design, dark, config) {
            BackgroundBatteryScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onFilterChange = {},
                onShowSystemChange = {},
                onModeChange = onModeChange,
                onOpenAppSettings = onOpenSettings,
                onRetry = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
    }

    // Mode labels match the visible taxonomy (audit §A.4):
    // Disable / Smart / Allow — the content description is
    // "Set <app> to Allow", never "Always Allow".
    private fun selector(app: String, modeLabel: String) =
        rule.onNodeWithContentDescription("Set $app to $modeLabel")

    /** Header label node: the text instance between the switch row and the first app row. */
    private fun headerLabel(text: String, firstRowTop: Float): Rect {
        val switchBottom = rule.onNodeWithText("Show system apps").bounds().bottom
        val candidates = rule.onAllNodesWithText(text).fetchSemanticsNodes()
            .map { it.boundsInRoot }
            .filter { it.top >= switchBottom - 1f && it.bottom <= firstRowTop + 1f }
        checkRendered(candidates.isNotEmpty()) {
            "header label '$text' not found between switch row and first app row"
        }
        return candidates.first()
    }

    private fun assertSelectorGeometry(
        design: DashboardDesign,
        dark: Boolean,
        config: RenderConfig,
    ) {
        setBatteryScreen(RenderFixtures.batteryState(directControl = false), design, dark, config)
        val label = "${designName(design)}/${if (dark) "dark" else "light"}/${config.name}"

        val disable = selector("AirVid", "Disable").bounds()
        val smart = selector("AirVid", "Smart").bounds()
        val allow = selector("AirVid", "Allow").bounds()
        val selectors = listOf("Disable" to disable, "Smart" to smart, "Allow" to allow)

        // (a) Equal square touch targets — no squeezed oval.
        for ((name, b) in selectors) {
            checkRendered(abs(b.width - b.height) <= 2f) {
                "$label: $name selector is not square: ${b.width}x${b.height}px " +
                    "(v2.1.3 oval defect)"
            }
            checkRendered(b.width >= config.dpToPx(47f)) {
                "$label: $name selector width ${b.width}px below 48dp touch target"
            }
        }
        checkRendered(
            abs(disable.width - smart.width) <= 2f && abs(smart.width - allow.width) <= 2f,
        ) {
            "$label: selector widths differ: Disable=${disable.width} " +
                "Smart=${smart.width} Allow=${allow.width}"
        }

        // (a2) Rendered pixels: each selector's drawn shape is a circle.
        val bitmap = rule.captureBitmap()
        for ((name, _) in selectors) {
            val node = selector("AirVid", name)
            val shape = selectorPixelAspect(bitmap, rule.boundsInBitmap(node))
            checkRendered(shape.hits > 0 && shape.aspect in 0.8f..1.25f) {
                "$label: $name selector pixel shape is not circular: " +
                    "${shape.widthPx}x${shape.heightPx}px aspect=${shape.aspect}"
            }
            checkRendered(shape.widthPx >= config.dpToPx(20f)) {
                "$label: $name selector drawn width ${shape.widthPx}px too thin (oval)"
            }
        }

        // (b) Header label centers align with selector column centers.
        val firstRowTop = rule.onNodeWithText("AirVid").bounds().top
        val headerDisable = headerLabel("Disable", firstRowTop)
        val headerSmart = headerLabel("Smart", firstRowTop)
        val headerAllow = headerLabel("Allow", firstRowTop)
        val tolerancePx = config.dpToPx(2f)
        checkRendered(abs(headerDisable.center.x - disable.center.x) <= tolerancePx) {
            "$label: Disable header center ${headerDisable.center.x} vs selector " +
                "${disable.center.x} (misaligned by ${abs(headerDisable.center.x - disable.center.x)}px)"
        }
        checkRendered(abs(headerSmart.center.x - smart.center.x) <= tolerancePx) {
            "$label: Smart header center ${headerSmart.center.x} vs selector ${smart.center.x}"
        }
        checkRendered(abs(headerAllow.center.x - allow.center.x) <= tolerancePx) {
            "$label: Allow header center ${headerAllow.center.x} vs selector ${allow.center.x}"
        }

        // (c) No header truncation: each label's allocated width fits its text.
        val compact = config.fontScale > 1.15f
        val fontSizeSp = if (compact) 12f else 14f
        val letterSpacingSp = if (compact) 0.5f else 0f
        for ((text, b) in listOf(
            "Disable" to headerDisable,
            "Smart" to headerSmart,
            "Allow" to headerAllow,
        )) {
            val needed = intrinsicTextWidthPx(text, fontSizeSp, bold = true, config, letterSpacingSp)
            checkRendered(b.width >= needed * 0.92f) {
                "$label: header label '$text' truncated: allocated ${b.width}px, " +
                    "text needs ~${needed}px"
            }
        }
        val headerTexts = listOf("Disable", "Smart", "Allow")
        val displayed = rule.displayedTexts()
        checkRendered(displayed.none { it == "A…" || it == "A..." }) {
            "$label: truncated 'A…' header label rendered"
        }
        checkRendered(headerTexts.all { it in displayed }) {
            "$label: header labels missing from rendered text: $displayed"
        }
    }

    @Test(timeout = 300_000)
    fun selectorGeometryAllThemes() {
        for (design in designsInSlice()) {
            for (config in RenderConfigs.ASSERTION_SET) {
                assertSelectorGeometry(design, dark = false, config = config)
            }
            assertSelectorGeometry(design, dark = true, config = RenderConfigs.PHONE)
        }
    }

    @Test(timeout = 300_000)
    fun rendersBackgroundAppsMatrix() {
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in RenderConfigs.ALL) {
                    setBatteryScreen(
                        RenderFixtures.batteryState(directControl = false),
                        design, dark, config,
                    )
                    rule.captureRender(
                        "background-apps-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                }
            }
            setBatteryScreen(
                RenderFixtures.batteryState(directControl = true),
                design, dark = false, config = RenderConfigs.PHONE,
            )
            rule.captureRender("background-apps-shizuku-${designName(design)}-light-390")
        }
    }

    @Test(timeout = 300_000)
    fun shizukuTapAppliesAndReadbackMovesSelection() {
        var state by mutableStateOf(RenderFixtures.batteryState(directControl = true))
        val calls = mutableListOf<Pair<String, BatteryMode>>()
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            BackgroundBatteryScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onFilterChange = {},
                onShowSystemChange = {},
                onModeChange = { pkg, mode ->
                    calls += pkg to mode
                    // Simulate the verified apply+readback path:
                    // applying spinner, then the read-back mode.
                    state = state.copy(
                        apps = state.apps.map {
                            if (it.packageName == pkg) {
                                it.copy(
                                    applying = true,
                                    applyingMode = mode,
                                )
                            } else {
                                it
                            }
                        },
                    )
                    state = state.copy(
                        apps = state.apps.map {
                            if (it.packageName == pkg) {
                                it.copy(
                                    mode = mode,
                                    modeKnown = true,
                                    applying = false,
                                    applyingMode = null,
                                    lastResultSuccess = true,
                                    lastResultMessage = "Verified.",
                                )
                            } else {
                                it
                            }
                        },
                    )
                },
                onOpenAppSettings = {},
                onRetry = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }

        selector("AirVid", "Smart").assertIsSelected()
        selector("AirVid", "Disable").performClick()
        rule.settle()
        checkRendered(calls == listOf("com.airvid.app" to BatteryMode.DISABLE)) {
            "Shizuku Disable tap must apply (pkg, DISABLE); calls=$calls"
        }
        selector("AirVid", "Disable").assertIsSelected()
        selector("AirVid", "Smart").assertIsNotSelected()

        selector("AirVid", "Allow").performClick()
        rule.settle()
        checkRendered(calls.last() == ("com.airvid.app" to BatteryMode.ALWAYS_ALLOW)) {
            "Shizuku Allow tap must apply (pkg, ALWAYS_ALLOW); calls=$calls"
        }
        selector("AirVid", "Allow").assertIsSelected()

        // Tapping the already-selected mode applies nothing.
        val before = calls.size
        selector("AirVid", "Allow").performTouchInput { click() }
        rule.settle()
        checkRendered(calls.size == before) {
            "re-tapping the selected Shizuku mode must not re-apply; calls=$calls"
        }
    }

    @Test(timeout = 300_000)
    fun noShizukuTapOpensGuidanceThenExactSettings() {
        val modeCalls = mutableListOf<Pair<String, BatteryMode>>()
        val settingsCalls = mutableListOf<String>()
        setBatteryScreen(
            RenderFixtures.batteryState(directControl = false),
            onModeChange = { pkg, mode -> modeCalls += pkg to mode },
            onOpenSettings = { settingsCalls += it },
        )

        // Allow tap: guidance dialog for that mode, then exact settings page.
        selector("AirVid", "Allow").performClick()
        rule.settle()
        rule.onNodeWithText("AirVid — Allow").assertExists()
        checkRendered(modeCalls.isEmpty()) {
            "No-Shizuku tap must not apply directly; modeCalls=$modeCalls"
        }
        rule.onNodeWithText("Open battery settings").performClick()
        rule.settle()
        checkRendered(settingsCalls == listOf("com.airvid.app")) {
            "guidance confirm must open AirVid battery settings; calls=$settingsCalls"
        }

        // Selected-mode tap is never dead: guidance explains it is already set.
        selector("AirVid", "Smart").performClick()
        rule.settle()
        rule.onNodeWithText("AirVid — Smart").assertExists()
        rule.onNodeWithText("Cancel").performClick()
        rule.settle()
        checkRendered(settingsCalls.size == 1) {
            "dismissing guidance must not open settings; calls=$settingsCalls"
        }

        // Card-body tap opens the battery page directly. Target
        // the app-name text node on the unmerged tree: the
        // merged card node's center now lands on a selector
        // circle in the compact rows (§A.9 density), and a
        // circle tap correctly shows guidance instead — the
        // card-body contract is about tapping the card body.
        rule.onNodeWithText("Albums", useUnmergedTree = true)
            .performTouchInput { click() }
        rule.settle()
        checkRendered(settingsCalls.last() == "com.vivo.gallery") {
            "card tap must open Albums battery settings; calls=$settingsCalls"
        }
    }

    @Test(timeout = 300_000)
    fun unchangeableAppRendersNoSelectors() {
        val base = RenderFixtures.batteryState(directControl = false)
        val state = base.copy(
            showSystemApps = true,
            apps = base.apps + com.appcontrol.pro.ui.v2.state.BatteryAppItem(
                packageName = "com.vivo.dialer",
                appName = "Vivo Dialer",
                mode = BatteryMode.SMART,
                isSystemApp = true,
                bucketInfo = "No background activity measured today",
                changeable = false,
                unchangeableReason =
                    com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.ROLE_HOLDER,
            ),
        )
        val settingsCalls = mutableListOf<String>()
        setBatteryScreen(state, onOpenSettings = { settingsCalls += it })
        rule.scrollUntilNodeFullyVisible(hasText("Vivo Dialer"))
        rule.settle()
        for (label in listOf("Disable", "Smart", "Allow")) {
            val nodes = rule.onAllNodesWithContentDescription(
                "Set Vivo Dialer to $label",
            ).fetchSemanticsNodes()
            checkRendered(nodes.isEmpty()) {
                "unchangeable app must render no $label selector"
            }
        }
        val displayed = rule.displayedTexts()
        checkRendered(displayed.any { it.startsWith("Cannot be changed here") }) {
            "unchangeable app must show its reason instead of selectors; texts=$displayed"
        }
        rule.onNodeWithText("Vivo Dialer").performTouchInput { click() }
        rule.settle()
        checkRendered(settingsCalls.isEmpty()) {
            "unchangeable app card must have no dead settings tap; calls=$settingsCalls"
        }
        rule.captureRender("background-apps-unchangeable-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun filtersReadAllDisableSmartAllow() {
        val filterCalls = mutableListOf<String>()
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            BackgroundBatteryScreen(
                state = RenderFixtures.batteryState(directControl = false),
                onBack = {},
                onQueryChange = {},
                onFilterChange = { filterCalls += it.name },
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = {},
                onRetry = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        val switchTop = rule.onNodeWithText("Show system apps").bounds().top
        fun filterChipIndex(text: String): Int {
            val nodes = rule.onAllNodesWithText(text).fetchSemanticsNodes()
            return nodes.indexOfFirst { it.boundsInRoot.bottom <= switchTop + 1f }
        }
        for (label in listOf("All", "Disable", "Smart", "Allow")) {
            checkRendered(filterChipIndex(label) >= 0) {
                "filter chip '$label' missing (audit §A.4/§G.1: All/Disable/Smart/Allow)"
            }
        }
        checkRendered(filterChipIndex("Always Allow") < 0) {
            "filter taxonomy must read Allow, not Always Allow (audit §A.4)"
        }
        rule.onAllNodesWithText("Smart")[filterChipIndex("Smart")].performClick()
        rule.settle()
        checkRendered(filterCalls == listOf("SMART")) {
            "Smart filter tap must select the SMART filter; calls=$filterCalls"
        }
    }

    @Test(timeout = 300_000)
    fun severalAppsFitOneScreen() {
        setBatteryScreen(RenderFixtures.batteryState(directControl = false))
        val displayed = rule.displayedTexts()
        val visibleApps = listOf(
            "AirVid", "Albums", "Amar Office", "Chat App", "Music Player", "Sync Service",
        ).count { it in displayed }
        checkRendered(visibleApps >= 5) {
            "only $visibleApps apps fit the first screen (audit §A.9: target 5-6); texts=$displayed"
        }
    }

    @Test(timeout = 300_000)
    fun tier0ReturnReadbackRefreshesSelection() {
        var state by mutableStateOf(RenderFixtures.batteryState(directControl = false))
        val settingsCalls = mutableListOf<String>()
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            BackgroundBatteryScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onFilterChange = {},
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = { settingsCalls += it },
                onRetry = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
        selector("AirVid", "Smart").assertIsSelected()
        selector("AirVid", "Allow").performClick()
        rule.settle()
        rule.onNodeWithText("Open battery settings").performClick()
        rule.settle()
        checkRendered(settingsCalls == listOf("com.airvid.app")) {
            "guidance must open AirVid battery settings; calls=$settingsCalls"
        }
        // Selection must not move until a real readback says so.
        selector("AirVid", "Smart").assertIsSelected()
        // Simulate return-from-Settings readback: mode now Unrestricted.
        state = state.copy(
            apps = state.apps.map {
                if (it.packageName == "com.airvid.app") {
                    it.copy(mode = BatteryMode.ALWAYS_ALLOW, modeKnown = true)
                } else {
                    it
                }
            },
        )
        // settleStable: the readback recomposes the row and
        // runs the ModeCell AnimatedContent selection
        // transition; a fixed 3-frame settle can assert
        // mid-transition on the exiting circle.
        rule.settleStable()
        selector("AirVid", "Allow").assertIsSelected()
        selector("AirVid", "Smart").assertIsNotSelected()
    }
}
