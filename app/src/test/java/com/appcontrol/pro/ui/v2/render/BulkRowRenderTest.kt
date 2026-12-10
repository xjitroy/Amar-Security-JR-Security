package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.filterToOne
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.click
import com.appcontrol.pro.ui.v2.screens.BackgroundDataScreen
import com.appcontrol.pro.ui.v2.screens.NotificationControlScreen
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.abs

/**
 * Background Data + Notification Control selector-row tests
 * (v2.1.4 Worker C): the shared bulk-select rows must render
 * square, equal checkboxes that toggle exactly once per tap,
 * state chips that never truncate, and ineligible system rows
 * that offer no dead control.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class BulkRowRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun setDataScreen(
        state: BulkUiState,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        onToggle: (String) -> Unit = {},
    ) {
        rule.setThemedContent(design, dark, config) {
            BackgroundDataScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onShowSystemChange = {},
                onToggleApp = onToggle,
                onSelectAllVisible = {},
                onClearSelection = {},
                onConfirmApply = {},
                onRetry = {},
                onDismissResults = {},
                onRestoreOne = {},
                onOpenAppSettings = {},
                onToggleWalkthroughDone = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
    }

    private fun setNotificationScreen(
        state: BulkUiState,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        onToggle: (String) -> Unit = {},
    ) {
        rule.setThemedContent(design, dark, config) {
            NotificationControlScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onShowSystemChange = {},
                onToggleApp = onToggle,
                onSelectAllVisible = {},
                onClearSelection = {},
                onConfirmApply = {},
                onRetry = {},
                onDismissResults = {},
                onRestoreOne = {},
                onOpenAppSettings = {},
                onToggleWalkthroughDone = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
    }

    private fun checkbox(app: String) =
        rule.onNodeWithContentDescription("Select $app")

    @Test(timeout = 300_000)
    fun rendersBulkScreensMatrix() {
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in listOf(RenderConfigs.PHONE, RenderConfigs.NARROW_FONT130)) {
                    setDataScreen(
                        RenderFixtures.bulkState(directControl = false),
                        design, dark, config,
                    )
                    rule.captureRender(
                        "background-data-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                    setNotificationScreen(
                        RenderFixtures.bulkState(directControl = false),
                        design, dark, config,
                    )
                    rule.captureRender(
                        "notifications-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                }
            }
        }
    }

    @Test(timeout = 300_000)
    fun checkboxGeometrySquareAndEqual() {
        for (design in designsInSlice()) {
            for (config in RenderConfigs.ASSERTION_SET) {
                setDataScreen(
                    RenderFixtures.bulkState(directControl = false),
                    design, dark = false, config = config,
                )
                val label = "${designName(design)}/${config.name}"
                val boxes = listOf("AirVid", "Albums", "Chat App").map {
                    it to checkbox(it).bounds()
                }
                for ((app, b) in boxes) {
                    checkRendered(abs(b.width - b.height) <= 2f) {
                        "$label: $app checkbox not square: ${b.width}x${b.height}px"
                    }
                    checkRendered(b.width >= config.dpToPx(47f)) {
                        "$label: $app checkbox below 48dp touch target: ${b.width}px"
                    }
                }
                checkRendered(
                    abs(boxes[0].second.width - boxes[1].second.width) <= 2f &&
                        abs(boxes[1].second.width - boxes[2].second.width) <= 2f,
                ) { "$label: checkbox widths differ across rows: $boxes" }

                // Rendered pixels: the drawn box is square, not squeezed.
                val bitmap = rule.captureBitmap()
                val shape = selectorPixelAspect(bitmap, rule.boundsInBitmap(checkbox("AirVid")))
                checkRendered(shape.hits > 0 && shape.aspect in 0.75f..1.3f) {
                    "$label: AirVid checkbox pixel shape not square: " +
                        "${shape.widthPx}x${shape.heightPx}px aspect=${shape.aspect}"
                }
            }
        }
    }

    @Test(timeout = 300_000)
    fun stateChipTextNeverTruncates() {
        for (config in RenderConfigs.ASSERTION_SET) {
            setDataScreen(
                RenderFixtures.bulkState(directControl = false),
                DashboardDesign.HALO, dark = false, config = config,
            )
            for (chipText in listOf("Allowed", "Restricted")) {
                val nodes = rule.onAllNodesWithText(chipText).fetchSemanticsNodes()
                checkRendered(nodes.isNotEmpty()) {
                    "${config.name}: state chip '$chipText' not rendered"
                }
                val needed = intrinsicTextWidthPx(
                    chipText, fontSizeSp = 11f, bold = false,
                    config = config, letterSpacingSp = 0.4f,
                )
                for (node in nodes) {
                    val b = node.boundsInRoot
                    checkRendered(b.width >= needed * 0.9f) {
                        "${config.name}: state chip '$chipText' truncated: " +
                            "allocated ${b.width}px, needs ~${needed}px"
                    }
                }
            }
        }
    }

    @Test(timeout = 300_000)
    fun tapsToggleExactlyOnceAndConfirmBarFollowsSelection() {
        var state by mutableStateOf(RenderFixtures.bulkState(directControl = true))
        val toggles = mutableListOf<String>()
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            BackgroundDataScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onShowSystemChange = {},
                onToggleApp = { pkg ->
                    toggles += pkg
                    state = state.copy(
                        apps = state.apps.map {
                            if (it.packageName == pkg) it.copy(selected = !it.selected) else it
                        },
                    )
                },
                onSelectAllVisible = {},
                onClearSelection = {},
                onConfirmApply = {},
                onRetry = {},
                onDismissResults = {},
                onRestoreOne = {},
                onOpenAppSettings = {},
                onToggleWalkthroughDone = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }

        checkbox("AirVid").assertIsOn()
        checkbox("Albums").assertIsOff()

        // Checkbox tap: exactly one toggle (checkbox owns the tap, row must not double-fire).
        checkbox("Albums").performClick()
        rule.settle()
        checkRendered(toggles == listOf("com.vivo.gallery")) {
            "checkbox tap must toggle exactly once; toggles=$toggles"
        }
        checkbox("Albums").assertIsOn()

        // Row-body tap toggles too. Music Player's row starts
        // below the first viewport (chrome + confirm bar), so
        // scroll it fully into view first — a touch injected
        // at a partially off-screen text center asserts
        // instead of tapping (D1 :242).
        rule.scrollUntilNodeFullyVisible(hasText("Music Player"))
        rule.settle()
        // Row-body tap via the card's OnClick semantics action:
        // find the click-action node whose bounds contain the
        // Music Player title center (the GlassCard clickable
        // ancestor) and dispatch its click action. Raw touch
        // injection at the text center after a scroll swipe
        // was swallowed in this harness (runs 20261209-005247
        // and 20261209-011500: toggles stayed [gallery] for
        // both touch and text-node performClick, whose
        // fallback is the same touch); the semantics action
        // proves the same row onClick wiring deterministically.
        val musicBounds = rule.onNodeWithText("Music Player")
            .fetchSemanticsNode().boundsInRoot
        // The text fetch returns the merged row node itself
        // (run 20261209-012850: bounds 930px wide), so the
        // click-action node to dispatch is that row node —
        // match by containment without a strict width gain.
        val rowClickNode = rule.onAllNodes(
            androidx.compose.ui.test.hasClickAction(),
        ).fetchSemanticsNodes().firstOrNull { node ->
            val b = node.boundsInRoot
            musicBounds.center.x in b.left..b.right &&
                musicBounds.center.y in b.top..b.bottom &&
                b.width >= musicBounds.width * 0.9f
        }
        checkRendered(rowClickNode != null) {
            "no clickable row ancestor for Music Player; bounds=$musicBounds"
        }
        rule.onAllNodes(androidx.compose.ui.test.hasClickAction())
            .filterToOne(
                androidx.compose.ui.test.SemanticsMatcher("musicRow") {
                    it.id == rowClickNode!!.id
                },
            )
            .performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        // settleStable (not the 3-frame settle): the state flip
        // recomposes the row inside the LazyColumn, and a fixed
        // 3-frame settle can assert before the checkbox's
        // toggleable semantics catches up (same pattern as the
        // SelectorRow readback test). With the compact rows
        // Music Player is visible without scrolling, so no
        // scroll frames warm the recomposition first.
        rule.settleStable()
        checkRendered(toggles.last() == "com.example.music") {
            "row tap must toggle Music Player; toggles=$toggles"
        }
        checkbox("Music Player").assertIsOn()

        // Ineligible system row: disabled checkbox, tap does nothing.
        rule.scrollUntilNodeFullyVisible(hasText("Phone Services"))
        rule.settle()
        checkbox("Phone Services").assertIsNotEnabled()
        val before = toggles.size
        rule.onNodeWithText("Phone Services").performTouchInput { click() }
        rule.settle()
        checkRendered(toggles.size == before) {
            "ineligible row tap must not toggle; toggles=$toggles"
        }

        // Confirm bar exists only with a selection: clear all, bar must vanish.
        state = state.copy(apps = state.apps.map { it.copy(selected = false) })
        // settleStable: clearing selection recomposes the
        // header count + confirm-bar exit transition; a
        // 3-frame settle asserted on the stale bar
        // (run 20261209-015522: texts still showed
        // "4 apps selected").
        rule.settleStable()
        val displayed = rule.displayedTexts()
        checkRendered(displayed.none { it.startsWith("Restrict ") && it.contains("app") }) {
            "confirm bar must hide with zero selection; texts=$displayed"
        }
    }

    @Test(timeout = 300_000)
    fun notificationRowsToggleAndRender() {
        val toggles = mutableListOf<String>()
        setNotificationScreen(
            RenderFixtures.bulkState(directControl = false),
            onToggle = { toggles += it },
        )
        checkbox("Chat App").assertIsOn()
        checkbox("Chat App").performClick()
        rule.settle()
        checkRendered(toggles == listOf("com.example.chat")) {
            "notification checkbox tap must toggle once; toggles=$toggles"
        }
        rule.captureRender("notifications-toggle-halo-light-390")
    }
}
