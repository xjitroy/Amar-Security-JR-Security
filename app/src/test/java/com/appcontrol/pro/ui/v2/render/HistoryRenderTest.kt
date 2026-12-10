package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.ui.v2.screens.ThreatHistoryScreen
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerOutcome
import androidx.compose.ui.test.onNodeWithTag
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * History redesign rendered regression tests (v2.1.4 Worker C,
 * Worker I redesign): date-grouped, newest-first history with
 * one clean timestamp per row, correct status chips, working
 * All/Malware/Warnings/Resolved filters, and tap-to-details —
 * across 3 themes × light/dark × {390 dp, 320 dp, font 1.3}.
 *
 * Tag contract for Worker I (coordinator reconciles with I's
 * report; text fallbacks accept the plain-language labels):
 *  - history_filter_all / history_filter_malware /
 *    history_filter_warnings / history_filter_resolved
 *  - history_date_header   one per date group (Today/Yesterday/date)
 *  - history_row           one per record row
 *  - history_row_status    the status chip inside a row
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class HistoryRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private var tapped: DangerHistoryEntry? = null

    private fun entry(
        id: String,
        appName: String,
        pkg: String,
        kind: DangerKind,
        severity: DangerSeverity,
        outcome: DangerOutcome,
        firstSeenMs: Long,
        resolvedMs: Long? = null,
    ): DangerHistoryEntry = DangerHistoryEntry(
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
        lastSeenMs = resolvedMs ?: firstSeenMs,
        outcome = outcome,
        resolvedMs = resolvedMs,
    )

    /**
     * Mixed records spanning Today / Yesterday / older, passed
     * shuffled: the screen must present them grouped and
     * newest-first regardless of input order.
     */
    private fun entries(): List<DangerHistoryEntry> {
        // Calendar-safe fixture times (grouping is by local
        // calendar day of the event time: resolvedMs ?: firstSeen).
        val now = System.currentTimeMillis()
        val hour = 3_600_000L
        val day = 24 * hour
        val todayStart = com.appcontrol.pro.ui.v2.HistoryPresentation
            .dayStartMs(now, java.util.TimeZone.getDefault())
        val fakeBankMs = maxOf(todayStart + 60_000L, now - 30 * 60_000L)
        val flashlightResolved = maxOf(todayStart + 30_000L, fakeBankMs - 10 * 60_000L)
        val fakeBank = entry(
            "malware-fakebank", "FakeBank", "com.evil.fakebank",
            DangerKind.OFFLINE_MALWARE, DangerSeverity.CRITICAL,
            DangerOutcome.ACTIVE, fakeBankMs,
        )
        val flashlight = entry(
            "combo-flashlight", "Flashlight", "com.oem.flashlight",
            DangerKind.SENSITIVE_COMBO, DangerSeverity.HIGH,
            DangerOutcome.SOLVED, flashlightResolved - hour, flashlightResolved,
        )
        val spyApp = entry(
            "spyware-spyapp", "SpyApp", "com.evil.spyapp",
            DangerKind.KNOWN_SPYWARE, DangerSeverity.CRITICAL,
            DangerOutcome.DELETED, todayStart - 3 * hour, todayStart - 2 * hour,
        )
        val albums = entry(
            "combo-albums", "Albums", "com.oem.albums",
            DangerKind.SENSITIVE_COMBO, DangerSeverity.MEDIUM,
            DangerOutcome.NON_THREAT, todayStart - 6 * hour, todayStart - 5 * hour,
        )
        val chatApp = entry(
            "combo-chatapp", "Chat App", "com.example.chat",
            DangerKind.SENSITIVE_COMBO, DangerSeverity.MEDIUM,
            DangerOutcome.SOLVED, todayStart - 4 * day - 4 * hour,
            todayStart - 4 * day - 3 * hour,
        )
        return listOf(chatApp, albums, fakeBank, spyApp, flashlight)
    }

    private fun setHistory(
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        customEntries: List<DangerHistoryEntry>? = null,
    ) {
        tapped = null
        rule.setThemedContent(design, dark, config) {
            ThreatHistoryScreen(
                entries = customEntries ?: entries(),
                onEntryTap = { tapped = it },
                onBack = {},
            )
        }
    }

    private fun tagPresent(tag: String): Boolean =
        rule.onAllNodesWithTag(tag, useUnmergedTree = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun textPresent(fragment: String): Boolean =
        rule.onAllNodesWithText(fragment, substring = true, ignoreCase = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun centerYOfText(text: String): Float {
        val node = rule.onAllNodesWithText(text, substring = true)
            .onFirst().fetchSemanticsNode()
        val bounds = node.boundsInRoot
        return (bounds.top + bounds.bottom) / 2f
    }

    private fun scrollToText(text: String) {
        if (textPresent(text)) return
        rule.scrollUntilNodeFullyVisible(hasText(text))
        rule.settle()
    }

    /** Texts in the horizontal band of the row showing [appName]. */
    private fun rowTexts(appName: String): List<String> {
        scrollToText(appName)
        val nameNode = rule.onAllNodesWithText(appName, substring = true)
            .onFirst().fetchSemanticsNode()
        val nameBounds = nameNode.boundsInRoot
        val density = 2.625f
        val bandTop = nameBounds.top - 10 * density
        val bandBottom = nameBounds.bottom + 84 * density
        return rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().filter { node ->
            val b = node.boundsInRoot
            val cy = (b.top + b.bottom) / 2f
            cy in bandTop..bandBottom
        }.flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }
    }

    @Test(timeout = 300_000)
    fun rendersHistoryMatrix() {
        val missing = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in RenderConfigs.ALL) {
                    setHistory(design, dark, config)
                    val label = "${designName(design)}/" +
                        "${if (dark) "dark" else "light"}/${config.name}"
                    rule.captureRender(
                        "history-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                    if (!textPresent("Today") && !tagPresent("history_date_header")) {
                        missing += label
                    }
                }
            }
        }
        checkRendered(missing.isEmpty()) {
            "History date headers missing in: $missing " +
                "(expected history_date_header / 'Today' group header)"
        }
    }

    @Test(timeout = 300_000)
    fun dateHeadersCorrectAndNewestFirst() {
        setHistory()
        checkRendered(textPresent("Today") || tagPresent("history_date_header")) {
            "Today date header missing"
        }
        scrollToText("Chat App")
        checkRendered(textPresent("Yesterday")) { "Yesterday date header missing" }
        if (tagPresent("history_date_header")) {
            val headers = rule.onAllNodesWithTag(
                "history_date_header", useUnmergedTree = true,
            ).fetchSemanticsNodes()
            checkRendered(headers.size >= 3) {
                "expected at least 3 date headers (Today/Yesterday/older), " +
                    "got ${headers.size}"
            }
        }
        // Newest-first by rendered Y: FakeBank (1h) < Flashlight
        // (3h) < SpyApp (yesterday) < Albums (yesterday, older)
        // < Chat App (5 days). Scroll each into composition in
        // order and compare successive positions via the list:
        // after scrolling to the bottom, Chat App is last.
        setHistory()
        val yFakeBank = centerYOfText("FakeBank")
        val yFlashlight = centerYOfText("Flashlight")
        checkRendered(yFakeBank < yFlashlight) {
            "newest-first violated: FakeBank (1h ago) must render " +
                "above Flashlight (3h ago)"
        }
        // Jit, 9 Dec 2026: active problems pin ABOVE the
        // chronological list — FakeBank (ACTIVE) renders in
        // the pinned section, above the Today header.
        checkRendered(tagPresent("history_pinned_header")) {
            "pinned active-problems header missing"
        }
        val yToday = if (textPresent("Today")) centerYOfText("Today") else yFakeBank + 1
        checkRendered(yFakeBank < yToday) {
            "active problem must pin above the Today group"
        }
        // Measure older rows in one frame (same scroll offset) so
        // Y positions are comparable.
        scrollToText("Chat App")
        val ySpy = centerYOfText("SpyApp")
        val yAlbums = centerYOfText("Albums")
        val yChat = centerYOfText("Chat App")
        checkRendered(ySpy < yAlbums && yAlbums < yChat) {
            "newest-first violated in older groups: SpyApp=$ySpy " +
                "Albums=$yAlbums ChatApp=$yChat"
        }
    }

    @Test(timeout = 300_000)
    fun singleCleanTimestampPerRowAndNoTechnicalBreakdowns() {
        setHistory()
        val timePattern = Regex("""\d{1,2}:\d{2}""")
        for (appName in listOf("FakeBank", "Flashlight", "SpyApp", "Albums", "Chat App")) {
            val texts = rowTexts(appName)
            val joined = texts.joinToString("\n")
            val timestamps = timePattern.findAll(joined).count()
            checkRendered(timestamps <= 1) {
                "$appName row must show a single clean timestamp, " +
                    "found $timestamps time values in: $joined"
            }
            val lower = joined.lowercase()
            checkRendered(!lower.contains("to reach 100")) {
                "$appName row must not carry score-path copy: $joined"
            }
            checkRendered(
                !lower.contains("risk score") && !lower.contains("purpose:") &&
                    !lower.contains("accessibility="),
            ) { "$appName row must not carry technical breakdowns: $joined" }
            checkRendered(
                !Regex("""\b[A-Z]{3,}(_[A-Z]+)+\b""").containsMatchIn(joined),
            ) { "$appName row must not show raw permission names: $joined" }
        }
    }

    @Test(timeout = 300_000)
    fun statusChipsCorrect() {
        setHistory()
        val fakeBankRow = rowTexts("FakeBank").joinToString("\n").lowercase()
        checkRendered(fakeBankRow.contains("active")) {
            "active malware row must carry an Active chip: $fakeBankRow"
        }
        val flashlightRow = rowTexts("Flashlight").joinToString("\n").lowercase()
        checkRendered(
            flashlightRow.contains("solved") || flashlightRow.contains("resolved"),
        ) { "resolved warning row must carry a Solved/Resolved chip: $flashlightRow" }
        val spyRow = rowTexts("SpyApp").joinToString("\n").lowercase()
        checkRendered(spyRow.contains("deleted")) {
            "Danger-Mode-deleted row must carry a Deleted chip: $spyRow"
        }
        val albumsRow = rowTexts("Albums").joinToString("\n").lowercase()
        checkRendered(albumsRow.contains("non-threat")) {
            "marked non-threat row must carry a Non-threat chip: $albumsRow"
        }
    }

    @Test(timeout = 300_000)
    fun filtersFilterCorrectly() {
        setHistory()
        fun tapFilter(tag: String, label: String) {
            if (tagPresent(tag)) {
                rule.onAllNodesWithTag(tag).onFirst().performClick()
            } else {
                checkRendered(textPresent(label)) {
                    "filter '$label' missing (expected tag $tag)"
                }
                rule.onAllNodesWithText(label).onFirst().performClick()
            }
            rule.settle()
        }
        fun visible(appName: String): Boolean = textPresent(appName)

        tapFilter("history_filter_malware", "Malware")
        checkRendered(visible("FakeBank") && visible("SpyApp")) {
            "Malware filter must show malware records"
        }
        checkRendered(!visible("Flashlight") && !visible("Albums") && !visible("Chat App")) {
            "Malware filter must hide warning records"
        }

        tapFilter("history_filter_warnings", "Warnings")
        checkRendered(visible("Flashlight") && visible("Albums") && visible("Chat App")) {
            "Warnings filter must show warning records"
        }
        checkRendered(!visible("FakeBank") && !visible("SpyApp")) {
            "Warnings filter must hide malware records"
        }

        tapFilter("history_filter_resolved", "Closed")
        checkRendered(
            visible("Flashlight") && visible("SpyApp") &&
                visible("Albums") && visible("Chat App"),
        ) { "Closed filter must show solved/deleted/non-threat records" }
        checkRendered(!visible("FakeBank")) {
            "Closed filter must hide the active malware record"
        }

        tapFilter("history_filter_all", "All")
        checkRendered(visible("FakeBank") && visible("Flashlight")) {
            "All filter must show every record"
        }
        scrollToText("SpyApp")
        checkRendered(visible("SpyApp")) {
            "All filter must show the deleted malware record"
        }
    }

    @Test(timeout = 300_000)
    fun tapOpensRecordedDetails() {
        setHistory()
        scrollToText("FakeBank")
        rule.onAllNodesWithText("FakeBank", substring = true)
            .onFirst().performClick()
        rule.settle()
        checkRendered(tapped?.id == "malware-fakebank") {
            "tapping a history row must open its recorded details " +
                "(onEntryTap with the tapped entry), got ${tapped?.id}"
        }
        rule.captureRender("history-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun activePinnedAndSafeChecksGrouped() {
        // Jit, 9 Dec 2026: the one Active problem pins at
        // the top with a Review action; routine safe checks
        // collapse into one expandable group per day.
        val now = System.currentTimeMillis()
        val hour = 3_600_000L
        val todayStart = com.appcontrol.pro.ui.v2.HistoryPresentation
            .dayStartMs(now, java.util.TimeZone.getDefault())
        val base = maxOf(todayStart + 60_000L, now - 30 * 60_000L)
        val custom = listOf(
            entry(
                "combo-companion", "Companion Device Manager",
                "com.android.companiondevicemanager",
                DangerKind.SENSITIVE_COMBO, DangerSeverity.HIGH,
                DangerOutcome.ACTIVE, base,
            ),
            entry(
                "safe-1", "SafeOne", "com.example.safe1",
                DangerKind.SENSITIVE_COMBO, DangerSeverity.LOW,
                DangerOutcome.CHECKED_SAFE, base - hour,
            ),
            entry(
                "safe-2", "SafeTwo", "com.example.safe2",
                DangerKind.SENSITIVE_COMBO, DangerSeverity.LOW,
                DangerOutcome.CHECKED_SAFE, base - 2 * hour,
            ),
            entry(
                "safe-3", "SafeThree", "com.example.safe3",
                DangerKind.SENSITIVE_COMBO, DangerSeverity.LOW,
                DangerOutcome.KEPT_SAFE, base - 3 * hour,
            ),
        )
        setHistory(customEntries = custom)
        checkRendered(tagPresent("history_pinned_header")) {
            "pinned header missing"
        }
        checkRendered(tagPresent("history_active_card")) {
            "pinned active card missing"
        }
        checkRendered(tagPresent("history_active_review")) {
            "pinned Review action missing"
        }
        val yPinned = centerYOfText("Companion Device Manager")
        val yToday = centerYOfText("Today")
        checkRendered(yPinned < yToday) {
            "active problem must render above the day groups"
        }
        // Safe checks grouped + collapsed by default.
        checkRendered(tagPresent("history_safe_group")) {
            "safe-checks group header missing"
        }
        checkRendered(textPresent("3 checks")) {
            "safe group must carry its count"
        }
        checkRendered(!textPresent("SafeOne")) {
            "safe rows must stay collapsed until expanded"
        }
        rule.onNodeWithTag("history_safe_group").performClick()
        rule.settle()
        checkRendered(textPresent("SafeOne")) {
            "safe rows must appear after expanding the group"
        }
        // Review opens the recorded details.
        rule.onNodeWithTag("history_active_review").performClick()
        rule.settle()
        checkRendered(tapped?.id == "combo-companion") {
            "Review must open the active problem, got ${tapped?.id}"
        }
        rule.captureRender("history-pinned-safe-group-halo-light-390")
    }
}
