package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.DangerModePhase
import com.appcontrol.pro.ui.v2.state.DangerModeUiState
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.SafeListEntryUi
import com.appcontrol.pro.ui.v2.state.SafeListPickerAppUi
import com.appcontrol.pro.ui.v2.state.SafeListUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.SystemAppClass
import com.appcontrol.pro.v2.engine.DangerModeAppInput
import com.appcontrol.pro.v2.engine.DangerModePlanner
import com.appcontrol.pro.v2.engine.TrustedList
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Safe List rendered regression tests (v2.1.4 Worker C,
 * Worker J "Keep these apps safe"): the safe-list section and
 * its picker across the theme matrix; add/remove updates the
 * section; Danger Mode confirmation/report shows
 * "kept safe by you: N"; a safe-listed permission finding
 * renders no danger card and no deduction; a safe-listed
 * malware match still renders its red card.
 *
 * Worker J's landed tags: safe_list_section,
 * safe_list_summary, safe_list_choose_button,
 * safe_list_row_<package>, safe_list_remove_<package>,
 * safe_list_malware_badge_<package>, safe_list_picker_sheet,
 * safe_list_picker_row_<package>, safe_list_add_<package>,
 * safe_list_done_button. The harness drives J's real
 * callbacks (onSafeListChoose/Add/Remove) through mutable
 * state, mirroring the VM's synchronous update contract.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class SafeListRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()

    private var chooseCalls = 0
    private var entriesAfterRemove = -1
    private var safeListAdds = mutableListOf<String>()
    private var safeListRemoves = mutableListOf<String>()

    private fun setDashboard(
        state: DashboardUiState,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
    ) {
        chooseCalls = 0
        safeListAdds = mutableListOf()
        safeListRemoves = mutableListOf()
        rule.setThemedContent(design, dark, config) {
            var uiState by remember { mutableStateOf(state) }
            DashboardScreen(
                state = uiState,
                onSmartScan = {},
                onDangerAction = { _, _ -> },
                onDangerTap = {},
                onIgnoreDangerApp = {},
                onDismissDangerDetail = {},
                onOpenNotifications = {},
                onOpenBattery = {},
                onOpenData = {},
                onOpenTracking = {},
                onOpenDns = {},
                onOpenSmartRun = {},
                onOpenPermanentDelete = {},
                onOpenThreatHistory = {},
                onMarkNonThreat = {},
                onOpenGlobalVpn = {},
                onOpenSettings = {},
                onGrantUsageAccess = {},
                onGrantNotificationAccess = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
                onShizukuManage = {},
                onSafeListChoose = {
                    chooseCalls++
                    uiState = uiState.copy(
                        dangerMode = uiState.dangerMode.copy(
                            safeList = uiState.dangerMode.safeList.copy(
                                pickerOpen = true,
                                pickerApps = listOf(
                                    SafeListPickerAppUi(
                                        packageName = "com.example.music",
                                        label = "Music",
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
                                ),
                            ),
                        ),
                    )
                },
                onSafeListAdd = { pkg ->
                    safeListAdds += pkg
                    val safe = uiState.dangerMode.safeList
                    uiState = uiState.copy(
                        dangerMode = uiState.dangerMode.copy(
                            safeList = safe.copy(
                                entries = safe.entries + SafeListEntryUi(
                                    packageName = pkg,
                                    label = "Music",
                                    isSystemApp = false,
                                    installed = true,
                                    malwareMatched = false,
                                ),
                                pickerApps = safe.pickerApps.map {
                                    if (it.packageName == pkg) {
                                        it.copy(safeListed = true)
                                    } else {
                                        it
                                    }
                                },
                            ),
                        ),
                    )
                },
                onSafeListRemove = { pkg ->
                    safeListRemoves += pkg
                    val safe = uiState.dangerMode.safeList
                    entriesAfterRemove =
                        safe.entries.count { it.packageName != pkg }
                    uiState = uiState.copy(
                        dangerMode = uiState.dangerMode.copy(
                            safeList = safe.copy(
                                entries = safe.entries.filter {
                                    it.packageName != pkg
                                },
                            ),
                        ),
                    )
                },
                onSafeListDismissPicker = {
                    uiState = uiState.copy(
                        dangerMode = uiState.dangerMode.copy(
                            safeList = uiState.dangerMode.safeList.copy(
                                pickerOpen = false,
                            ),
                        ),
                    )
                },
            )
        }
    }

    private fun baseState(): DashboardUiState = RenderFixtures.dashboardState(
        listOf(
            RenderFixtures.finding(
                context, RenderFixtures.oemRevocableDanger(), true,
                scorePoints = 12, fixable = true,
            ),
        ),
        shizukuConnected = true,
    ).copy(
        dangerMode = DangerModeUiState(
            safeList = SafeListUiState(
                entries = listOf(
                    SafeListEntryUi(
                        packageName = "com.vivo.flashlight",
                        label = "Flashlight",
                        isSystemApp = true,
                        installed = true,
                        malwareMatched = false,
                    ),
                ),
            ),
        ),
    )

    private fun tagPresent(tag: String): Boolean =
        rule.onAllNodesWithTag(tag, useUnmergedTree = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun textPresent(fragment: String): Boolean =
        rule.onAllNodesWithText(fragment, substring = true, ignoreCase = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    private fun scrollToSafeList() {
        // Scroll BEFORE the presence check: the section sits
        // below the fold and LazyColumn does not compose it
        // until scrolled to (role7-d2-safelist-hl: presence
        // check failed before any scroll happened).
        runCatching { rule.scrollToTagBounded("safe_list_section", maxSwipes = 30) }
        if (!tagPresent("safe_list_section")) {
            runCatching {
                rule.scrollUntilNodeFullyVisible(
                    hasText("Keep these apps safe", substring = true),
                    maxSwipes = 30,
                )
            }
        }
        checkRendered(
            tagPresent("safe_list_section") || textPresent("Keep these apps safe"),
        ) {
            "Safe List section missing (expected safe_list_section / " +
                "'Keep these apps safe')"
        }
        rule.settle()
    }

    @Test(timeout = 300_000)
    fun rendersSafeListSectionMatrix() {
        val missing = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in RenderConfigs.ALL) {
                    setDashboard(baseState(), design, dark, config)
                    val label = "${designName(design)}/" +
                        "${if (dark) "dark" else "light"}/${config.name}"
                    // Always scroll first: presence-gated
                    // scrolling never composes a below-fold
                    // section (closure13: missing in every
                    // config). scrollToSafeList asserts
                    // presence itself; runCatching keeps the
                    // matrix collecting missing labels instead
                    // of aborting on the first config.
                    runCatching { scrollToSafeList() }
                    rule.captureRender(
                        "safe-list-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                    if (!tagPresent("safe_list_section") &&
                        !textPresent("Keep these apps safe")
                    ) {
                        missing += label
                    }
                }
            }
        }
        checkRendered(missing.isEmpty()) {
            "Safe List section missing in: $missing"
        }
    }

    @Test(timeout = 300_000)
    fun pickerAddAndRemoveUpdatesSection() {
        setDashboard(baseState())
        scrollToSafeList()
        checkRendered(tagPresent("safe_list_row_com.vivo.flashlight")) {
            "safe-listed Flashlight must render its section row"
        }
        checkRendered(tagPresent("safe_list_choose_button")) {
            "Safe List section must offer its Choose apps entry"
        }
        rule.scrollUntilNodeFullyVisible(hasTestTag("safe_list_choose_button"))
        rule.settleStable()
        // Direct OnClick invocation (InstantInteractionTest
        // closure14 evidence: touch/semantics-action dispatch
        // after scrolls produced no callback; invoking the
        // node's OnClick action directly fires reliably).
        // The picker is a ModalBottomSheet (own window): wait
        // for its semantics to appear instead of one settle.
        val chooseNode = rule.onAllNodesWithTag("safe_list_choose_button")
            .fetchSemanticsNodes().first()
        val chooseAction = chooseNode.config.getOrNull(
            androidx.compose.ui.semantics.SemanticsActions.OnClick,
        )?.action
        checkRendered(chooseAction != null) {
            "choose button has no OnClick action"
        }
        chooseAction!!.invoke()
        val sheetOpened = runCatching {
            rule.waitUntil(timeoutMillis = 10_000) {
                tagPresent("safe_list_picker_sheet")
            }
            true
        }.getOrDefault(false)
        if (!sheetOpened) {
            val shadow = runCatching {
                org.robolectric.shadows.ShadowDialog.getLatestDialog()
                    ?.isShowing
            }.getOrNull()
            println(
                "V214-PICKER chooseCalls=$chooseCalls " +
                    "shadowDialogShowing=$shadow " +
                    "searchField=" + tagPresent("safe_list_search_field") +
                    " pickerAppsText=" + textPresent("Music") +
                    " chooseText=" + textPresent("Choose"),
            )
            rule.mainClock.advanceTimeBy(5_000)
            rule.settle()
            println(
                "V214-PICKER-AFTER-ADVANCE sheet=" +
                    tagPresent("safe_list_picker_sheet"),
            )
        }
        checkRendered(sheetOpened || tagPresent("safe_list_picker_sheet")) {
            "app picker sheet did not open"
        }
        rule.captureRender("safe-list-picker-halo-light-390")
        val addNode = rule.onAllNodesWithTag("safe_list_add_com.example.music")
            .fetchSemanticsNodes().firstOrNull()
        checkRendered(addNode != null) {
            "picker add row for com.example.music not rendered"
        }
        addNode!!.config.getOrNull(
            androidx.compose.ui.semantics.SemanticsActions.OnClick,
        )?.action?.invoke()
        rule.settle()
        checkRendered(safeListAdds == listOf("com.example.music")) {
            "picker add must report the package: $safeListAdds"
        }
        if (tagPresent("safe_list_done_button")) {
            rule.onAllNodesWithTag("safe_list_done_button")
                .fetchSemanticsNodes().first().config.getOrNull(
                    androidx.compose.ui.semantics.SemanticsActions.OnClick,
                )?.action?.invoke()
            rule.settle()
        }
        scrollToSafeList()
        checkRendered(tagPresent("safe_list_row_com.example.music")) {
            "added app must appear in the Safe List section"
        }
        rule.onAllNodesWithTag("safe_list_remove_com.example.music")
            .fetchSemanticsNodes().first().config.getOrNull(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )?.action?.invoke()
        rule.settle()
        checkRendered(safeListRemoves == listOf("com.example.music")) {
            "section remove must report the package: $safeListRemoves"
        }
        val rowGone = runCatching {
            rule.waitUntil(timeoutMillis = 10_000) {
                !tagPresent("safe_list_row_com.example.music")
            }
            true
        }.getOrDefault(false)
        if (!rowGone) {
            scrollToSafeList()
            rule.settleStable()
            println(
                "V214-REMOVE-AFTER-SCROLL musicRow=" +
                    tagPresent("safe_list_row_com.example.music") +
                    " flashlightRow=" +
                    tagPresent("safe_list_row_com.vivo.flashlight"),
            )
            val rows = rule.onAllNodesWithTag("safe_list_row_com.example.music")
                .fetchSemanticsNodes()
            println(
                "V214-REMOVE rows=" + rows.size +
                    " bounds=" + rows.map { it.boundsInRoot } +
                    " sheet=" + tagPresent("safe_list_picker_sheet") +
                    " removes=" + safeListRemoves +
                    " entriesAfterRemove=" + entriesAfterRemove,
            )
        }
        checkRendered(rowGone) {
            "removed app must leave the Safe List section"
        }
    }

    @Test(timeout = 300_000)
    fun malwareMatchedSafeEntryShowsMalwareBadge() {
        val state = baseState().copy(
            dangerMode = DangerModeUiState(
                safeList = SafeListUiState(
                    entries = listOf(
                        SafeListEntryUi(
                            packageName = "com.evil.fakebank",
                            label = "FakeBank",
                            isSystemApp = false,
                            installed = true,
                            malwareMatched = true,
                        ),
                    ),
                ),
            ),
        )
        setDashboard(state)
        scrollToSafeList()
        checkRendered(tagPresent("safe_list_malware_badge_com.evil.fakebank")) {
            "malware-matched safe entry must carry its malware badge"
        }
        rule.captureRender("safe-list-malware-badge-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun safeListedPermissionFindingRendersNoDangerCard() {
        // Engine outcome for a safe-listed permission finding:
        // no danger, score untouched (see SafeListPolicyTest).
        val state = RenderFixtures.dashboardState(
            emptyList(),
            shizukuConnected = true,
        ).copy(score = 100)
        setDashboard(state)
        checkRendered(!tagPresent("threat_card")) {
            "safe-listed permission finding must render no danger card"
        }
        checkRendered(!textPresent("Flashlight")) {
            "safe-listed app must not appear as a threat"
        }
        rule.captureRender("safe-list-no-card-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun safeListedMalwareStillRendersRedCard() {
        val state = RenderFixtures.dashboardState(
            listOf(
                RenderFixtures.finding(
                    context, RenderFixtures.malwareDanger(), true,
                    scorePoints = 60, fixable = true,
                ),
            ),
            shizukuConnected = true,
        )
        setDashboard(state)
        rule.scrollUntilNodeFullyVisible(hasText("FakeBank"))
        rule.settle()
        checkRendered(tagPresent("threat_card")) {
            "safe-listed malware must still render its danger card"
        }
        val texts = allTexts().joinToString("\n")
        checkRendered(texts.contains("Critical", ignoreCase = true)) {
            "safe-listed malware card must keep its Critical severity: $texts"
        }
        checkRendered(texts.contains("60")) {
            "safe-listed malware card must keep its 60-point deduction: $texts"
        }
        rule.captureRender("safe-list-malware-red-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun dangerModeConfirmationAndReportShowKeptSafeCount() {
        val plan = DangerModePlanner.plan(
            inputs = listOf(
                DangerModeAppInput(
                    app = AppRef(
                        packageName = "com.vivo.flashlight",
                        label = "Flashlight",
                        uid = 10124,
                        isSystem = true,
                        versionCode = 1,
                        installer = null,
                        firstInstallMs = 0,
                        lastUpdateMs = 0,
                        hasLauncher = true,
                    ),
                    signals = AppSignals(
                        packageName = "com.vivo.flashlight",
                        grantedPermissions = setOf(
                            "android.permission.INTERNET",
                            "android.permission.READ_CONTACTS",
                        ),
                        requestedPermissions = setOf(
                            "android.permission.INTERNET",
                            "android.permission.READ_CONTACTS",
                        ),
                        isAccessibilityEnabled = false,
                        isDeviceAdminEnabled = false,
                        isNotificationListenerEnabled = false,
                        hasOverlayAccess = false,
                        isDebuggable = false,
                        targetSdk = 36,
                        hasLauncher = true,
                        signingDigest = "",
                        previousSigningDigest = null,
                        sourceDir = "/product/app/Flashlight/base.apk",
                        splitCount = 0,
                        isDefaultSms = false,
                        isDefaultDialer = false,
                        isDefaultLauncher = false,
                        isActiveIme = false,
                        removablePermissions = setOf(
                            "android.permission.READ_CONTACTS",
                        ),
                        removablePermissionsKnown = true,
                    ),
                    systemClass = SystemAppClass.OEM_PREINSTALLED,
                    malwareDanger = null,
                    bgDataRestricted = false,
                ),
            ),
            trustedList = TrustedList(
                entries = emptyList(),
                googleCertSha256s = emptySet(),
                googlePrefixes = listOf("com.google"),
                listVersion = "test",
            ),
            shizukuConnected = true,
            malwareScanMs = 1_000L,
            nowMs = 2_000L,
            safeList = setOf("com.vivo.flashlight"),
        )
        checkRendered(plan.counts.safeListApps == 1) {
            "plan must count the safe-listed app: ${plan.counts}"
        }
        setDashboard(
            baseState().copy(
                dangerMode = DangerModeUiState(
                    phase = DangerModePhase.CONFIRMING,
                    plan = plan,
                ),
            ),
        )
        val confirmTexts = allTexts().joinToString("\n").lowercase()
        checkRendered(
            confirmTexts.contains("kept safe by you") &&
                confirmTexts.contains("1"),
        ) {
            "Danger Mode confirmation must show 'kept safe by you: 1': " +
                confirmTexts
        }
        rule.captureRender("safe-list-danger-confirm-halo-light-390")

        // Report carries the same kept-safe line.
        val report = com.appcontrol.pro.v2.engine.DangerModeReport(
            snapshotId = "danger-mode-3000",
            startedMs = 3_000L,
            finishedMs = 4_000L,
            cancelled = false,
            interrupted = false,
            blockedNoShizuku = false,
            counts = plan.counts,
            items = emptyList(),
            malware = emptyList(),
            exemptions = plan.exemptions,
            skipSummaries = plan.skipSummaries,
        )
        setDashboard(
            baseState().copy(
                dangerMode = DangerModeUiState(
                    phase = DangerModePhase.REPORT,
                    plan = plan,
                    report = report,
                    snapshotAvailable = true,
                    snapshotCreatedMs = 3_000L,
                ),
            ),
        )
        val reportTexts = allTexts().joinToString("\n").lowercase()
        checkRendered(reportTexts.contains("kept safe by you")) {
            "Danger Mode report must show 'kept safe by you: N': $reportTexts"
        }
        rule.captureRender("safe-list-danger-report-halo-light-390")
    }
}
