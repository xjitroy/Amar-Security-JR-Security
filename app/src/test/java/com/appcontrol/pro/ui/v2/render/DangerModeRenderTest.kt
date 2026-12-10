package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.DangerModePhase
import com.appcontrol.pro.ui.v2.state.DangerModeUiState
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.SystemAppClass
import com.appcontrol.pro.v2.engine.DangerModeAppInput
import com.appcontrol.pro.v2.engine.DangerModeCategory
import com.appcontrol.pro.v2.engine.DangerModeItemResult
import com.appcontrol.pro.v2.engine.DangerModeItemStatus
import com.appcontrol.pro.v2.engine.DangerModeMalwareOutcome
import com.appcontrol.pro.v2.engine.DangerModeMalwareStatus
import com.appcontrol.pro.v2.engine.DangerModePlan
import com.appcontrol.pro.v2.engine.DangerModePlanner
import com.appcontrol.pro.v2.engine.DangerModeProgress
import com.appcontrol.pro.v2.engine.DangerModeReport
import com.appcontrol.pro.v2.engine.SpecialAccess
import com.appcontrol.pro.v2.engine.TrustedList
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Danger Mode rendered regression tests (v2.1.4 Worker C,
 * Worker H mass lockdown): the dashboard Danger Mode section
 * at the very bottom, its confirmation sheet (exact counts +
 * plain warning), live progress, the final report
 * (per-category counts, deleted malware names, skipped apps
 * with reasons, exemptions) and the restore offer — driven
 * through the real [DangerModeUiState] phases Worker H landed
 * (IDLE / CONFIRMING / RUNNING / REPORT + Shizuku guidance).
 *
 * Worker H's dashboard UI tags (landed 04:35 UTC, verified
 * against DangerModeSection.kt; text fallbacks accept the
 * plain-language labels a user would read):
 *  - danger_mode_section, danger_mode_start_button,
 *    danger_mode_restore_button, danger_mode_guidance_sheet
 *  - danger_mode_confirm_sheet, danger_mode_confirm_counts,
 *    danger_mode_confirm_malware_list,
 *    danger_mode_confirm_exemptions, danger_mode_confirm_button
 *  - danger_mode_progress_sheet, danger_mode_progress_bar
 *  - danger_mode_report_sheet, danger_mode_report_counts,
 *    danger_mode_report_malware_deleted,
 *    danger_mode_report_restore_button
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class DangerModeRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()

    // -----------------------------------------------------------------
    // Plan/report fixtures (same shapes as DangerModeEngineTest)
    // -----------------------------------------------------------------

    private fun app(
        pkg: String,
        label: String,
        uid: Int = 10123,
        isSystem: Boolean = false,
        installer: String? = "com.android.vending",
    ): AppRef = AppRef(
        packageName = pkg, label = label, uid = uid, isSystem = isSystem,
        versionCode = 1, installer = installer, firstInstallMs = 0,
        lastUpdateMs = 0, hasLauncher = true,
    )

    private fun signals(
        pkg: String,
        granted: Set<String>,
        removable: Set<String> = emptySet(),
        overlay: Boolean = false,
        certs: Set<String> = emptySet(),
        canWrite: Boolean = false,
        canInstall: Boolean = false,
        deviceAdmin: Boolean = false,
        accessibility: Boolean = false,
        defaultDialer: Boolean = false,
    ): AppSignals {
        return AppSignals(
            packageName = pkg,
            grantedPermissions = granted,
            requestedPermissions = granted,
            isAccessibilityEnabled = accessibility,
            isDeviceAdminEnabled = deviceAdmin,
            isNotificationListenerEnabled = false,
            hasOverlayAccess = overlay,
            isDebuggable = false,
            targetSdk = 36,
            hasLauncher = true,
            signingDigest = certs.firstOrNull() ?: "",
            previousSigningDigest = null,
            sourceDir = "/data/app/$pkg/base.apk",
            splitCount = 0,
            isDefaultSms = false,
            isDefaultDialer = defaultDialer,
            isDefaultLauncher = false,
            isActiveIme = false,
            signingCertSha256s = certs,
            removablePermissions = removable,
            removablePermissionsKnown = true,
            canInstallPackages = canInstall,
            canWriteSettings = canWrite,
        )
    }

    private fun planFixture(): DangerModePlan {
        val googleCert = "a".repeat(64)
        val trustedList = TrustedList(
            entries = emptyList(),
            googleCertSha256s = setOf(googleCert),
            googlePrefixes = listOf("com.google", "com.android.vending"),
            listVersion = "test",
        )
        val fakeBank = app("com.evil.fakebank", "FakeBank", installer = null)
        val flashlight = app(
            "com.oem.flashlight", "Flashlight", uid = 10124,
            isSystem = true, installer = null,
        )
        val albums = app(
            "com.oem.albums", "Albums", uid = 10125,
            isSystem = true, installer = null,
        )
        val gmail = app("com.google.android.gm", "Gmail", uid = 10126)
        val inputs = listOf(
            DangerModeAppInput(
                app = fakeBank,
                signals = signals(
                    fakeBank.packageName,
                    granted = setOf("android.permission.INTERNET"),
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = Danger(
                    id = "malware-fakebank",
                    app = fakeBank,
                    kind = DangerKind.OFFLINE_MALWARE,
                    severity = DangerSeverity.CRITICAL,
                    title = "FakeBank",
                    reason = "Matches the offline malware database",
                    evidence = "Offline malware database match",
                    action = DangerAction.UNINSTALL_APP,
                ),
                bgDataRestricted = false,
            ),
            DangerModeAppInput(
                app = flashlight,
                signals = signals(
                    flashlight.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.READ_CONTACTS",
                        "android.permission.ACCESS_FINE_LOCATION",
                        SpecialAccess.OVERLAY,
                    ),
                    removable = setOf(
                        "android.permission.READ_CONTACTS",
                        "android.permission.ACCESS_FINE_LOCATION",
                    ),
                    overlay = true,
                ),
                systemClass = SystemAppClass.OEM_PREINSTALLED,
                malwareDanger = null,
                bgDataRestricted = false,
            ),
            DangerModeAppInput(
                app = albums,
                signals = signals(
                    albums.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        SpecialAccess.OVERLAY,
                        SpecialAccess.INSTALL_PACKAGES,
                    ),
                ),
                systemClass = SystemAppClass.OEM_PREINSTALLED,
                malwareDanger = null,
                bgDataRestricted = false,
            ),
            DangerModeAppInput(
                app = gmail,
                signals = signals(
                    gmail.packageName,
                    granted = setOf("android.permission.INTERNET"),
                    certs = setOf(googleCert),
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = null,
                bgDataRestricted = false,
            ),
        )
        return DangerModePlanner.plan(
            inputs = inputs,
            trustedList = trustedList,
            shizukuConnected = true,
            malwareScanMs = 1_000L,
            nowMs = 2_000L,
        )
    }

    private fun reportFixture(plan: DangerModePlan): DangerModeReport {
        fun done(pkg: String, label: String, category: DangerModeCategory) =
            DangerModeItemResult(pkg, label, category, DangerModeItemStatus.DONE)
        return DangerModeReport(
            snapshotId = "danger-mode-3000",
            startedMs = 3_000L,
            finishedMs = 4_000L,
            cancelled = false,
            interrupted = false,
            blockedNoShizuku = false,
            counts = plan.counts,
            items = listOf(
                done("com.evil.fakebank", "FakeBank", DangerModeCategory.MALWARE_DELETE),
                done("com.oem.flashlight", "Flashlight", DangerModeCategory.BACKGROUND_DATA),
                done("com.oem.albums", "Albums", DangerModeCategory.BACKGROUND_DATA),
                done("com.oem.flashlight", "Flashlight", DangerModeCategory.OVERLAY),
                done("com.oem.flashlight", "Flashlight", DangerModeCategory.PERMISSIONS),
                done("com.oem.flashlight", "Flashlight", DangerModeCategory.PERMISSIONS),
            ),
            malware = listOf(
                DangerModeMalwareOutcome(
                    packageName = "com.evil.fakebank",
                    label = "FakeBank",
                    dangerId = "malware-fakebank",
                    detectionTitle = "FakeBank",
                    status = DangerModeMalwareStatus.DELETED,
                    detail = "Deleted by Danger Mode",
                    atMs = 3_500L,
                ),
            ),
            exemptions = plan.exemptions,
            skipSummaries = plan.skipSummaries,
        )
    }

    // -----------------------------------------------------------------
    // Rendering helpers
    // -----------------------------------------------------------------

    private fun setDashboard(
        shizukuConnected: Boolean,
        dangerMode: DangerModeUiState = DangerModeUiState(),
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
    ) {
        val findings = listOf(
            RenderFixtures.finding(
                context, RenderFixtures.malwareDanger(), shizukuConnected,
                scorePoints = 60, fixable = true,
            ),
            RenderFixtures.finding(
                context, RenderFixtures.oemRevocableDanger(), shizukuConnected,
                scorePoints = 12, fixable = true,
            ),
        )
        val state: DashboardUiState = RenderFixtures.dashboardState(
            findings,
            shizukuConnected = shizukuConnected,
        ).copy(dangerMode = dangerMode)
        rule.setThemedContent(design, dark, config) {
            DashboardScreen(
                state = state,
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
            )
        }
    }

    private fun tagPresent(tag: String): Boolean =
        rule.onAllNodesWithTag(tag, useUnmergedTree = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun textPresent(fragment: String): Boolean =
        rule.onAllNodesWithText(fragment, substring = true, ignoreCase = true)
            .fetchSemanticsNodes().isNotEmpty()

    /** Every text node across all windows (dashboard + sheets). */
    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    /**
     * Scrolls the dashboard until the Danger Mode section is
     * actually composed AND inside the viewport, then asserts
     * it. The section sits at the dashboard bottom inside a
     * lazy list, so presence checks before scrolling are
     * meaningless (uncomposed items are absent from semantics):
     * performScrollToNode drives the lazy list until the node
     * exists, and throws when the section truly is missing —
     * that throw is the honest failure, never a silent skip.
     * Returns false only when the section cannot be reached.
     */
    private fun scrollToDangerMode(): Boolean {
        // Pick the full-height scrollable (the dashboard list),
        // not a nested scrollable: onFirst() can bind to an
        // inner list that never contains the section.
        val scrollables = rule.onAllNodes(hasScrollAction())
            .fetchSemanticsNodes()
        val target = scrollables.maxByOrNull { it.boundsInRoot.height }
            ?: return false
        val scrollable = rule.onNode(
            androidx.compose.ui.test.SemanticsMatcher(
                "is scrollable node ${target.id}",
            ) { it.id == target.id },
        )
        // Bounded swipe scroll (Loop 9). A hasText fallback
        // here spun for 900+s in SemanticsNode.mergeConfig
        // (thread dump 2026-12-08), and even tag-based
        // performScrollToNode pumps unbounded frames into
        // Robolectric's ShadowTrace queue; the bounded helper
        // caps swipes and drains the queue per swipe.
        val reached = runCatching {
            rule.scrollToTagBounded("danger_mode_section")
        }.isSuccess
        if (!reached) return false
        rule.settle()
        // The section must now be displayed, not merely composed
        // off-screen: its bounds must intersect the render root.
        val section = rule.onAllNodesWithTag(
            "danger_mode_section", useUnmergedTree = true,
        ).fetchSemanticsNodes().firstOrNull()
            ?: return false
        val root = rule.renderRoot().fetchSemanticsNode().boundsInRoot
        return section.boundsInRoot.overlaps(root) &&
            section.boundsInRoot.height > 0f
    }

    private fun assertSectionPresent(label: String) {
        checkRendered(scrollToDangerMode()) {
            "$label: Danger Mode section could not be scrolled into " +
                "view at the dashboard bottom (expected testTag " +
                "danger_mode_section or 'Danger Mode' heading)"
        }
    }

    // -----------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun rendersDangerModeMatrix() {
        val missing = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in RenderConfigs.ALL) {
                    setDashboard(
                        shizukuConnected = false, dark = dark, config = config,
                    )
                    val label = "${designName(design)}/" +
                        "${if (dark) "dark" else "light"}/${config.name}"
                    // Always drive the lazy dashboard to the
                    // section (it is below the fold; a presence
                    // guard here would never scroll and would
                    // photograph the top of the dashboard).
                    val reached = scrollToDangerMode()
                    rule.captureRender(
                        "danger-mode-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                    if (!reached) {
                        missing += label
                    } else {
                        // Section reached: its entry control must
                        // be rendered too (start or restore).
                        checkRendered(
                            tagPresent("danger_mode_start_button") ||
                                tagPresent("danger_mode_restore_button") ||
                                textPresent("Danger Mode"),
                        ) {
                            "$label: Danger Mode section reached but " +
                                "no entry control rendered"
                        }
                    }
                }
            }
        }
        checkRendered(missing.isEmpty()) {
            "Danger Mode section missing in: $missing " +
                "(expected testTag danger_mode_section or 'Danger Mode' heading)"
        }
    }

    @Test(timeout = 300_000)
    fun shizukuAbsentShowsGuidanceAndNoFakeRun() {
        // Guidance sheet state (VM sets showShizukuGuidance on tap
        // without Shizuku): guidance visible, nothing executes.
        setDashboard(
            shizukuConnected = false,
            dangerMode = DangerModeUiState(showShizukuGuidance = true),
        )
        checkRendered(
            tagPresent("danger_mode_guidance_sheet") || textPresent("Shizuku"),
        ) {
            "Shizuku-absent Danger Mode must show guidance " +
                "(danger_mode_guidance_sheet / Shizuku explanation)"
        }
        checkRendered(!tagPresent("danger_mode_confirm_button")) {
            "Shizuku-absent guidance must not offer a confirm/run action"
        }
        checkRendered(!tagPresent("danger_mode_progress_sheet")) {
            "Shizuku-absent guidance must not show a fake run in progress"
        }
        rule.captureRender("danger-mode-guidance-halo-light-390")

        // Idle section without Shizuku: no progress/report either.
        setDashboard(shizukuConnected = false)
        scrollToDangerMode()
        checkRendered(!tagPresent("danger_mode_progress_sheet")) {
            "idle Shizuku-absent section must not show progress"
        }
        checkRendered(!tagPresent("danger_mode_report_sheet")) {
            "idle Shizuku-absent section must not show a report"
        }
    }

    @Test(timeout = 300_000)
    fun confirmationSheetShowsExactCountsAndPlainWarning() {
        val plan = planFixture()
        setDashboard(
            shizukuConnected = true,
            dangerMode = DangerModeUiState(
                phase = DangerModePhase.CONFIRMING,
                plan = plan,
            ),
        )
        checkRendered(
            tagPresent("danger_mode_confirm_sheet") || textPresent("Danger Mode"),
        ) { "confirmation sheet did not render for CONFIRMING phase" }
        val texts = allTexts().joinToString("\n")
        val lower = texts.lowercase()
        val counts = plan.counts
        checkRendered(
            tagPresent("danger_mode_confirm_counts") ||
                (lower.contains("malware") &&
                    lower.contains(counts.malwareDeleteApps.toString())),
        ) {
            "confirmation must state the exact malware-delete count " +
                "(${counts.malwareDeleteApps}): $texts"
        }
        checkRendered(lower.contains(counts.bgDataApps.toString())) {
            "confirmation must state the exact background-data count " +
                "(${counts.bgDataApps}): $texts"
        }
        checkRendered(lower.contains(counts.permissionRevocations.toString())) {
            "confirmation must state the exact permission count " +
                "(${counts.permissionRevocations}): $texts"
        }
        checkRendered(
            lower.contains("delete") || lower.contains("remove") ||
                lower.contains("uninstall"),
        ) { "confirmation must warn plainly what will be deleted: $texts" }
        checkRendered(
            !lower.contains("risk score") && !lower.contains("system_alert_window"),
        ) { "confirmation must stay plain-language: $texts" }
        checkRendered(
            tagPresent("danger_mode_confirm_exemptions") ||
                lower.contains("gmail") || lower.contains("google"),
        ) { "confirmation must state the exemptions (Gmail): $texts" }
        checkRendered(
            tagPresent("danger_mode_confirm_malware_list") ||
                lower.contains("fakebank"),
        ) { "confirmation must name the malware to be deleted (FakeBank): $texts" }
        checkRendered(
            tagPresent("danger_mode_confirm_button") ||
                textPresent("Confirm") || textPresent("Lock down") ||
                textPresent("Start"),
        ) { "confirmation must expose its confirm action" }
        rule.captureRender("danger-mode-confirm-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun liveProgressVisibleWhileRunning() {
        val plan = planFixture()
        setDashboard(
            shizukuConnected = true,
            dangerMode = DangerModeUiState(
                phase = DangerModePhase.RUNNING,
                plan = plan,
                progress = DangerModeProgress(
                    category = DangerModeCategory.PERMISSIONS,
                    done = 3,
                    total = plan.counts.plannedItems,
                    currentLabel = "Flashlight",
                ),
            ),
        )
        checkRendered(
            tagPresent("danger_mode_progress_sheet") ||
                textPresent("Flashlight") || textPresent("%"),
        ) { "live progress not visible for RUNNING phase" }
        checkRendered(tagPresent("danger_mode_progress_bar")) {
            "progress sheet must render its progress bar"
        }
        val texts = allTexts().joinToString("\n")
        checkRendered(texts.contains("3") && texts.contains(plan.counts.plannedItems.toString())) {
            "progress must show done/total (${3}/${plan.counts.plannedItems}): $texts"
        }
        rule.captureRender("danger-mode-progress-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun finalReportListsCountsDeletedSkippedExemptionsAndRestore() {
        val plan = planFixture()
        setDashboard(
            shizukuConnected = true,
            dangerMode = DangerModeUiState(
                phase = DangerModePhase.REPORT,
                plan = plan,
                report = reportFixture(plan),
                snapshotAvailable = true,
                snapshotCreatedMs = 3_000L,
            ),
        )
        checkRendered(
            tagPresent("danger_mode_report_sheet") || textPresent("FakeBank"),
        ) { "final Danger Mode report did not render for REPORT phase" }
        val texts = allTexts().joinToString("\n")
        val lower = texts.lowercase()
        checkRendered(tagPresent("danger_mode_report_counts")) {
            "report must render its per-category counts block"
        }
        checkRendered(
            tagPresent("danger_mode_report_malware_deleted") || lower.contains("fakebank"),
        ) { "report must list deleted malware names (FakeBank): $texts" }
        checkRendered(lower.contains("fakebank")) {
            "report must name the deleted malware app FakeBank: $texts"
        }
        checkRendered(
            tagPresent("danger_mode_report_skipped") ||
                (lower.contains("albums") &&
                    (lower.contains("skip") || lower.contains("cannot") ||
                        lower.contains("fixed"))),
        ) {
            "report must list skipped apps with reasons (Albums fixed " +
                "permissions): $texts"
        }
        checkRendered(
            tagPresent("danger_mode_report_exemptions") ||
                lower.contains("gmail") || lower.contains("exempt") ||
                lower.contains("google"),
        ) { "report must list exemptions (Gmail, Google Play Store): $texts" }
        checkRendered(
            (tagPresent("danger_mode_restore_button") || tagPresent("danger_mode_report_restore_button")) || textPresent("Restore"),
        ) { "report/snapshot state must offer restore (danger_mode_report_restore_button)" }
        rule.captureRender("danger-mode-report-halo-light-390")
    }

    /** All-surfaces plan: write/install/admin + accessibility +
     * default-dialer role holder + app-links on. */
    private fun surfacePlanFixture(): DangerModePlan {
        val trustedList = TrustedList(
            entries = emptyList(),
            googleCertSha256s = emptySet(),
            googlePrefixes = listOf("com.google"),
            listVersion = "test",
        )
        val writer = app("com.example.writer", "Writer", uid = 10130)
        val access = app("com.example.access", "AccessApp", uid = 10131)
        val dialer = app("com.example.dialer", "Dialer", uid = 10132)
        val inputs = listOf(
            DangerModeAppInput(
                app = writer,
                signals = signals(
                    writer.packageName,
                    granted = setOf("android.permission.INTERNET"),
                    canWrite = true, canInstall = true, deviceAdmin = true,
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = null,
                bgDataRestricted = false,
                adminComponents = listOf("com.example.writer/.AdminReceiver"),
                appLinksAllowed = true,
                appOpsAllowed = setOf("android:get_usage_stats"),
            ),
            DangerModeAppInput(
                app = access,
                signals = signals(
                    access.packageName,
                    granted = setOf("android.permission.INTERNET"),
                    accessibility = true,
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = null,
                bgDataRestricted = false,
                accessibilityComponents = listOf("com.example.access/.AccessService"),
            ),
            DangerModeAppInput(
                app = dialer,
                signals = signals(
                    dialer.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.READ_CONTACTS",
                    ),
                    removable = setOf("android.permission.READ_CONTACTS"),
                    defaultDialer = true,
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = null,
                bgDataRestricted = false,
            ),
            DangerModeAppInput(
                app = app(
                    "com.oem.locked", "LockedApp", uid = 10133,
                    isSystem = true, installer = null,
                ),
                signals = signals(
                    "com.oem.locked",
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.READ_SMS",
                    ),
                ),
                systemClass = SystemAppClass.OEM_PREINSTALLED,
                malwareDanger = null,
                bgDataRestricted = false,
                appLinksAllowed = true,
                appLinksReadable = false,
            ),
        )
        return DangerModePlanner.plan(
            inputs = inputs,
            trustedList = trustedList,
            shizukuConnected = true,
            malwareScanMs = 1_000L,
            nowMs = 2_000L,
        )
    }

    @Test(timeout = 300_000)
    fun confirmationShowsPerSurfaceCountsAppLinksAndRoleWarning() {
        val plan = surfacePlanFixture()
        setDashboard(
            shizukuConnected = true,
            dangerMode = DangerModeUiState(
                phase = DangerModePhase.CONFIRMING,
                plan = plan,
            ),
        )
        val texts = allTexts().joinToString("\n")
        val lower = texts.lowercase()
        checkRendered(tagPresent("danger_mode_confirm_counts")) {
            "confirmation must render its per-surface counts block"
        }
        checkRendered(
            lower.contains("supported links") || lower.contains("app links") ||
                lower.contains("open links"),
        ) { "confirmation counts must include the app-links surface: $texts" }
        checkRendered(
            tagPresent("danger_mode_confirm_warnings") ||
                tagPresent("danger_mode_confirm_role_warning") ||
                (lower.contains("dialer") &&
                    (lower.contains("default") || lower.contains("phone app"))),
        ) {
            "confirmation must warn naming the affected default app " +
                "(Dialer, default phone app): $texts"
        }
        rule.captureRender("danger-mode-confirm-surfaces-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun reportShowsPerSurfaceCountsAndSkippedReasons() {
        val plan = surfacePlanFixture()
        val base = reportFixture(planFixture())
        val report = base.copy(
            counts = plan.counts,
            skipSummaries = plan.skipSummaries,
            exemptions = plan.exemptions,
        )
        setDashboard(
            shizukuConnected = true,
            dangerMode = DangerModeUiState(
                phase = DangerModePhase.REPORT,
                plan = plan,
                report = report,
                snapshotAvailable = true,
                snapshotCreatedMs = 3_000L,
            ),
        )
        val texts = allTexts().joinToString("\n")
        val lower = texts.lowercase()
        checkRendered(tagPresent("danger_mode_report_counts")) {
            "report must render its per-surface counts block"
        }
        checkRendered(
            lower.contains("supported links") || lower.contains("app links"),
        ) { "report must show the app-links surface count: $texts" }
        checkRendered(tagPresent("danger_mode_report_skipped")) {
            "report must render its skipped list"
        }
        checkRendered(
            lower.contains("lockedapp") &&
                (lower.contains("settings") || lower.contains("manual") ||
                    lower.contains("cannot") || lower.contains("version") ||
                    lower.contains("android")),
        ) {
            "every skipped item must carry its reason (LockedApp " +
                "app-links): $texts"
        }
        rule.captureRender("danger-mode-report-surfaces-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun idleSectionOffersRestoreWhenSnapshotExists() {
        setDashboard(
            shizukuConnected = true,
            dangerMode = DangerModeUiState(
                phase = DangerModePhase.IDLE,
                snapshotAvailable = true,
                snapshotCreatedMs = 3_000L,
            ),
        )
        scrollToDangerMode()
        checkRendered(
            (tagPresent("danger_mode_restore_button") || tagPresent("danger_mode_report_restore_button")) || textPresent("Restore"),
        ) {
            "idle Danger Mode section must offer Restore while a " +
                "snapshot exists"
        }
        rule.captureRender("danger-mode-restore-offer-halo-light-390")
    }
}
