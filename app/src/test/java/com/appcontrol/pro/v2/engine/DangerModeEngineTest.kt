package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.domain.SystemAppClass
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Danger Mode engine regression tests (v2.1.4 Worker C,
 * Worker H mass lockdown): the confirmation counts are exact
 * pre-computed plan counts; without Shizuku nothing executes
 * (no fake partial run); execution emits live progress and a
 * final report with per-category counts, deleted malware
 * names, skips with reasons and exemptions; Restore re-grants
 * from the snapshot and honestly lists deleted apps. Snapshot
 * and report codecs round-trip so the restore offer and the
 * report survive an app restart. (Robolectric runner: the
 * codecs use org.json.)
 */
@RunWith(RobolectricTestRunner::class)
class DangerModeEngineTest {

    private val googleCert = "a".repeat(64)

    private val trustedList = TrustedList(
        entries = emptyList(),
        googleCertSha256s = setOf(googleCert),
        googlePrefixes = listOf("com.google", "com.android.vending"),
        listVersion = "test",
    )

    private fun app(
        pkg: String,
        label: String,
        uid: Int = 10123,
        isSystem: Boolean = false,
        installer: String? = "com.android.vending",
    ): AppRef = AppRef(
        packageName = pkg,
        label = label,
        uid = uid,
        isSystem = isSystem,
        versionCode = 1,
        installer = installer,
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    private fun signals(
        pkg: String,
        granted: Set<String>,
        removable: Set<String> = emptySet(),
        overlay: Boolean = false,
        canInstall: Boolean = false,
        certs: Set<String> = emptySet(),
        canWrite: Boolean = false,
        deviceAdmin: Boolean = false,
        accessibility: Boolean = false,
        notificationListener: Boolean = false,
        defaultDialer: Boolean = false,
    ): AppSignals {
        return AppSignals(
            packageName = pkg,
            grantedPermissions = granted,
            requestedPermissions = granted,
            isAccessibilityEnabled = accessibility,
            isDeviceAdminEnabled = deviceAdmin,
            isNotificationListenerEnabled = notificationListener,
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

    private fun malware(pkg: String, label: String): Danger = Danger(
        id = "malware-$pkg",
        app = app(pkg, label),
        kind = DangerKind.OFFLINE_MALWARE,
        severity = DangerSeverity.CRITICAL,
        title = label,
        reason = "Matches the offline malware database",
        evidence = "Offline malware database match",
        action = DangerAction.UNINSTALL_APP,
    )

    private fun inputs(): List<DangerModeAppInput> {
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
        val self = app(DangerModePlanner.SELF_PACKAGE, "Amar Security", uid = 10127)
        return listOf(
            DangerModeAppInput(
                app = fakeBank,
                signals = signals(
                    fakeBank.packageName,
                    granted = setOf("android.permission.INTERNET", "android.permission.READ_SMS"),
                    removable = setOf("android.permission.READ_SMS"),
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = malware(fakeBank.packageName, "FakeBank"),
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
                        // Sensitive runtime permission granted but
                        // with no working revoke toggle (not in the
                        // removable set): a genuine fixed skip.
                        "android.permission.READ_SMS",
                        SpecialAccess.OVERLAY,
                        SpecialAccess.INSTALL_PACKAGES,
                    ),
                    overlay = false,
                    canInstall = false,
                ),
                systemClass = SystemAppClass.OEM_PREINSTALLED,
                malwareDanger = null,
                bgDataRestricted = false,
            ),
            DangerModeAppInput(
                app = gmail,
                signals = signals(
                    gmail.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.READ_CONTACTS",
                    ),
                    removable = setOf("android.permission.READ_CONTACTS"),
                    certs = setOf(googleCert),
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = null,
                bgDataRestricted = false,
            ),
            DangerModeAppInput(
                app = self,
                signals = signals(self.packageName, granted = setOf("android.permission.INTERNET")),
                systemClass = SystemAppClass.USER,
                malwareDanger = malware(self.packageName, "Amar Security"),
                bgDataRestricted = false,
            ),
        )
    }

    private fun plan(shizukuConnected: Boolean): DangerModePlan =
        DangerModePlanner.plan(
            inputs = inputs(),
            trustedList = trustedList,
            shizukuConnected = shizukuConnected,
            malwareScanMs = 1_000L,
            nowMs = 2_000L,
        )

    @Test
    fun confirmationCountsAreExact() {
        val plan = plan(shizukuConnected = true)
        val counts = plan.counts
        assertEquals(5, counts.totalApps)
        assertEquals(3, counts.affectedApps)
        assertEquals(2, counts.exemptApps)
        assertEquals(1, counts.malwareDeleteApps)
        assertEquals(0, counts.malwareContainApps)
        assertEquals(1, counts.malwareNoticeApps)
        assertEquals(2, counts.bgDataApps)
        assertEquals(1, counts.overlayApps)
        assertEquals(2, counts.permissionRevocations)
        assertEquals(1, counts.permissionApps)
        // Albums holds READ_SMS with no revoke toggle: exactly
        // one fixed-permission skip, carrying a NOT_CHANGEABLE
        // reason. INTERNET (install-time, not user-revocable by
        // design on any app) is deliberately not counted as a
        // skip — production semantics (DangerMode.kt fixedCount
        // comment); counting it would inflate the confirmation
        // number without an actionable meaning.
        assertEquals(1, counts.fixedPermissionsSkipped)
        assertTrue(
            plan.apps.first { it.app.label == "Albums" }.skips.any {
                it.category == DangerModeCategory.PERMISSIONS &&
                    it.reason == DangerModeSkipReason.NOT_CHANGEABLE
            },
        )
        assertEquals(6, counts.plannedItems)
        assertFalse(plan.blockedNoShizuku)

        val byLabel = plan.apps.associateBy { it.app.label }
        assertEquals(
            DangerModeMalwareAction.DELETE, byLabel.getValue("FakeBank").malwareAction,
        )
        assertEquals(
            listOf(
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS",
            ),
            byLabel.getValue("Flashlight").permissionsToRevoke,
        )
        assertTrue(byLabel.getValue("Flashlight").overlayOff)
        assertTrue(byLabel.getValue("Albums").bgDataOff)
        assertEquals(
            DangerModeExemption.GOOGLE_PLAY_STORE,
            byLabel.getValue("Gmail").exemption,
        )
        assertEquals(DangerModeExemption.SELF, byLabel.getValue("Amar Security").exemption)
        assertEquals(
            DangerModeMalwareAction.NOTICE_ONLY,
            byLabel.getValue("Amar Security").malwareAction,
        )

        assertEquals(
            setOf("Gmail", "Amar Security"),
            plan.exemptions.map { it.label }.toSet(),
        )
        val permissionSkips = plan.skipSummaries.single {
            it.category == DangerModeCategory.PERMISSIONS &&
                it.reason == DangerModeSkipReason.NOT_CHANGEABLE
        }
        // Only Albums has a genuinely fixed sensitive permission;
        // Flashlight's grants are all removable (INTERNET is not
        // counted — see fixedPermissionsSkipped note above).
        assertEquals(listOf("Albums"), permissionSkips.appLabels)
    }

    @Test
    fun shizukuAbsentBlocksPlanAndExecution() = runBlocking {
        val plan = plan(shizukuConnected = false)
        assertTrue(plan.blockedNoShizuku)
        assertEquals(
            "without Shizuku a user-app malware match cannot plan DELETE",
            0, plan.counts.malwareDeleteApps,
        )

        val ops = FakeOps(connected = false)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs(), nowMs = 3_000L)
        val report = DangerModeExecutor(ops).execute(plan, snapshot)
        assertTrue(report.blockedNoShizuku)
        assertTrue(report.items.isEmpty())
        assertTrue(report.malware.isEmpty())
        assertEquals("no device effect may run without Shizuku", 0, ops.effectCalls)
    }

    @Test
    fun executionReportsProgressCountsAndDeletedMalware() = runBlocking {
        val plan = plan(shizukuConnected = true)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs(), nowMs = 3_000L)
        val ops = FakeOps(connected = true)
        val progress = mutableListOf<DangerModeProgress>()
        val report = DangerModeExecutor(ops).execute(
            plan, snapshot, onProgress = { progress += it },
        )

        assertFalse(report.blockedNoShizuku)
        assertFalse(report.cancelled)
        assertTrue("live progress must be emitted", progress.isNotEmpty())
        assertTrue(progress.all { it.total == plan.counts.plannedItems })
        assertEquals(plan.counts.plannedItems, report.totalDone)
        assertEquals(0, report.totalFailed)
        assertEquals(1, report.doneCount(DangerModeCategory.MALWARE_DELETE))
        assertEquals(2, report.doneCount(DangerModeCategory.BACKGROUND_DATA))
        assertEquals(1, report.doneCount(DangerModeCategory.OVERLAY))
        assertEquals(2, report.doneCount(DangerModeCategory.PERMISSIONS))
        assertEquals(
            listOf("FakeBank"), report.deletedMalware.map { it.label },
        )
        assertEquals(
            setOf("Gmail", "Amar Security"),
            report.exemptions.map { it.label }.toSet(),
        )
        assertTrue(report.skipSummaries.isNotEmpty())
        assertFalse(report.isPartial)
    }

    @Test
    fun restoreRegrantsFromSnapshotAndListsDeletedApps() = runBlocking {
        val plan = plan(shizukuConnected = true)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs(), nowMs = 3_000L)
        val ops = FakeOps(connected = true)
        val executor = DangerModeExecutor(ops)
        executor.execute(plan, snapshot)
        val restore = executor.restore(snapshot)

        assertFalse(restore.blockedNoShizuku)
        assertEquals(listOf("FakeBank"), restore.deletedApps)
        assertEquals(2, restore.doneCount(DangerModeCategory.PERMISSIONS))
        assertEquals(1, restore.doneCount(DangerModeCategory.OVERLAY))
        assertEquals(2, restore.doneCount(DangerModeCategory.BACKGROUND_DATA))
        assertEquals(0, restore.totalFailed)
        assertTrue(restore.fullyRestored)
        assertEquals(
            setOf(
                "android.permission.READ_CONTACTS",
                "android.permission.ACCESS_FINE_LOCATION",
            ),
            ops.granted["com.oem.flashlight"],
        )
    }

    /** All-surfaces fixture: write/install/admin, accessibility
     * binding, a default-dialer role holder, app-links on, and an
     * OEM app with a fixed permission + locked app-links. */
    private fun surfaceInputs(): List<DangerModeAppInput> {
        val writer = app("com.example.writer", "Writer", uid = 10130)
        val access = app("com.example.access", "AccessApp", uid = 10131)
        val dialer = app("com.example.dialer", "Dialer", uid = 10132)
        val locked = app(
            "com.oem.locked", "LockedApp", uid = 10133,
            isSystem = true, installer = null,
        )
        return listOf(
            DangerModeAppInput(
                app = writer,
                signals = signals(
                    writer.packageName,
                    granted = setOf("android.permission.INTERNET"),
                    canWrite = true,
                    canInstall = true,
                    deviceAdmin = true,
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = null,
                bgDataRestricted = false,
                adminComponents = listOf("com.example.writer/.AdminReceiver"),
                appLinksAllowed = true,
                appOpsAllowed = setOf(
                    "android:get_usage_stats",
                    "android:schedule_exact_alarm",
                ),
            ),
            DangerModeAppInput(
                app = access,
                signals = signals(
                    access.packageName,
                    granted = setOf("android.permission.INTERNET"),
                    accessibility = true,
                    notificationListener = true,
                ),
                systemClass = SystemAppClass.USER,
                malwareDanger = null,
                bgDataRestricted = false,
                accessibilityComponents = listOf("com.example.access/.AccessService"),
                notificationListenerComponents = listOf(
                    "com.example.access/.ListenerService",
                ),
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
                app = locked,
                signals = signals(
                    locked.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.READ_SMS",
                    ),
                ),
                systemClass = SystemAppClass.OEM_PREINSTALLED,
                malwareDanger = null,
                bgDataRestricted = false,
                appLinksAllowed = true,
                // Link state unreadable on this device: skipped
                // with a reason, never faked as switched off.
                appLinksReadable = false,
            ),
        )
    }

    private fun surfacePlan(): DangerModePlan = DangerModePlanner.plan(
        inputs = surfaceInputs(),
        trustedList = trustedList,
        shizukuConnected = true,
        malwareScanMs = 1_000L,
        nowMs = 2_000L,
    )

    @Test
    fun perSurfaceCountsAreExact() {
        val plan = surfacePlan()
        val counts = plan.counts
        assertEquals(1, counts.writeSettingsApps)
        assertEquals(1, counts.installPackagesApps)
        assertEquals(1, counts.deviceAdminApps)
        assertEquals(4, counts.bgDataApps)
        assertEquals(1, counts.permissionRevocations)
        assertEquals(1, counts.appLinksApps)
        assertEquals(1, counts.usageAccessApps)
        assertEquals(1, counts.exactAlarmApps)
        assertEquals(1, counts.accessibilityApps)
        assertEquals(1, counts.notificationListenerApps)
        assertEquals(1, plan.plannedFor(DangerModeCategory.APP_LINKS))
        // LockedApp: unreadable link state is skipped with a
        // reason — never silently ignored or faked.
        val lockedPlan = plan.apps.first { it.app.label == "LockedApp" }
        assertTrue(!lockedPlan.appLinksOff)
        assertTrue(
            lockedPlan.skips.any {
                it.category == DangerModeCategory.APP_LINKS &&
                    it.reason == DangerModeSkipReason.VERSION_UNSUPPORTED
            },
        )
        val byLabel = plan.apps.associateBy { it.app.label }
        assertTrue(byLabel.getValue("Writer").writeSettingsOff)
        assertTrue(byLabel.getValue("Writer").installPackagesOff)
        assertTrue(byLabel.getValue("Writer").appLinksOff)
        assertEquals(
            listOf("com.example.writer/.AdminReceiver"),
            byLabel.getValue("Writer").adminComponentsToRemove,
        )
        assertEquals(
            setOf(
                DangerModeCategory.USAGE_ACCESS,
                DangerModeCategory.EXACT_ALARM,
            ),
            byLabel.getValue("Writer").appOpsOff.map { it.category }.toSet(),
        )
        val accessPlan = byLabel.getValue("AccessApp")
        assertEquals(
            listOf("com.example.access/.AccessService"),
            accessPlan.accessibilityComponentsToDisable,
        )
        assertEquals(
            listOf("com.example.access/.ListenerService"),
            accessPlan.notificationListenerComponentsToDisable,
        )
    }

    @Test
    fun roleHolderWarningNamesAffectedDefaultApps() {
        val plan = surfacePlan()
        assertTrue(
            "confirmation must warn naming the affected default dialer: " +
                "${plan.warnings}",
            plan.warnings.any {
                it.label == "Dialer" &&
                    it.kind == DangerModeWarningKind.DEFAULT_DIALER
            },
        )
        assertTrue(
            "confirmation must warn naming the accessibility service: " +
                "${plan.warnings}",
            plan.warnings.any {
                it.label == "AccessApp" &&
                    it.kind == DangerModeWarningKind.ACCESSIBILITY_SERVICE
            },
        )
    }

    @Test
    fun everySkipCarriesAReason() = runBlocking {
        val plan = surfacePlan()
        val allSkips = plan.apps.flatMap { it.skips }
        assertTrue("fixture must produce skips", allSkips.isNotEmpty())
        // Reasons are enum-typed; the honest-list contract is that
        // summaries account for every skip, grouped by reason.
        assertEquals(
            allSkips.size,
            plan.skipSummaries.sumOf { it.appCount },
        )
        assertTrue(
            plan.skipSummaries.all { it.appLabels.isNotEmpty() },
        )
        val snapshot = DangerModeSnapshotBuilder.build(plan, surfaceInputs(), 3_000L)
        val report = DangerModeExecutor(FakeOps(connected = true)).execute(plan, snapshot)
        assertTrue(
            "every SKIPPED report item must carry its reason",
            report.items
                .filter { it.status == DangerModeItemStatus.SKIPPED }
                .all { it.skipReason != null },
        )
        assertEquals(plan.skipSummaries, report.skipSummaries)
    }

    @Test
    fun snapshotRestoreCoversSpecialAccessAppOpsAndBindings() = runBlocking {
        val plan = surfacePlan()
        val snapshot = DangerModeSnapshotBuilder.build(plan, surfaceInputs(), 3_000L)
        val writerEntry = snapshot.entryFor("com.example.writer")!!
        assertTrue(writerEntry.writeSettingsAllowed)
        assertTrue(writerEntry.installPackagesAllowed)
        assertEquals(
            listOf("com.example.writer/.AdminReceiver"),
            writerEntry.adminComponents,
        )
        assertEquals(true, writerEntry.appLinksAllowed)
        assertTrue(
            writerEntry.appOpsAllowed.contains("android:get_usage_stats"),
        )
        val accessEntry = snapshot.entryFor("com.example.access")!!
        assertEquals(
            listOf("com.example.access/.AccessService"),
            accessEntry.accessibilityComponents,
        )
        assertEquals(
            listOf("com.example.access/.ListenerService"),
            accessEntry.notificationListenerComponents,
        )
        // Codec round-trip preserves every surface field.
        assertEquals(
            snapshot,
            DangerModeSnapshotCodec.decode(DangerModeSnapshotCodec.encode(snapshot)),
        )

        val ops = FakeOps(connected = true)
        val executor = DangerModeExecutor(ops)
        val report = executor.execute(plan, snapshot)
        assertEquals(1, report.doneCount(DangerModeCategory.WRITE_SETTINGS))
        assertEquals(1, report.doneCount(DangerModeCategory.INSTALL_PACKAGES))
        assertEquals(1, report.doneCount(DangerModeCategory.DEVICE_ADMIN))
        assertEquals(
            "report shows Open supported links off: 1",
            1, report.doneCount(DangerModeCategory.APP_LINKS),
        )
        assertEquals(1, report.doneCount(DangerModeCategory.USAGE_ACCESS))
        assertEquals(1, report.doneCount(DangerModeCategory.ACCESSIBILITY))
        assertEquals(false, ops.appLinksState["com.example.writer"])
        assertEquals(false, ops.accessibilityState["com.example.access"])

        val restore = executor.restore(snapshot)
        assertEquals(1, restore.doneCount(DangerModeCategory.WRITE_SETTINGS))
        assertEquals(1, restore.doneCount(DangerModeCategory.INSTALL_PACKAGES))
        assertEquals(
            "restore must re-enable app-links for every app turned off",
            1, restore.doneCount(DangerModeCategory.APP_LINKS),
        )
        assertEquals(1, restore.doneCount(DangerModeCategory.USAGE_ACCESS))
        assertEquals(1, restore.doneCount(DangerModeCategory.ACCESSIBILITY))
        assertEquals(true, ops.appLinksState["com.example.writer"])
        assertEquals(true, ops.accessibilityState["com.example.access"])
        assertTrue(
            "device-admin restore must surface as an honest manual step",
            restore.manualSteps.any {
                it.packageName == "com.example.writer" &&
                    it.reason == DangerModeSkipReason.MANUAL_REACTIVATION_REQUIRED
            },
        )
        assertTrue(
            "special-access restore must re-enable via the gateway",
            ops.specialAccessGrants.contains(
                "com.example.writer" to DangerModePlanner.WRITE_SETTINGS_PERMISSION,
            ),
        )
    }

    @Test
    fun safeListedAppIsFullyExemptFromDangerMode() {
        val plan = DangerModePlanner.plan(
            inputs = inputs(),
            trustedList = trustedList,
            shizukuConnected = true,
            malwareScanMs = 1_000L,
            nowMs = 2_000L,
            safeList = setOf("com.oem.flashlight"),
        )
        val flashlight = plan.apps.first { it.app.label == "Flashlight" }
        assertEquals(DangerModeExemption.USER_SAFE_LIST, flashlight.exemption)
        assertEquals(0, flashlight.plannedItems)
        assertTrue(flashlight.permissionsToRevoke.isEmpty())
        assertFalse(flashlight.bgDataOff)
        assertEquals(1, plan.counts.safeListApps)
        assertEquals(
            listOf("Flashlight"),
            plan.safeListExemptions.map { it.label },
        )
        // Confirmation counts drop the safe-listed app's surfaces.
        assertEquals(0, plan.counts.permissionRevocations)
        assertEquals(0, plan.counts.overlayApps)
        assertEquals(1, plan.counts.bgDataApps)
    }

    @Test
    fun safeListedMalwareOverridesSafeListAndDeletes() = runBlocking {
        val plan = DangerModePlanner.plan(
            inputs = inputs(),
            trustedList = trustedList,
            shizukuConnected = true,
            malwareScanMs = 1_000L,
            nowMs = 2_000L,
            safeList = setOf("com.evil.fakebank"),
        )
        val fakeBank = plan.apps.first { it.app.label == "FakeBank" }
        assertEquals(null, fakeBank.exemption)
        assertTrue(fakeBank.malwareOverrodeExemption)
        assertEquals(DangerModeExemption.USER_SAFE_LIST, fakeBank.overriddenExemption)
        assertEquals(DangerModeMalwareAction.DELETE, fakeBank.malwareAction)
        assertEquals(0, plan.counts.safeListApps)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs(), 3_000L)
        val report = DangerModeExecutor(FakeOps(connected = true)).execute(plan, snapshot)
        assertEquals(listOf("FakeBank"), report.deletedMalware.map { it.label })
    }

    @Test
    fun snapshotAndReportCodecsRoundTrip() = runBlocking {
        val plan = plan(shizukuConnected = true)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs(), nowMs = 3_000L)
        val decodedSnapshot = DangerModeSnapshotCodec.decode(
            DangerModeSnapshotCodec.encode(snapshot),
        )
        assertEquals(snapshot, decodedSnapshot)
        assertNull(DangerModeSnapshotCodec.decode(null))
        assertNull(DangerModeSnapshotCodec.decode("not json"))

        val ops = FakeOps(connected = true)
        val report = DangerModeExecutor(ops).execute(plan, snapshot)
        val decodedReport = DangerModeReportCodec.decode(
            DangerModeReportCodec.encode(report),
        )
        assertEquals(report, decodedReport)
        assertEquals(
            listOf("FakeBank"),
            decodedReport!!.deletedMalware.map { it.label },
        )
    }

    /**
     * H-12 (v2.1.4 polish): report details are plain language
     * only — a throwing op must not leak exception text, and
     * containment failures must not use jargon ("lever",
     * "unverified") in anything the user reads.
     */
    @Test
    fun reportDetailsArePlainLanguage() = runBlocking {
        val plan = plan(shizukuConnected = true)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs(), nowMs = 3_000L)

        val throwing = FakeOps(connected = true).apply { throwOnUninstall = true }
        val thrownReport = DangerModeExecutor(throwing).execute(plan, snapshot)
        val thrownTexts = thrownReport.items.map { it.detail } +
            thrownReport.malware.map { it.detail }
        assertTrue(thrownTexts.none { it.contains("boom-secret") })
        assertTrue(
            thrownTexts.any { it.contains("The change could not be completed.") },
        )

        val failing = FakeOps(connected = true).apply {
            failUninstall = true
            failDisable = true
        }
        val failedReport = DangerModeExecutor(failing).execute(plan, snapshot)
        val failedTexts = failedReport.items.map { it.detail } +
            failedReport.malware.map { it.detail }
        assertTrue(failedTexts.none { it.contains("lever") })
        assertTrue(failedTexts.none { it.contains("unverified") })
        assertTrue(
            failedTexts.any { it.contains("Could not be deleted: the app refused") },
        )
        assertTrue(
            failedTexts.any {
                it.contains("could not be disabled: the change could not be confirmed")
            },
        )

        // H-12 residual: the generic failure lines come from
        // the ops layer (localized string resources on device),
        // never from a hardcoded English literal in the engine.
        val localized = FakeOps(connected = true).apply {
            throwOnUninstall = true
            failureTextOverride = "LOCALIZED-FAILURE-TEXT"
        }
        val localizedReport = DangerModeExecutor(localized).execute(plan, snapshot)
        val localizedTexts = localizedReport.items.map { it.detail } +
            localizedReport.malware.map { it.detail }
        assertTrue(localizedTexts.any { it.contains("LOCALIZED-FAILURE-TEXT") })
        assertTrue(
            localizedTexts.none { it.contains("The change could not be completed.") },
        )
    }

    private class FakeOps(private val connected: Boolean) : DangerModeOps {
        var effectCalls = 0
        var throwOnUninstall = false
        var failUninstall = false
        var failDisable = false
        var failureTextOverride: String? = null

        override suspend fun failureText(kind: DangerModeFailureText): String =
            failureTextOverride ?: super.failureText(kind)
        val specialAccessGrants = mutableListOf<Pair<String, String>>()
        val granted = mutableMapOf<String, MutableSet<String>>(
            "com.oem.flashlight" to mutableSetOf(
                "android.permission.READ_CONTACTS",
                "android.permission.ACCESS_FINE_LOCATION",
            ),
        )

        override suspend fun isShizukuConnected(): Boolean = connected

        override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult {
            effectCalls++
            return OpResult.Success
        }

        override suspend fun revokePermission(pkg: String, permission: String): OpResult {
            effectCalls++
            granted[pkg]?.remove(permission)
            return OpResult.Success
        }

        override suspend fun grantPermission(pkg: String, permission: String): OpResult {
            effectCalls++
            granted.getOrPut(pkg) { mutableSetOf() } += permission
            return OpResult.Success
        }

        override suspend fun setSpecialAccess(
            pkg: String,
            permission: String,
            allowed: Boolean,
        ): OpResult {
            effectCalls++
            if (allowed) specialAccessGrants += pkg to permission
            return OpResult.Success
        }

        override suspend fun removeDeviceAdmin(component: String): OpResult {
            effectCalls++
            return OpResult.Success
        }

        override suspend fun uninstallApp(pkg: String): OpResult {
            effectCalls++
            if (throwOnUninstall) throw IllegalStateException("boom-secret-shell-text")
            if (failUninstall) return OpResult.Failed("the app refused")
            return OpResult.Success
        }

        override suspend fun disableApp(pkg: String): OpResult {
            effectCalls++
            if (failDisable) return OpResult.Unverified
            return OpResult.Success
        }

        override suspend fun enableApp(pkg: String): OpResult {
            effectCalls++
            return OpResult.Success
        }

        override suspend fun forceStop(pkg: String): OpResult {
            effectCalls++
            return OpResult.Success
        }

        override suspend fun isInstalled(pkg: String): Boolean = true

        override suspend fun isEnabled(pkg: String): Boolean = true

        override suspend fun readGrantedPermissions(pkg: String): Set<String> =
            granted[pkg]?.toSet() ?: emptySet()

        val appLinksState = mutableMapOf<String, Boolean>()
        val appOpState = mutableMapOf<String, Boolean>()
        val accessibilityState = mutableMapOf<String, Boolean>()
        val listenerState = mutableMapOf<String, Boolean>()

        override suspend fun setAppLinksAllowed(pkg: String, allowed: Boolean): OpResult {
            effectCalls++
            appLinksState[pkg] = allowed
            return OpResult.Success
        }

        override suspend fun readAppLinksAllowed(pkg: String): Boolean? =
            appLinksState[pkg]

        override suspend fun setAppOp(pkg: String, op: String, allowed: Boolean): OpResult {
            effectCalls++
            appOpState["$pkg|$op"] = allowed
            return OpResult.Success
        }

        override suspend fun setAccessibilityEnabled(
            pkg: String,
            components: List<String>,
            enabled: Boolean,
        ): OpResult {
            effectCalls++
            accessibilityState[pkg] = enabled
            return OpResult.Success
        }

        override suspend fun setNotificationListenerEnabled(
            pkg: String,
            components: List<String>,
            enabled: Boolean,
        ): OpResult {
            effectCalls++
            listenerState[pkg] = enabled
            return OpResult.Success
        }
    }
}
