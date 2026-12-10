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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Danger Mode tests (v2.1.4, Worker H): exemption logic,
 * malware delete + History record shape (shared status model
 * for Worker I's History redesign), system-malware fallback,
 * snapshot/restore round-trip, Shizuku-absent no-run, honest
 * skips, and confirmation counts == execution plan.
 */
@RunWith(RobolectricTestRunner::class)
class DangerModeTest {

    private val googleCert = "a".repeat(64)
    private val otherCert = "b".repeat(64)

    private val trustedList: TrustedList = TrustedList.parse(
        """
        {
          "listVersion": "test-1",
          "googleCertSha256": ["$googleCert"],
          "googlePrefixes": ["com.google", "com.android"],
          "entries": []
        }
        """.trimIndent(),
    )

    private fun app(
        pkg: String,
        label: String = pkg,
        system: Boolean = false,
        installer: String? = null,
        uid: Int = 10123,
    ): AppRef = AppRef(
        packageName = pkg,
        label = label,
        uid = uid,
        isSystem = system,
        versionCode = 1,
        installer = installer,
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    private fun signals(
        pkg: String,
        granted: Set<String> = setOf("android.permission.INTERNET"),
        removable: Set<String> = emptySet(),
        certs: Set<String> = setOf(otherCert),
        overlay: Boolean = false,
        writeSettings: Boolean = false,
        canInstall: Boolean = false,
        accessibility: Boolean = false,
        deviceAdmin: Boolean = false,
        persistent: Boolean = false,
        updatedSystemApp: Boolean = false,
        listener: Boolean = false,
        defaultSms: Boolean = false,
        defaultDialer: Boolean = false,
        defaultLauncher: Boolean = false,
        activeIme: Boolean = false,
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = accessibility,
        isDeviceAdminEnabled = deviceAdmin,
        isNotificationListenerEnabled = listener,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = "digest-$pkg",
        previousSigningDigest = null,
        sourceDir = "/data/app/$pkg/base.apk",
        splitCount = 0,
        isDefaultSms = defaultSms,
        isDefaultDialer = defaultDialer,
        isDefaultLauncher = defaultLauncher,
        isActiveIme = activeIme,
        signingCertSha256s = certs,
        isUpdatedSystemApp = updatedSystemApp,
        isPersistent = persistent,
        removablePermissions = removable,
        removablePermissionsKnown = true,
        canInstallPackages = canInstall,
        canWriteSettings = writeSettings,
        isEnabled = true,
    )

    private fun malwareDanger(app: AppRef): Danger = Danger(
        id = "offline-malware-${app.packageName}",
        app = app,
        kind = DangerKind.OFFLINE_MALWARE,
        severity = DangerSeverity.CRITICAL,
        title = "Malware detected",
        reason = "This app matches a known malware fingerprint.",
        evidence = "Hash matched the offline malware database.",
        action = DangerAction.UNINSTALL_APP,
    )

    private fun input(
        app: AppRef,
        signals: AppSignals?,
        malware: Danger? = null,
        bgRestricted: Boolean = false,
        admins: List<String> = emptyList(),
        appLinksAllowed: Boolean? = null,
        appLinksReadable: Boolean = true,
        accessibilityComponents: List<String> = emptyList(),
        listenerComponents: List<String> = emptyList(),
        appOpsAllowed: Set<String> = emptySet(),
        supportsPip: Boolean = false,
    ): DangerModeAppInput = DangerModeAppInput(
        app = app,
        signals = signals,
        systemClass = if (app.isSystem) {
            SystemAppClass.OEM_PREINSTALLED
        } else {
            SystemAppClass.USER
        },
        malwareDanger = malware,
        bgDataRestricted = bgRestricted,
        adminComponents = admins,
        appLinksAllowed = appLinksAllowed,
        appLinksReadable = appLinksReadable,
        accessibilityComponents = accessibilityComponents,
        notificationListenerComponents = listenerComponents,
        appOpsAllowed = appOpsAllowed,
        supportsPip = supportsPip,
    )

    private fun planOf(
        inputs: List<DangerModeAppInput>,
        shizuku: Boolean = true,
        safeList: Set<String> = emptySet(),
        supportedOps: Set<String> = DangerModeAppOps.ALL_OPS,
    ): DangerModePlan = DangerModePlanner.plan(
        inputs = inputs,
        trustedList = trustedList,
        shizukuConnected = shizuku,
        malwareScanMs = 1_000L,
        nowMs = 2_000L,
        safeList = safeList,
        supportedOps = supportedOps,
    )

    // -----------------------------------------------------------------
    // Exemption logic
    // -----------------------------------------------------------------

    @Test
    fun googleFromPlayStoreIsExempt() {
        val maps = app(
            "com.google.android.apps.maps", "Maps",
            installer = LockdownExemption.PLAY_STORE_PACKAGE,
        )
        val plan = planOf(listOf(input(maps, signals(maps.packageName, certs = setOf(googleCert)))))
        val appPlan = plan.apps.single()
        assertEquals(DangerModeExemption.GOOGLE_PLAY_STORE, appPlan.exemption)
        assertFalse(appPlan.affected)
        assertEquals(1, plan.counts.exemptApps)
        assertEquals(0, plan.counts.plannedItems)
    }

    @Test
    fun googleSideloadedIsNotExempt() {
        val maps = app(
            "com.google.android.apps.maps", "Maps",
            installer = "com.example.store",
        )
        val plan = planOf(
            listOf(
                input(
                    maps,
                    signals(
                        maps.packageName,
                        granted = setOf(
                            "android.permission.INTERNET",
                            "android.permission.CAMERA",
                        ),
                        removable = setOf("android.permission.CAMERA"),
                        certs = setOf(googleCert),
                    ),
                ),
            ),
        )
        val appPlan = plan.apps.single()
        assertNull(appPlan.exemption)
        assertTrue(appPlan.affected)
        assertEquals(listOf("android.permission.CAMERA"), appPlan.permissionsToRevoke)
        assertTrue(appPlan.bgDataOff)
    }

    @Test
    fun nonGoogleFromPlayStoreIsNotExempt() {
        val chat = app(
            "com.example.chat", "Chat",
            installer = LockdownExemption.PLAY_STORE_PACKAGE,
        )
        val plan = planOf(listOf(input(chat, signals(chat.packageName))))
        assertNull(plan.apps.single().exemption)
        assertTrue(plan.apps.single().affected)
    }

    @Test
    fun googleNamespaceWithWrongSignerIsNotExempt() {
        // Impostor: Google package name, non-Google cert, even
        // with a Play Store installer claim.
        val fake = app(
            "com.google.android.apps.maps", "Maps",
            installer = LockdownExemption.PLAY_STORE_PACKAGE,
        )
        val plan = planOf(
            listOf(input(fake, signals(fake.packageName, certs = setOf(otherCert)))),
        )
        assertNull(plan.apps.single().exemption)
    }

    @Test
    fun malwareOverridesGoogleExemption() {
        val maps = app(
            "com.google.android.apps.maps", "Maps",
            installer = LockdownExemption.PLAY_STORE_PACKAGE,
        )
        val plan = planOf(
            listOf(
                input(
                    maps,
                    signals(maps.packageName, certs = setOf(googleCert)),
                    malware = malwareDanger(maps),
                ),
            ),
        )
        val appPlan = plan.apps.single()
        assertNull(appPlan.exemption)
        assertTrue(appPlan.malwareOverrodeExemption)
        assertEquals(DangerModeMalwareAction.DELETE, appPlan.malwareAction)
        assertEquals(1, plan.counts.malwareDeleteApps)
    }

    @Test
    fun selfAndShizukuAreExemptWithMalwareNotice() {
        val self = app(DangerModePlanner.SELF_PACKAGE, "Amar Security")
        val shizuku = app(DangerModePlanner.SHIZUKU_PACKAGE, "Shizuku")
        val plan = planOf(
            listOf(
                input(self, signals(self.packageName), malware = malwareDanger(self)),
                input(shizuku, signals(shizuku.packageName)),
            ),
        )
        val selfPlan = plan.apps.first { it.app.packageName == self.packageName }
        assertEquals(DangerModeExemption.SELF, selfPlan.exemption)
        assertEquals(DangerModeMalwareAction.NOTICE_ONLY, selfPlan.malwareAction)
        assertEquals(1, plan.counts.malwareNoticeApps)
        assertEquals(
            DangerModeExemption.SHIZUKU,
            plan.apps.first { it.app.packageName == shizuku.packageName }.exemption,
        )
    }

    // -----------------------------------------------------------------
    // Malware delete + History record shape
    // -----------------------------------------------------------------

    @Test
    fun itemResultsStreamInOrderAndMatchReport() = runBlocking {
        // Jit, 9 Dec 2026: per-app results stream live and
        // agree with the final report (one-state-truth).
        val evil = app("com.evil.app", "Evil App")
        val danger = malwareDanger(evil)
        val inputs = listOf(input(evil, signals(evil.packageName), malware = danger))
        val plan = planOf(inputs)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)
        val ops = FakeOps()
        ops.installed += evil.packageName
        val streamed = mutableListOf<DangerModeItemResult>()
        val percents = mutableListOf<Int>()
        val report = DangerModeExecutor(ops, clock = { 9_000L }).execute(
            plan, snapshot,
            onProgress = { p ->
                if (p.total > 0) percents += p.done * 100 / p.total
            },
            onItemResult = { streamed += it },
        )
        assertEquals(report.items, streamed)
        assertTrue(streamed.isNotEmpty())
        assertTrue(percents.all { it in 0..100 })
    }

    @Test
    fun resumeSkipsCompletedAppsAndPreservesResults() = runBlocking {
        // Kill mid-run (Jit, 9 Dec 2026): the malware delete
        // already completed; resume must not redo it, and the
        // final report keeps the checkpointed result.
        val evil = app("com.evil.app", "Evil App")
        val danger = malwareDanger(evil)
        val inputs = listOf(input(evil, signals(evil.packageName), malware = danger))
        val plan = planOf(inputs)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)
        val priorItem = DangerModeItemResult(
            packageName = evil.packageName, label = evil.label,
            category = DangerModeCategory.MALWARE_DELETE,
            status = DangerModeItemStatus.DONE,
        )
        val priorMalware = DangerModeMalwareOutcome(
            packageName = evil.packageName, label = evil.label,
            dangerId = danger.id, detectionTitle = danger.title,
            status = DangerModeMalwareStatus.DELETED,
            detail = "Deleted by Danger Mode", atMs = 4_000L,
        )
        val ops = FakeOps()
        // App already deleted before the kill: not installed.
        val streamed = mutableListOf<DangerModeItemResult>()
        val report = DangerModeExecutor(ops, clock = { 9_000L }).execute(
            plan, snapshot,
            onItemResult = { streamed += it },
            resume = DangerModeResume(
                priorItems = listOf(priorItem),
                priorMalware = listOf(priorMalware),
                completedAppKeys = setOf("MALWARE_DELETE|${evil.packageName}"),
            ),
        )
        assertTrue(
            "completed delete must not be re-streamed: $streamed",
            streamed.none { it.category == DangerModeCategory.MALWARE_DELETE },
        )
        assertEquals(
            "report preserves the checkpointed delete",
            1, report.items.count {
                it.category == DangerModeCategory.MALWARE_DELETE
            },
        )
        assertEquals(1, report.deletedMalware.size)
    }

    @Test
    fun malwareDeleteRecordsHistoryWithDeletedStatusAndTimestamp() = runBlocking {
        val evil = app("com.evil.app", "Evil App")
        val danger = malwareDanger(evil)
        val inputs = listOf(input(evil, signals(evil.packageName), malware = danger))
        val plan = planOf(inputs)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)
        val ops = FakeOps()
        ops.installed += evil.packageName
        val report = DangerModeExecutor(ops, clock = { 9_000L })
            .execute(plan, snapshot)
        assertEquals(1, report.deletedMalware.size)
        val outcome = report.deletedMalware.single()
        assertEquals("Evil App", outcome.label)
        assertEquals("Malware detected", outcome.detectionTitle)
        assertEquals(9_000L, outcome.atMs)
        assertFalse(ops.isInstalled(evil.packageName))

        // History record shape shared with Worker I's redesign:
        // detection payload preserved, outcome DELETED,
        // resolvedMs = deletion timestamp, app name kept.
        var entries = DangerHistoryLogic.record(emptyList(), listOf(danger), nowMs = 4_000L)
        entries = DangerHistoryLogic.delete(entries, listOf(danger.id), nowMs = outcome.atMs)
        val entry = entries.single()
        assertEquals(DangerOutcome.DELETED, entry.outcome)
        assertEquals(9_000L, entry.resolvedMs)
        assertEquals(4_000L, entry.firstSeenMs)
        assertEquals("Evil App", entry.appName)
        assertEquals("Malware detected", entry.title)
        assertEquals(DangerKind.OFFLINE_MALWARE, entry.kind)
        // Codec round-trip keeps the Deleted status.
        val decoded = DangerHistoryCodec.decode(DangerHistoryCodec.encode(entries))
        assertEquals(DangerOutcome.DELETED, decoded.single().outcome)
        assertEquals(9_000L, decoded.single().resolvedMs)
        // Detail presentation: Deleted line, app gone, no actions.
        val presentation = HistoryDetailPolicy.present(
            entry, livePresent = false, appInstalled = false,
        )
        assertEquals(HistoryDetailPolicy.OutcomeLine.DELETED, presentation.outcomeLine)
        assertTrue(presentation.appGone)
        assertFalse(presentation.showLiveActions)
    }

    @Test
    fun deletedEntryReactivatesWhenAppReturns() {
        val evil = app("com.evil.app", "Evil App")
        val danger = malwareDanger(evil)
        var entries = DangerHistoryLogic.record(emptyList(), listOf(danger), nowMs = 1_000L)
        entries = DangerHistoryLogic.delete(entries, listOf(danger.id), nowMs = 2_000L)
        // Reinstalled + re-detected: the threat is live again.
        entries = DangerHistoryLogic.record(entries, listOf(danger), nowMs = 3_000L)
        assertEquals(DangerOutcome.ACTIVE, entries.single().outcome)
        assertNull(entries.single().resolvedMs)
    }

    // -----------------------------------------------------------------
    // System-malware fallback
    // -----------------------------------------------------------------

    @Test
    fun systemMalwareIsContainedNotDeleted() = runBlocking {
        val sysMalware = app("com.oem.bad", "OEM Bad", system = true, uid = 10089)
        val danger = malwareDanger(sysMalware)
        val inputs = listOf(
            input(sysMalware, signals(sysMalware.packageName), malware = danger),
        )
        val plan = planOf(inputs)
        val appPlan = plan.apps.single()
        assertEquals(DangerModeMalwareAction.CONTAIN, appPlan.malwareAction)
        assertTrue(appPlan.containDisable)
        assertTrue(appPlan.containBgBlock)
        assertEquals(1, plan.counts.malwareContainApps)
        assertEquals(0, plan.counts.malwareDeleteApps)

        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)
        val ops = FakeOps()
        ops.installed += sysMalware.packageName
        val report = DangerModeExecutor(ops, clock = { 9_000L }).execute(plan, snapshot)
        assertEquals(1, report.containedMalware.size)
        assertTrue(ops.disabled.contains(sysMalware.packageName))
        assertTrue(ops.bgRestricted.contains(sysMalware.uid))
        assertTrue(ops.isInstalled(sysMalware.packageName))
        assertTrue(
            report.containedMalware.single().detail.contains("cannot be removed"),
        )

        // History: Contained outcome is sticky across rescans.
        var entries = DangerHistoryLogic.record(emptyList(), listOf(danger), nowMs = 4_000L)
        entries = DangerHistoryLogic.contain(entries, listOf(danger.id), nowMs = 9_000L)
        assertEquals(DangerOutcome.CONTAINED, entries.single().outcome)
        entries = DangerHistoryLogic.record(entries, listOf(danger), nowMs = 10_000L)
        assertEquals(DangerOutcome.CONTAINED, entries.single().outcome)
        assertEquals(9_000L, entries.single().resolvedMs)
        // Restore reactivates it explicitly.
        entries = DangerHistoryLogic.reactivate(entries, listOf(danger.id), nowMs = 11_000L)
        assertEquals(DangerOutcome.ACTIVE, entries.single().outcome)
    }

    @Test
    fun coreSystemMalwareIsNeverDisabled() {
        val systemUi = app("com.android.systemui", "System UI", system = true, uid = 1000)
        val plan = planOf(
            listOf(
                input(
                    systemUi,
                    signals(systemUi.packageName),
                    malware = malwareDanger(systemUi),
                ),
            ),
        )
        val appPlan = plan.apps.single()
        assertEquals(DangerModeMalwareAction.CONTAIN, appPlan.malwareAction)
        assertFalse(appPlan.containDisable)
        assertTrue(
            appPlan.skips.any { it.reason == DangerModeSkipReason.PROTECTED_CORE },
        )
    }

    // -----------------------------------------------------------------
    // Snapshot / restore round-trip
    // -----------------------------------------------------------------

    @Test
    fun snapshotRestoreRoundTrip() = runBlocking {
        val chat = app("com.example.chat", "Chat")
        val evil = app("com.evil.app", "Evil App")
        val chatSignals = signals(
            chat.packageName,
            granted = setOf(
                "android.permission.INTERNET",
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
            ),
            removable = setOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
            ),
            overlay = true,
            writeSettings = true,
            deviceAdmin = true,
        )
        val inputs = listOf(
            input(chat, chatSignals, admins = listOf("com.example.chat/.Admin")),
            input(evil, signals(evil.packageName), malware = malwareDanger(evil)),
        )
        val plan = planOf(inputs)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)

        // Snapshot codec round-trip (persistence across restart).
        val decoded = DangerModeSnapshotCodec.decode(
            DangerModeSnapshotCodec.encode(snapshot),
        )
        assertNotNull(decoded)
        assertEquals(snapshot.entries.size, decoded!!.entries.size)
        assertEquals(
            setOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO"),
            decoded.entryFor(chat.packageName)!!.grantedPermissions.toSet(),
        )

        val ops = FakeOps()
        ops.installed += listOf(chat.packageName, evil.packageName)
        ops.granted[chat.packageName] = mutableSetOf(
            "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
        )
        ops.special[chat.packageName to SpecialAccess.OVERLAY] = true
        ops.special[chat.packageName to DangerModePlanner.WRITE_SETTINGS_PERMISSION] = true
        val executor = DangerModeExecutor(ops, clock = { 9_000L })
        val report = executor.execute(plan, snapshot)
        assertFalse(report.isPartial)
        // Lockdown applied.
        assertTrue(ops.granted[chat.packageName].isNullOrEmpty())
        assertEquals(false, ops.special[chat.packageName to SpecialAccess.OVERLAY])
        assertEquals(
            false,
            ops.special[chat.packageName to DangerModePlanner.WRITE_SETTINGS_PERMISSION],
        )
        assertTrue(ops.bgRestricted.contains(chat.uid))
        assertFalse(ops.isInstalled(evil.packageName))
        assertEquals(1, ops.removedAdmins.size)

        // Restore brings chat back; deleted malware is reported.
        val restore = executor.restore(snapshot)
        assertEquals(
            setOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO"),
            ops.granted[chat.packageName],
        )
        assertEquals(true, ops.special[chat.packageName to SpecialAccess.OVERLAY])
        assertEquals(
            true,
            ops.special[chat.packageName to DangerModePlanner.WRITE_SETTINGS_PERMISSION],
        )
        assertFalse(ops.bgRestricted.contains(chat.uid))
        assertEquals(listOf("Evil App"), restore.deletedApps)
        // Device admin cannot be re-activated programmatically.
        assertTrue(
            restore.manualSteps.any {
                it.reason == DangerModeSkipReason.MANUAL_REACTIVATION_REQUIRED
            },
        )
        assertFalse(restore.fullyRestored)
        assertEquals(0, restore.totalFailed)
    }

    @Test
    fun restoreReEnablesContainedApp() = runBlocking {
        val sysMalware = app("com.oem.bad", "OEM Bad", system = true, uid = 10089)
        val inputs = listOf(
            input(
                sysMalware,
                signals(sysMalware.packageName),
                malware = malwareDanger(sysMalware),
            ),
        )
        val plan = planOf(inputs)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)
        val ops = FakeOps()
        ops.installed += sysMalware.packageName
        val executor = DangerModeExecutor(ops, clock = { 9_000L })
        executor.execute(plan, snapshot)
        assertTrue(ops.disabled.contains(sysMalware.packageName))
        val restore = executor.restore(snapshot)
        assertFalse(ops.disabled.contains(sysMalware.packageName))
        assertFalse(ops.bgRestricted.contains(sysMalware.uid))
        assertTrue(restore.fullyRestored)
    }

    // -----------------------------------------------------------------
    // Shizuku-absent path
    // -----------------------------------------------------------------

    @Test
    fun shizukuAbsentRunsNothing() = runBlocking {
        val chat = app("com.example.chat", "Chat")
        val inputs = listOf(input(chat, signals(chat.packageName)))
        val plan = planOf(inputs, shizuku = false)
        assertTrue(plan.blockedNoShizuku)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)
        val ops = FakeOps(connected = false)
        val report = DangerModeExecutor(ops).execute(plan, snapshot)
        assertTrue(report.blockedNoShizuku)
        assertTrue(report.items.isEmpty())
        assertEquals(0, ops.mutatingCalls)
        val restore = DangerModeExecutor(ops).restore(snapshot)
        assertTrue(restore.blockedNoShizuku)
        assertEquals(0, ops.mutatingCalls)
    }

    // -----------------------------------------------------------------
    // Skip honesty + confirmation counts
    // -----------------------------------------------------------------

    @Test
    fun unchangeableItemsAreSkippedWithReasons() {
        val locked = app("com.example.locked", "Locked")
        val lockedSignals = signals(
            locked.packageName,
            granted = setOf(
                "android.permission.INTERNET",
                "android.permission.CAMERA",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
            ),
            removable = emptySet(), // CAMERA fixed on this app
            accessibility = true,
        )
        val restricted = app("com.example.restricted", "Restricted", uid = 10456)
        val plan = planOf(
            listOf(
                input(locked, lockedSignals),
                input(restricted, signals(restricted.packageName), bgRestricted = true),
            ),
        )
        val lockedPlan = plan.apps.first { it.app.packageName == locked.packageName }
        assertEquals(1, lockedPlan.fixedPermissionCount)
        assertTrue(
            lockedPlan.skips.any {
                it.category == DangerModeCategory.ACCESSIBILITY &&
                    it.reason == DangerModeSkipReason.MANUAL_TOGGLE_REQUIRED
            },
        )
        assertTrue(
            lockedPlan.skips.any {
                it.category == DangerModeCategory.PERMISSIONS &&
                    it.reason == DangerModeSkipReason.NOT_CHANGEABLE
            },
        )
        assertTrue(
            plan.skipSummaries.any {
                it.category == DangerModeCategory.BACKGROUND_DATA &&
                    it.reason == DangerModeSkipReason.ALREADY_OFF &&
                    it.appCount == 1
            },
        )
        assertEquals(1, plan.counts.fixedPermissionsSkipped)
    }

    @Test
    fun confirmationCountsMatchExecution() = runBlocking {
        val chat = app("com.example.chat", "Chat")
        val evil = app("com.evil.app", "Evil App", uid = 10222)
        val sysBad = app("com.oem.bad", "OEM Bad", system = true, uid = 10089)
        val maps = app(
            "com.google.android.apps.maps", "Maps",
            installer = LockdownExemption.PLAY_STORE_PACKAGE, uid = 10333,
        )
        val inputs = listOf(
            input(
                chat,
                signals(
                    chat.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.CAMERA",
                        "android.permission.ACCESS_FINE_LOCATION",
                    ),
                    removable = setOf(
                        "android.permission.CAMERA",
                        "android.permission.ACCESS_FINE_LOCATION",
                    ),
                    overlay = true,
                    writeSettings = true,
                ),
            ),
            input(evil, signals(evil.packageName), malware = malwareDanger(evil)),
            input(sysBad, signals(sysBad.packageName), malware = malwareDanger(sysBad)),
            input(maps, signals(maps.packageName, certs = setOf(googleCert))),
        )
        val plan = planOf(inputs)
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs = 5_000L)
        val ops = FakeOps()
        ops.installed += inputs.map { it.app.packageName }
        val report = DangerModeExecutor(ops, clock = { 9_000L }).execute(plan, snapshot)

        // The report carries the exact counts the user confirmed.
        assertEquals(plan.counts, report.counts)
        // Every planned item was attempted exactly once and done.
        assertEquals(plan.counts.plannedItems, report.totalDone)
        assertEquals(0, report.totalFailed)
        assertEquals(0, report.totalNotAttempted)
        for (category in DangerModeCategory.entries) {
            assertEquals(
                "category $category",
                plan.plannedFor(category),
                report.doneCount(category),
            )
        }
        // Report codec round-trip (persisted report screen).
        val decoded = DangerModeReportCodec.decode(DangerModeReportCodec.encode(report))
        assertNotNull(decoded)
        assertEquals(report.counts, decoded!!.counts)
        assertEquals(report.items.size, decoded.items.size)
        assertEquals(1, decoded.deletedMalware.size)
        assertEquals(1, decoded.containedMalware.size)
    }

    @Test
    fun cancelStopsBetweenItemsAndReportsNotAttempted() = runBlocking {
        val apps = (1..5).map { i ->
            val a = app("com.example.app$i", "App $i", uid = 10000 + i)
            input(
                a,
                signals(
                    a.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.CAMERA",
                    ),
                    removable = setOf("android.permission.CAMERA"),
                ),
            )
        }
        val plan = planOf(apps)
        val snapshot = DangerModeSnapshotBuilder.build(plan, apps, nowMs = 5_000L)
        val ops = FakeOps()
        ops.installed += apps.map { it.app.packageName }
        var progressCount = 0
        val report = DangerModeExecutor(ops, clock = { 9_000L }).execute(
            plan, snapshot,
            onProgress = { progressCount++ },
            isCancelled = { progressCount >= 3 },
        )
        assertTrue(report.cancelled)
        assertTrue(report.totalDone > 0)
        assertTrue(report.totalNotAttempted > 0)
        assertEquals(
            plan.counts.plannedItems,
            report.totalDone + report.totalFailed + report.totalNotAttempted,
        )
    }

    @Test
    fun runHistoryRecordsDangerMode() {
        val entry = RunHistoryEntry.dangerMode(
            finishedMs = 9_000L,
            appsChecked = 120,
            malwareFound = 2,
            partial = false,
            detail = "counts",
        )
        assertEquals(RunType.DANGER_MODE, entry.type)
        assertEquals(RunOutcome.LOCKDOWN_DONE, entry.outcome)
        val decoded = RunHistoryCodec.decode(RunHistoryCodec.encode(listOf(entry)))
        assertEquals(RunType.DANGER_MODE, decoded.single().type)
        assertEquals(RunOutcome.LOCKDOWN_DONE, decoded.single().outcome)
        val restore = RunHistoryEntry.dangerModeRestore(
            finishedMs = 10_000L, appsChecked = 118, fullyRestored = true, detail = "ok",
        )
        assertEquals(RunType.DANGER_MODE_RESTORE, restore.type)
        assertEquals(RunOutcome.RESTORED, restore.outcome)
    }

    // -----------------------------------------------------------------
    // Fake ops
    // -----------------------------------------------------------------

    // -----------------------------------------------------------------
    // App links + every permission surface (Jit 10:08 expansion)
    // -----------------------------------------------------------------

    @Test
    fun appLinksOffAppliedAndReadbackVerified() = runBlocking {
        val browser = app("com.example.browser", "Browser")
        val inputs = listOf(
            input(browser, signals(browser.packageName), appLinksAllowed = true),
        )
        val plan = planOf(inputs)
        assertEquals(1, plan.counts.appLinksApps)
        assertTrue(plan.apps.single().appLinksOff)

        val ops = FakeOps()
        ops.installed += browser.packageName
        ops.appLinks[browser.packageName] = true
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        assertEquals(true, snapshot.entries.single().appLinksAllowed)

        val report = DangerModeExecutor(ops, clock = { 4_000L }).execute(plan, snapshot)
        assertEquals(1, report.doneCount(DangerModeCategory.APP_LINKS))
        assertEquals(false, ops.appLinks[browser.packageName])
        assertFalse(report.isPartial)
    }

    @Test
    fun appLinksReadbackMismatchIsFailedNotClaimed() = runBlocking {
        val browser = app("com.example.browser", "Browser")
        val inputs = listOf(
            input(browser, signals(browser.packageName), appLinksAllowed = true),
        )
        val plan = planOf(inputs)
        val ops = FakeOps()
        ops.installed += browser.packageName
        ops.appLinks[browser.packageName] = true
        ops.appLinksStuck += browser.packageName
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        val report = DangerModeExecutor(ops, clock = { 4_000L }).execute(plan, snapshot)
        assertEquals(0, report.doneCount(DangerModeCategory.APP_LINKS))
        assertEquals(1, report.failedCount(DangerModeCategory.APP_LINKS))
        assertTrue(report.isPartial)
    }

    @Test
    fun appLinksRestoreReenablesFromSnapshot() = runBlocking {
        val browser = app("com.example.browser", "Browser")
        val inputs = listOf(
            input(browser, signals(browser.packageName), appLinksAllowed = true),
        )
        val plan = planOf(inputs)
        val ops = FakeOps()
        ops.installed += browser.packageName
        ops.appLinks[browser.packageName] = true
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        val executor = DangerModeExecutor(ops, clock = { 4_000L })
        executor.execute(plan, snapshot)
        assertEquals(false, ops.appLinks[browser.packageName])

        val restore = executor.restore(snapshot)
        assertEquals(1, restore.doneCount(DangerModeCategory.APP_LINKS))
        assertEquals(true, ops.appLinks[browser.packageName])
        assertTrue(restore.fullyRestored)
    }

    @Test
    fun appLinksUnreadableIsSkippedWithReason() {
        val browser = app("com.example.browser", "Browser")
        val plan = planOf(
            listOf(
                input(
                    browser, signals(browser.packageName),
                    appLinksAllowed = null, appLinksReadable = false,
                ),
            ),
        )
        assertEquals(0, plan.counts.appLinksApps)
        assertTrue(
            plan.skipSummaries.any {
                it.category == DangerModeCategory.APP_LINKS &&
                    it.reason == DangerModeSkipReason.VERSION_UNSUPPORTED
            },
        )
    }

    @Test
    fun everyAppOpSurfaceIsTurnedOffAndRestored() = runBlocking {
        val power = app("com.example.power", "PowerTool")
        val allOps = DangerModeAppOps.NAMED.values.toSet() +
            DangerModeAppOps.GENERIC.toSet() +
            setOf(DangerModeAppOps.WIFI_CONTROL_CANDIDATES.first())
        val granted = setOf(
            "android.permission.INTERNET",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.BIND_VPN_SERVICE",
            "android.permission.SCHEDULE_EXACT_ALARM",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_MEDIA",
            "android.permission.CHANGE_WIFI_STATE",
        )
        val inputs = listOf(
            input(
                power, signals(power.packageName, granted = granted),
                appOpsAllowed = allOps,
                supportsPip = true,
            ),
        )
        val plan = planOf(inputs)
        val appPlan = plan.apps.single()
        assertEquals(1, plan.counts.usageAccessApps)
        assertEquals(1, plan.counts.vpnConsentApps)
        assertEquals(1, plan.counts.pipApps)
        assertEquals(1, plan.counts.exactAlarmApps)
        assertEquals(1, plan.counts.allFilesApps)
        assertEquals(1, plan.counts.mediaManagementApps)
        assertEquals(1, plan.counts.wifiControlApps)
        assertEquals(allOps.size, plan.counts.appOpsTotal)
        assertEquals(allOps.size, appPlan.appOpsOff.size)

        val ops = FakeOps()
        ops.installed += power.packageName
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        assertEquals(allOps, snapshot.entries.single().appOpsAllowed.toSet())

        val executor = DangerModeExecutor(ops, clock = { 4_000L })
        val report = executor.execute(plan, snapshot)
        for (category in DangerModeAppOps.NAMED.keys +
            DangerModeCategory.WIFI_CONTROL + DangerModeCategory.APP_OPS) {
            assertEquals(
                "planned==done for $category",
                plan.plannedFor(category),
                report.doneCount(category),
            )
        }
        assertTrue(ops.appOps.values.all { !it })

        val restore = executor.restore(snapshot)
        assertTrue(restore.fullyRestored)
        assertTrue(ops.appOps.values.all { it })
    }

    @Test
    fun unsupportedOpIsSkippedWithReason() {
        val alarms = app("com.example.alarms", "Alarms")
        val plan = planOf(
            listOf(
                input(
                    alarms,
                    signals(
                        alarms.packageName,
                        granted = setOf(
                            "android.permission.INTERNET",
                            "android.permission.SCHEDULE_EXACT_ALARM",
                        ),
                    ),
                ),
            ),
            supportedOps = DangerModeAppOps.ALL_OPS -
                DangerModeAppOps.NAMED.getValue(DangerModeCategory.EXACT_ALARM),
        )
        assertEquals(0, plan.counts.exactAlarmApps)
        assertTrue(
            plan.skipSummaries.any {
                it.category == DangerModeCategory.EXACT_ALARM &&
                    it.reason == DangerModeSkipReason.VERSION_UNSUPPORTED
            },
        )
    }

    @Test
    fun accessibilityAndListenerDisabledAndRestored() = runBlocking {
        val helper = app("com.example.helper", "Helper")
        val a11y = "com.example.helper/.HelperService"
        val listener = "com.example.helper/.HelperListener"
        val inputs = listOf(
            input(
                helper,
                signals(helper.packageName, accessibility = true, listener = true),
                accessibilityComponents = listOf(a11y),
                listenerComponents = listOf(listener),
            ),
        )
        val plan = planOf(inputs)
        assertEquals(1, plan.counts.accessibilityApps)
        assertEquals(1, plan.counts.notificationListenerApps)
        assertTrue(
            plan.warnings.any {
                it.kind == DangerModeWarningKind.ACCESSIBILITY_SERVICE &&
                    it.packageName == helper.packageName
            },
        )

        val ops = FakeOps()
        ops.installed += helper.packageName
        ops.accessibilityOn += a11y
        ops.listenersOn += listener
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        val executor = DangerModeExecutor(ops, clock = { 4_000L })
        val report = executor.execute(plan, snapshot)
        assertEquals(1, report.doneCount(DangerModeCategory.ACCESSIBILITY))
        assertEquals(1, report.doneCount(DangerModeCategory.NOTIFICATION_LISTENER))
        assertTrue(ops.accessibilityOn.isEmpty())
        assertTrue(ops.listenersOn.isEmpty())

        val restore = executor.restore(snapshot)
        assertTrue(restore.fullyRestored)
        assertEquals(setOf(a11y), ops.accessibilityOn)
        assertEquals(setOf(listener), ops.listenersOn)
    }

    @Test
    fun accessibilityWithoutKnownComponentsStaysManualSkip() {
        val helper = app("com.example.helper", "Helper")
        val plan = planOf(
            listOf(
                input(
                    helper,
                    signals(helper.packageName, accessibility = true),
                    accessibilityComponents = emptyList(),
                ),
            ),
        )
        assertEquals(0, plan.counts.accessibilityApps)
        assertTrue(
            plan.skipSummaries.any {
                it.category == DangerModeCategory.ACCESSIBILITY &&
                    it.reason == DangerModeSkipReason.MANUAL_TOGGLE_REQUIRED
            },
        )
    }

    @Test
    fun deviceAdminBlockedIsRecordedHonestly() = runBlocking {
        val guard = app("com.example.guard", "Guard")
        val admin = "com.example.guard/.GuardAdmin"
        val inputs = listOf(
            input(
                guard,
                signals(guard.packageName, deviceAdmin = true),
                admins = listOf(admin),
            ),
        )
        val plan = planOf(inputs)
        assertEquals(1, plan.counts.deviceAdminApps)

        val ops = FakeOps()
        ops.installed += guard.packageName
        ops.adminRemovalBlocked += admin
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        val report = DangerModeExecutor(ops, clock = { 4_000L }).execute(plan, snapshot)
        assertEquals(0, report.doneCount(DangerModeCategory.DEVICE_ADMIN))
        assertEquals(1, report.failedCount(DangerModeCategory.DEVICE_ADMIN))
        assertTrue(report.isPartial)
        val failure = report.items.single {
            it.category == DangerModeCategory.DEVICE_ADMIN
        }
        assertTrue(failure.detail.contains("still active"))
    }

    @Test
    fun roleHoldersAreNamedInConfirmationWarnings() {
        val sms = app("com.example.sms", "Messages")
        val keyboard = app("com.example.kb", "Keyboard")
        val safeSms = app("com.example.safesms", "SafeMessages")
        val plan = planOf(
            listOf(
                input(
                    sms,
                    signals(
                        sms.packageName,
                        granted = setOf(
                            "android.permission.INTERNET",
                            "android.permission.SEND_SMS",
                        ),
                        removable = setOf("android.permission.SEND_SMS"),
                        defaultSms = true,
                    ),
                ),
                input(
                    keyboard,
                    signals(
                        keyboard.packageName,
                        granted = setOf(
                            "android.permission.INTERNET",
                            "android.permission.CAMERA",
                        ),
                        removable = setOf("android.permission.CAMERA"),
                        activeIme = true,
                    ),
                ),
                input(
                    safeSms,
                    signals(safeSms.packageName, defaultSms = true),
                ),
            ),
            safeList = setOf(safeSms.packageName),
        )
        val kinds = plan.warnings.map { it.packageName to it.kind }.toSet()
        assertTrue(
            sms.packageName to DangerModeWarningKind.DEFAULT_SMS in kinds,
        )
        assertTrue(
            keyboard.packageName to DangerModeWarningKind.KEYBOARD_IME in kinds,
        )
        // Exempt role holders are untouched: no warning.
        assertFalse(plan.warnings.any { it.packageName == safeSms.packageName })
        // Premium SMS state is honestly reported as unchangeable.
        assertEquals(1, plan.counts.premiumSmsApps)
        assertTrue(
            plan.skipSummaries.any {
                it.category == DangerModeCategory.PREMIUM_SMS &&
                    it.reason == DangerModeSkipReason.NOT_CHANGEABLE
            },
        )
    }

    @Test
    fun safeListExemptsEverySurfaceAndMalwareOverrides() = runBlocking {
        val bank = app("com.example.bank", "Bank")
        val inputs = listOf(
            input(
                bank,
                signals(
                    bank.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.CAMERA",
                    ),
                    removable = setOf("android.permission.CAMERA"),
                    accessibility = true,
                ),
                appLinksAllowed = true,
                accessibilityComponents = listOf("com.example.bank/.BankService"),
                appOpsAllowed = setOf(
                    DangerModeAppOps.NAMED.getValue(DangerModeCategory.ALL_FILES_ACCESS),
                ),
            ),
        )
        val safePlan = planOf(inputs, safeList = setOf(bank.packageName))
        val safeAppPlan = safePlan.apps.single()
        assertEquals(DangerModeExemption.USER_SAFE_LIST, safeAppPlan.exemption)
        assertEquals(0, safeAppPlan.plannedItems)
        assertEquals(1, safePlan.counts.safeListApps)
        assertEquals(0, safePlan.counts.appLinksApps)
        assertEquals(0, safePlan.counts.appOpsTotal)

        val malwareInputs = listOf(
            input(
                bank,
                signals(bank.packageName),
                malware = malwareDanger(bank),
                appLinksAllowed = true,
            ),
        )
        val malwarePlan = planOf(malwareInputs, safeList = setOf(bank.packageName))
        val malwareAppPlan = malwarePlan.apps.single()
        assertNull(malwareAppPlan.exemption)
        assertEquals(
            DangerModeExemption.USER_SAFE_LIST,
            malwareAppPlan.overriddenExemption,
        )
        assertEquals(DangerModeMalwareAction.DELETE, malwareAppPlan.malwareAction)

        val ops = FakeOps()
        ops.installed += bank.packageName
        val snapshot = DangerModeSnapshotBuilder.build(malwarePlan, malwareInputs, 3_000L)
        val report = DangerModeExecutor(ops, clock = { 4_000L })
            .execute(malwarePlan, snapshot)
        assertEquals(1, report.deletedMalware.size)
        assertTrue(report.deletedMalware.single().wasSafeListed)
    }

    @Test
    fun googleExemptAppUntouchedOnNewSurfaces() {
        val maps = app(
            "com.google.android.apps.maps", "Maps",
            installer = LockdownExemption.PLAY_STORE_PACKAGE,
        )
        val plan = planOf(
            listOf(
                input(
                    maps,
                    signals(maps.packageName, certs = setOf(googleCert)),
                    appLinksAllowed = true,
                    appOpsAllowed = DangerModeAppOps.NAMED.values.toSet(),
                ),
            ),
        )
        assertEquals(0, plan.apps.single().plannedItems)
        assertEquals(0, plan.counts.appLinksApps)
        assertEquals(0, plan.counts.appOpsTotal)
    }

    @Test
    fun coreProtectedSurfacesAreSkippedWithReason() {
        val systemUi = app("com.android.systemui", "System UI", system = true, uid = 1000)
        val plan = planOf(
            listOf(
                input(
                    systemUi,
                    signals(
                        systemUi.packageName,
                        granted = setOf(
                            "android.permission.INTERNET",
                            "android.permission.PACKAGE_USAGE_STATS",
                        ),
                        accessibility = true,
                    ),
                    appLinksAllowed = true,
                    accessibilityComponents = listOf("com.android.systemui/.Svc"),
                    appOpsAllowed = setOf(
                        DangerModeAppOps.NAMED.getValue(DangerModeCategory.USAGE_ACCESS),
                    ),
                ),
            ),
        )
        val appPlan = plan.apps.single()
        assertFalse(appPlan.appLinksOff)
        assertTrue(appPlan.accessibilityComponentsToDisable.isEmpty())
        assertTrue(appPlan.appOpsOff.isEmpty())
        val coreSkips = plan.skipSummaries.filter {
            it.reason == DangerModeSkipReason.PROTECTED_CORE
        }.map { it.category }.toSet()
        assertTrue(DangerModeCategory.APP_LINKS in coreSkips)
        assertTrue(DangerModeCategory.ACCESSIBILITY in coreSkips)
        assertTrue(DangerModeCategory.USAGE_ACCESS in coreSkips)
    }

    @Test
    fun deleteFailureFallsBackToContainment() = runBlocking {
        val evil = app("com.example.evil", "Evil")
        val inputs = listOf(
            input(evil, signals(evil.packageName), malware = malwareDanger(evil)),
        )
        val plan = planOf(inputs)
        assertEquals(DangerModeMalwareAction.DELETE, plan.apps.single().malwareAction)

        val ops = FakeOps()
        ops.installed += evil.packageName
        ops.uninstallBlocked += evil.packageName
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        val report = DangerModeExecutor(ops, clock = { 4_000L }).execute(plan, snapshot)
        assertEquals(1, report.failedCount(DangerModeCategory.MALWARE_DELETE))
        assertEquals(1, report.containedMalware.size)
        assertTrue(evil.packageName in ops.disabled)
        assertTrue(evil.uid in ops.bgRestricted)
        assertEquals(1, report.doneCount(DangerModeCategory.BACKGROUND_DATA))
    }

    @Test
    fun expandedConfirmationCountsMatchExecution() = runBlocking {
        val chat = app("com.example.chat", "Chat")
        val power = app("com.example.power", "PowerTool", uid = 10124)
        val inputs = listOf(
            input(
                chat,
                signals(
                    chat.packageName,
                    granted = setOf(
                        "android.permission.INTERNET",
                        "android.permission.CAMERA",
                        "android.permission.SEND_SMS",
                    ),
                    removable = setOf(
                        "android.permission.CAMERA",
                        "android.permission.SEND_SMS",
                    ),
                    overlay = true,
                    listener = true,
                ),
                appLinksAllowed = true,
                listenerComponents = listOf("com.example.chat/.Listener"),
            ),
            input(
                power,
                signals(power.packageName),
                appOpsAllowed = setOf(
                    DangerModeAppOps.NAMED.getValue(DangerModeCategory.EXACT_ALARM),
                    DangerModeAppOps.GENERIC.first(),
                ),
            ),
        )
        val plan = planOf(inputs)
        val ops = FakeOps()
        ops.installed += chat.packageName
        ops.installed += power.packageName
        ops.appLinks[chat.packageName] = true
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 3_000L)
        val report = DangerModeExecutor(ops, clock = { 4_000L }).execute(plan, snapshot)
        for (category in DangerModeCategory.entries) {
            assertEquals(
                "planned==done for $category",
                plan.plannedFor(category),
                report.doneCount(category),
            )
        }
        assertEquals(plan.counts.plannedItems, report.totalDone)
        assertFalse(report.isPartial)
        // Report codec round-trips the expanded counts.
        val decoded = DangerModeReportCodec.decode(
            DangerModeReportCodec.encode(report),
        )
        assertNotNull(decoded)
        assertEquals(plan.counts.appLinksApps, decoded!!.counts.appLinksApps)
        assertEquals(plan.counts.appOpsTotal, decoded.counts.appOpsTotal)
        assertEquals(plan.counts.premiumSmsApps, decoded.counts.premiumSmsApps)
    }

    private class FakeOps(
        var connected: Boolean = true,
    ) : DangerModeOps {
        val granted = mutableMapOf<String, MutableSet<String>>()
        val special = mutableMapOf<Pair<String, String>, Boolean>()
        val bgRestricted = mutableSetOf<Int>()
        val installed = mutableSetOf<String>()
        val disabled = mutableSetOf<String>()
        val removedAdmins = mutableListOf<String>()
        val appLinks = mutableMapOf<String, Boolean>()
        val appOps = mutableMapOf<Pair<String, String>, Boolean>()
        val accessibilityOn = mutableSetOf<String>()
        val listenersOn = mutableSetOf<String>()
        /** Packages whose app-links write lies (readback stays on). */
        val appLinksStuck = mutableSetOf<String>()
        /** Admin components whose removal the platform refuses. */
        val adminRemovalBlocked = mutableSetOf<String>()
        /** Packages whose uninstall fails (containment fallback). */
        val uninstallBlocked = mutableSetOf<String>()
        var mutatingCalls = 0

        override suspend fun isShizukuConnected(): Boolean = connected

        override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult {
            mutatingCalls++
            if (restricted) bgRestricted += uid else bgRestricted -= uid
            return OpResult.Success
        }

        override suspend fun revokePermission(pkg: String, permission: String): OpResult {
            mutatingCalls++
            granted[pkg]?.remove(permission)
            return OpResult.Success
        }

        override suspend fun grantPermission(pkg: String, permission: String): OpResult {
            mutatingCalls++
            granted.getOrPut(pkg) { mutableSetOf() } += permission
            return OpResult.Success
        }

        override suspend fun setSpecialAccess(
            pkg: String,
            permission: String,
            allowed: Boolean,
        ): OpResult {
            mutatingCalls++
            special[pkg to permission] = allowed
            return OpResult.Success
        }

        override suspend fun removeDeviceAdmin(component: String): OpResult {
            mutatingCalls++
            if (component in adminRemovalBlocked) {
                return OpResult.Failed("Device admin is still active")
            }
            removedAdmins += component
            return OpResult.Success
        }

        override suspend fun uninstallApp(pkg: String): OpResult {
            mutatingCalls++
            if (pkg in uninstallBlocked) {
                return OpResult.Failed("Uninstall refused by the platform")
            }
            installed -= pkg
            return OpResult.Success
        }

        override suspend fun disableApp(pkg: String): OpResult {
            mutatingCalls++
            disabled += pkg
            return OpResult.Success
        }

        override suspend fun enableApp(pkg: String): OpResult {
            mutatingCalls++
            disabled -= pkg
            return OpResult.Success
        }

        override suspend fun forceStop(pkg: String): OpResult {
            mutatingCalls++
            return OpResult.Success
        }

        override suspend fun isInstalled(pkg: String): Boolean = pkg in installed

        override suspend fun isEnabled(pkg: String): Boolean? = pkg !in disabled

        override suspend fun readGrantedPermissions(pkg: String): Set<String>? =
            granted[pkg]?.toSet() ?: emptySet()

        override suspend fun setAppLinksAllowed(pkg: String, allowed: Boolean): OpResult {
            mutatingCalls++
            if (pkg !in appLinksStuck) appLinks[pkg] = allowed
            return OpResult.Success
        }

        override suspend fun readAppLinksAllowed(pkg: String): Boolean? =
            appLinks[pkg]

        override suspend fun setAppOp(pkg: String, op: String, allowed: Boolean): OpResult {
            mutatingCalls++
            appOps[pkg to op] = allowed
            return OpResult.Success
        }

        override suspend fun setAccessibilityEnabled(
            pkg: String,
            components: List<String>,
            enabled: Boolean,
        ): OpResult {
            mutatingCalls++
            if (enabled) accessibilityOn += components else accessibilityOn -= components.toSet()
            return OpResult.Success
        }

        override suspend fun setNotificationListenerEnabled(
            pkg: String,
            components: List<String>,
            enabled: Boolean,
        ): OpResult {
            mutatingCalls++
            if (enabled) listenersOn += components else listenersOn -= components.toSet()
            return OpResult.Success
        }
    }
}
