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

/**
 * Danger Mode × Safe List (v2.1.4, Worker J): safe-listed apps
 * are skipped on EVERY lockdown surface (background data,
 * overlay, write-settings, install-packages, device admin,
 * permissions, app links, accessibility, notification
 * listener, app-ops) and never enter the snapshot; a malware
 * match overrides the safe list (delete for user apps, contain
 * for system apps) and is reported as such; confirmation and
 * report exemption counts/names are exact. Plain JVM tests:
 * org.json comes from the test classpath.
 */
class DangerModeSafeListTest {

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
        packageName = pkg, label = label, uid = uid, isSystem = isSystem,
        versionCode = 1, installer = installer, firstInstallMs = 0,
        lastUpdateMs = 0, hasLauncher = true,
    )

    /** Signals with every Danger Mode surface armed. */
    private fun armedSignals(
        pkg: String,
        certs: Set<String> = emptySet(),
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = setOf(
            "android.permission.INTERNET",
            "android.permission.READ_SMS",
            "android.permission.ACCESS_FINE_LOCATION",
            SpecialAccess.OVERLAY,
            SpecialAccess.INSTALL_PACKAGES,
        ),
        requestedPermissions = setOf(
            "android.permission.INTERNET",
            "android.permission.READ_SMS",
            "android.permission.ACCESS_FINE_LOCATION",
        ),
        isAccessibilityEnabled = true,
        isDeviceAdminEnabled = true,
        isNotificationListenerEnabled = true,
        hasOverlayAccess = true,
        isDebuggable = false,
        targetSdk = 36,
        hasLauncher = true,
        signingDigest = certs.firstOrNull() ?: "",
        previousSigningDigest = null,
        sourceDir = "/data/app/$pkg/base.apk",
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
        signingCertSha256s = certs,
        removablePermissions = setOf(
            "android.permission.READ_SMS",
            "android.permission.ACCESS_FINE_LOCATION",
        ),
        removablePermissionsKnown = true,
        canInstallPackages = true,
        canWriteSettings = true,
    )

    private fun armedInput(
        app: AppRef,
        malware: Danger? = null,
        signals: AppSignals? = armedSignals(app.packageName),
        systemClass: SystemAppClass = SystemAppClass.USER,
    ): DangerModeAppInput = DangerModeAppInput(
        app = app,
        signals = signals,
        systemClass = systemClass,
        malwareDanger = malware,
        bgDataRestricted = false,
        adminComponents = listOf("${app.packageName}/.Admin"),
        appLinksAllowed = true,
        accessibilityComponents = listOf("${app.packageName}/.A11y"),
        notificationListenerComponents = listOf("${app.packageName}/.Listener"),
        appOpsAllowed = DangerModeAppOps.ALL_OPS,
        supportsPip = true,
    )

    private fun malware(app: AppRef): Danger = Danger(
        id = "malware-${app.packageName}",
        app = app,
        kind = DangerKind.OFFLINE_MALWARE,
        severity = DangerSeverity.CRITICAL,
        title = "Test malware",
        reason = "Matches the offline malware database",
        evidence = "Offline malware database match",
        action = DangerAction.UNINSTALL_APP,
    )

    private fun plan(
        inputs: List<DangerModeAppInput>,
        safeList: Set<String>,
    ): DangerModePlan = DangerModePlanner.plan(
        inputs = inputs,
        trustedList = trustedList,
        shizukuConnected = true,
        malwareScanMs = 1_000L,
        nowMs = 2_000L,
        safeList = safeList,
    )

    // -----------------------------------------------------------------
    // Full exemption on every surface
    // -----------------------------------------------------------------

    @Test
    fun safeListedAppIsSkippedOnEverySurface() {
        val safe = app("com.safe.app", "Safe App")
        val normal = app("com.normal.app", "Normal App", uid = 10124)
        val plan = plan(
            listOf(armedInput(safe), armedInput(normal)),
            safeList = setOf(safe.packageName),
        )
        val safePlan = plan.apps.single { it.app.packageName == safe.packageName }
        assertEquals(DangerModeExemption.USER_SAFE_LIST, safePlan.exemption)
        assertFalse(safePlan.affected)
        assertEquals(0, safePlan.plannedItems)
        assertFalse(safePlan.bgDataOff)
        assertFalse(safePlan.overlayOff)
        assertFalse(safePlan.writeSettingsOff)
        assertFalse(safePlan.installPackagesOff)
        assertTrue(safePlan.adminComponentsToRemove.isEmpty())
        assertTrue(safePlan.permissionsToRevoke.isEmpty())
        assertFalse(safePlan.appLinksOff)
        assertTrue(safePlan.accessibilityComponentsToDisable.isEmpty())
        assertTrue(safePlan.notificationListenerComponentsToDisable.isEmpty())
        assertTrue(safePlan.appOpsOff.isEmpty())
        assertNull(safePlan.malwareAction)
        assertTrue("exempt apps carry no skips", safePlan.skips.isEmpty())

        // The normal app is fully planned; counts reflect only it.
        val counts = plan.counts
        assertEquals(2, counts.totalApps)
        assertEquals(1, counts.affectedApps)
        assertEquals(1, counts.exemptApps)
        assertEquals(1, counts.safeListApps)
        assertEquals(1, counts.bgDataApps)
        assertEquals(1, counts.appLinksApps)
        assertEquals(
            listOf("Safe App"),
            plan.safeListExemptions.map { it.label },
        )
        // Snapshot (Restore source) never contains the safe app.
        val snapshot = DangerModeSnapshotBuilder.build(
            plan,
            listOf(armedInput(safe), armedInput(normal)),
            2_000L,
        )
        assertEquals(
            listOf(normal.packageName),
            snapshot.entries.map { it.packageName },
        )
    }

    @Test
    fun executorMakesZeroCallsForSafeListedApp() = runBlocking {
        val safe = app("com.safe.app", "Safe App")
        val normal = app("com.normal.app", "Normal App", uid = 10124)
        val inputs = listOf(armedInput(safe), armedInput(normal))
        val plan = plan(inputs, safeList = setOf(safe.packageName))
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 2_000L)
        val ops = RecordingOps()
        val report = DangerModeExecutor(ops).execute(
            plan, snapshot, onProgress = {}, isCancelled = { false },
        )
        assertTrue(
            "no effect call may touch the safe-listed app",
            ops.touchedPackages.none {
                it == safe.packageName || it == "uid:${safe.uid}"
            },
        )
        assertTrue(ops.touchedPackages.contains(normal.packageName))
        assertEquals(1, report.safeListExemptions.size)
        assertEquals(1, report.counts.safeListApps)
        assertTrue(
            report.items.none { it.packageName == safe.packageName },
        )
    }

    // -----------------------------------------------------------------
    // Malware override
    // -----------------------------------------------------------------

    @Test
    fun malwareMatchDeletesSafeListedUserApp() = runBlocking {
        val evil = app("com.safe.evil", "Safe Evil")
        val inputs = listOf(armedInput(evil, malware = malware(evil)))
        val plan = plan(inputs, safeList = setOf(evil.packageName))
        val appPlan = plan.apps.single()
        assertNull(appPlan.exemption)
        assertTrue(appPlan.affected)
        assertEquals(DangerModeMalwareAction.DELETE, appPlan.malwareAction)
        assertTrue(appPlan.malwareOverrodeExemption)
        assertEquals(
            DangerModeExemption.USER_SAFE_LIST,
            appPlan.overriddenExemption,
        )
        assertEquals(0, plan.counts.safeListApps)
        assertEquals(1, plan.counts.malwareDeleteApps)
        assertTrue(plan.safeListExemptions.isEmpty())

        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 2_000L)
        val ops = RecordingOps()
        val report = DangerModeExecutor(ops).execute(
            plan, snapshot, onProgress = {}, isCancelled = { false },
        )
        assertEquals(listOf(evil.packageName), ops.uninstalled)
        val outcome = report.malware.single()
        assertEquals(DangerModeMalwareStatus.DELETED, outcome.status)
        assertTrue(outcome.wasSafeListed)

        // Report survives restart with the override facts intact.
        val decoded = DangerModeReportCodec.decode(
            DangerModeReportCodec.encode(report),
        )
        assertEquals(report.counts, decoded?.counts)
        assertTrue(decoded!!.malware.single().wasSafeListed)
    }

    @Test
    fun malwareMatchContainsSafeListedSystemApp() {
        val evil = app(
            "com.oem.evil", "OEM Evil", uid = 10125,
            isSystem = true, installer = null,
        )
        val plan = plan(
            listOf(
                armedInput(
                    evil,
                    malware = malware(evil),
                    systemClass = SystemAppClass.OEM_PREINSTALLED,
                ),
            ),
            safeList = setOf(evil.packageName),
        )
        val appPlan = plan.apps.single()
        assertEquals(DangerModeMalwareAction.CONTAIN, appPlan.malwareAction)
        assertEquals(
            DangerModeExemption.USER_SAFE_LIST,
            appPlan.overriddenExemption,
        )
        assertEquals(1, plan.counts.malwareContainApps)
        assertEquals(0, plan.counts.safeListApps)
    }

    @Test
    fun safeListedMalwareWithUnreadableSignalsStillDeletes() {
        val evil = app("com.safe.evil", "Safe Evil")
        val plan = plan(
            listOf(
                DangerModeAppInput(
                    app = evil,
                    signals = null,
                    systemClass = SystemAppClass.USER,
                    malwareDanger = malware(evil),
                    bgDataRestricted = false,
                ),
            ),
            safeList = setOf(evil.packageName),
        )
        val appPlan = plan.apps.single()
        assertEquals(DangerModeMalwareAction.DELETE, appPlan.malwareAction)
        assertEquals(
            DangerModeExemption.USER_SAFE_LIST,
            appPlan.overriddenExemption,
        )
    }

    // -----------------------------------------------------------------
    // Precedence + uninstall semantics
    // -----------------------------------------------------------------

    @Test
    fun safeListReasonWinsOverGoogleAndFunctionalWinsOverSafeList() {
        val gmail = app("com.google.android.gm", "Gmail")
        val self = app(DangerModePlanner.SELF_PACKAGE, "Amar Security", uid = 10127)
        val plan = plan(
            listOf(
                armedInput(
                    gmail,
                    signals = armedSignals(gmail.packageName, setOf(googleCert)),
                ),
                armedInput(self, malware = malware(self)),
            ),
            safeList = setOf(gmail.packageName, self.packageName),
        )
        val gmailPlan = plan.apps.single { it.app.packageName == gmail.packageName }
        assertEquals(DangerModeExemption.USER_SAFE_LIST, gmailPlan.exemption)
        val selfPlan = plan.apps.single { it.app.packageName == self.packageName }
        assertEquals(DangerModeExemption.SELF, selfPlan.exemption)
        assertEquals(DangerModeMalwareAction.NOTICE_ONLY, selfPlan.malwareAction)
        assertEquals(1, plan.counts.safeListApps)
    }

    @Test
    fun uninstalledSafeListedAppCountsNothing() {
        // Safe-listed package absent from inputs (uninstalled):
        // no exemption record, no count, no crash.
        val normal = app("com.normal.app", "Normal App")
        val plan = plan(
            listOf(armedInput(normal)),
            safeList = setOf("com.gone.app"),
        )
        assertEquals(0, plan.counts.safeListApps)
        assertTrue(plan.safeListExemptions.isEmpty())
        assertEquals(1, plan.counts.affectedApps)
    }

    @Test
    fun restoreIsSnapshotDrivenAndIgnoresLaterSafeListing() = runBlocking {
        // Lockdown planned WITHOUT the safe list: the app is in
        // the snapshot. Safe-listing it afterwards must not
        // block Restore from undoing the lockdown for it.
        val app = app("com.normal.app", "Normal App")
        // No device admin here: admin reactivation is an honest
        // manual step, which would (correctly) make the restore
        // partial and muddy this assertion.
        val inputs = listOf(
            armedInput(app).copy(adminComponents = emptyList()),
        )
        val plan = plan(inputs, safeList = emptySet())
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 2_000L)
        assertEquals(
            listOf(app.packageName),
            snapshot.entries.map { it.packageName },
        )
        val ops = RecordingOps()
        val restore = DangerModeExecutor(ops).restore(
            snapshot, onProgress = {}, isCancelled = { false },
        )
        assertTrue(restore.fullyRestored)
        assertTrue(ops.touchedPackages.contains(app.packageName))
    }

    @Test
    fun reportCodecRoundTripsSafeListExemptions() = runBlocking {
        val safe = app("com.safe.app", "Safe App")
        val inputs = listOf(armedInput(safe))
        val plan = plan(inputs, safeList = setOf(safe.packageName))
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, 2_000L)
        val report = DangerModeExecutor(RecordingOps()).execute(
            plan, snapshot, onProgress = {}, isCancelled = { false },
        )
        val decoded = DangerModeReportCodec.decode(
            DangerModeReportCodec.encode(report),
        )
        assertEquals(
            listOf("Safe App"),
            decoded!!.safeListExemptions.map { it.label },
        )
        assertEquals(1, decoded.counts.safeListApps)
    }

    /** Records every effect call's package (uid calls map via app uid). */
    private class RecordingOps : DangerModeOps {
        val touchedPackages = mutableListOf<String>()
        val uninstalled = mutableListOf<String>()
        private val granted = mutableMapOf<String, MutableSet<String>>()

        override suspend fun isShizukuConnected(): Boolean = true

        override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult {
            touchedPackages += "uid:$uid"
            return OpResult.Success
        }

        override suspend fun revokePermission(pkg: String, permission: String): OpResult {
            touchedPackages += pkg
            granted[pkg]?.remove(permission)
            return OpResult.Success
        }

        override suspend fun grantPermission(pkg: String, permission: String): OpResult {
            touchedPackages += pkg
            granted.getOrPut(pkg) { mutableSetOf() } += permission
            return OpResult.Success
        }

        override suspend fun setSpecialAccess(
            pkg: String,
            permission: String,
            allowed: Boolean,
        ): OpResult {
            touchedPackages += pkg
            return OpResult.Success
        }

        override suspend fun removeDeviceAdmin(component: String): OpResult {
            touchedPackages += component.substringBefore('/')
            return OpResult.Success
        }

        override suspend fun uninstallApp(pkg: String): OpResult {
            touchedPackages += pkg
            uninstalled += pkg
            return OpResult.Success
        }

        override suspend fun disableApp(pkg: String): OpResult {
            touchedPackages += pkg
            return OpResult.Success
        }

        override suspend fun enableApp(pkg: String): OpResult {
            touchedPackages += pkg
            return OpResult.Success
        }

        override suspend fun forceStop(pkg: String): OpResult {
            touchedPackages += pkg
            return OpResult.Success
        }

        override suspend fun isInstalled(pkg: String): Boolean =
            pkg !in uninstalled

        override suspend fun isEnabled(pkg: String): Boolean = true

        override suspend fun readGrantedPermissions(pkg: String): Set<String> =
            granted[pkg]?.toSet() ?: emptySet()

        private val appLinks = mutableMapOf<String, Boolean>()

        override suspend fun setAppLinksAllowed(pkg: String, allowed: Boolean): OpResult {
            touchedPackages += pkg
            appLinks[pkg] = allowed
            return OpResult.Success
        }

        override suspend fun readAppLinksAllowed(pkg: String): Boolean =
            appLinks[pkg] ?: true

        override suspend fun setAppOp(pkg: String, op: String, allowed: Boolean): OpResult {
            touchedPackages += pkg
            return OpResult.Success
        }

        override suspend fun setAccessibilityEnabled(
            pkg: String,
            components: List<String>,
            enabled: Boolean,
        ): OpResult {
            touchedPackages += pkg
            return OpResult.Success
        }

        override suspend fun setNotificationListenerEnabled(
            pkg: String,
            components: List<String>,
            enabled: Boolean,
        ): OpResult {
            touchedPackages += pkg
            return OpResult.Success
        }
    }
}
