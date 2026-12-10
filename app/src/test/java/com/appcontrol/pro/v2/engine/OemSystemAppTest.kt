package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.DangerGuidance
import com.appcontrol.pro.ui.v2.state.DangerAction as UiDangerAction
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.AppSignalsProvider
import com.appcontrol.pro.v2.data.Clock
import com.appcontrol.pro.v2.data.DevicePostureProvider
import com.appcontrol.pro.v2.data.FlowStore
import com.appcontrol.pro.v2.data.PrivilegedGateway
import com.appcontrol.pro.v2.data.RustScanResult
import com.appcontrol.pro.v2.data.RustScanner
import com.appcontrol.pro.v2.data.UsageSignals
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.BatteryMode
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.domain.SystemAppClass
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneId

/**
 * OEM system-app handling (v2.1.2, Jit 8 Dec 2026 01:28):
 *  (i)   AOSP/Google core + sensitive permissions → silent
 *  (ii)  OEM + repeated flagged-country connections → warning,
 *        background-data action
 *  (iii) OEM + removable sensitive permission → permission removal
 *  (iv)  OEM + non-removable permission → background-data action
 *  (v)   OEM + no effective action → not listed
 *  (vi)  Shizuku → direct action; no Shizuku → exact deep link
 *  (vii) OEM + malware DB match → MALWARE category
 */
class OemSystemAppTest {

    private val nowMs = 1_800_000_000_000L
    private val zone: ZoneId = ZoneId.of("Asia/Kolkata")

    private fun app(
        pkg: String,
        system: Boolean = true,
        uid: Int = 10123,
    ): AppRef = AppRef(pkg, pkg.substringAfterLast('.'), uid, system, 1, null, 0, 0, true)

    private fun signals(
        pkg: String,
        granted: Set<String> = emptySet(),
        signerSubject: String = "",
        sourceDir: String? = "/product/app/$pkg/base.apk",
        removable: Set<String> = emptySet(),
        persistent: Boolean = false,
        overlay: Boolean = false,
        canInstall: Boolean = false,
        removableKnown: Boolean = false,
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = "digest-$pkg",
        previousSigningDigest = null,
        sourceDir = sourceDir,
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
        signerSubject = signerSubject,
        removablePermissions = removable,
        removablePermissionsKnown = removableKnown,
        canInstallPackages = canInstall,
        isPersistent = persistent,
    )

    private fun danger(
        kind: DangerKind,
        app: AppRef,
        severity: DangerSeverity = DangerSeverity.MEDIUM,
        id: String = "d-${app.packageName}",
    ): Danger = Danger(
        id = id, app = app, kind = kind, severity = severity,
        title = "t", reason = "r", evidence = "e", action = null,
    )

    private fun oemInputs(
        app: AppRef,
        sig: AppSignals?,
        network: OemWarningPolicy.OemNetworkEvidence? = null,
        trusted: Boolean = false,
        bgAlreadyRestricted: Boolean = false,
    ): OemWarningPolicy.OemInputs = OemWarningPolicy.OemInputs(
        app = app,
        signals = sig,
        actionability = OemWarningPolicy.actionabilityOf(app, sig)
            .copy(bgDataAlreadyRestricted = bgAlreadyRestricted),
        network = network,
        trustedPermissionExempt = trusted,
    )

    // -- Classification -------------------------------------------------------

    @Test
    fun classifierDistinguishesOemFromCoreBySignerAndOrigin() {
        // Vivo signer → OEM even with an AOSP-looking package.
        assertEquals(
            SystemAppClass.OEM_PREINSTALLED,
            SystemAppClassifier.classify(
                SystemAppEvidence(
                    "com.android.fork", isSystem = true,
                    signerSubject = "CN=Vivo, O=BBK Electronics, C=CN",
                ),
            ).systemClass,
        )
        // OEM package namespace → OEM without a readable signer.
        assertEquals(
            SystemAppClass.OEM_PREINSTALLED,
            SystemAppClassifier.classify(
                SystemAppEvidence("com.vivo.bloat", isSystem = true),
            ).systemClass,
        )
        // Google signer + Google package → Google system (silent).
        assertEquals(
            SystemAppClass.GOOGLE_SYSTEM,
            SystemAppClassifier.classify(
                SystemAppEvidence(
                    "com.google.android.gms", isSystem = true,
                    signerSubject = "CN=Android, O=Google Inc., C=US",
                ),
            ).systemClass,
        )
        // AOSP package → core.
        assertEquals(
            SystemAppClass.AOSP_CORE,
            SystemAppClassifier.classify(
                SystemAppEvidence("com.android.phone", isSystem = true),
            ).systemClass,
        )
        // APEX module → core even with an odd package name.
        assertEquals(
            SystemAppClass.AOSP_CORE,
            SystemAppClassifier.classify(
                SystemAppEvidence(
                    "com.example.apex", isSystem = true,
                    sourceDir = "/apex/com.example.apex/app/base.apk",
                ),
            ).systemClass,
        )
        // Unknown package on the product partition → OEM preload.
        assertEquals(
            SystemAppClass.OEM_PREINSTALLED,
            SystemAppClassifier.classify(
                SystemAppEvidence(
                    "com.unknown.bloat", isSystem = true,
                    sourceDir = "/product/app/Bloat/base.apk",
                ),
            ).systemClass,
        )
        // Unknown package on /system with no evidence → core-silent.
        val unknown = SystemAppClassifier.classify(
            SystemAppEvidence(
                "com.unknown.thing", isSystem = true,
                sourceDir = "/system/app/Thing/base.apk",
            ),
        )
        assertEquals(SystemAppClass.UNKNOWN_SYSTEM, unknown.systemClass)
        assertTrue(unknown.systemClass.isCoreSilent)
        // User app → USER.
        assertEquals(
            SystemAppClass.USER,
            SystemAppClassifier.classify(
                SystemAppEvidence("com.vivo.bloat", isSystem = false),
            ).systemClass,
        )
        // Signer token matching is word-based, not substring.
        assertTrue(SignerTokens.matches("CN=X, O=Vivo Mobile, C=CN", "vivo"))
        assertFalse(SignerTokens.matches("CN=X, O=Vivoli, C=IT", "vivo"))
    }

    // -- (i) AOSP/Google core stays silent ------------------------------------

    @Test
    fun aospCoreWithSensitivePermissionsStaysSilent() {
        val core = app("com.android.sms")
        val combo = danger(DangerKind.SENSITIVE_COMBO, core, DangerSeverity.MEDIUM)
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(
                combo, shizukuChangeable = false,
                systemClass = SystemAppClass.AOSP_CORE, oemActionable = true,
            ),
        )
        val google = app("com.google.android.gms")
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(
                danger(DangerKind.SENSITIVE_COMBO, google),
                shizukuChangeable = false,
                systemClass = SystemAppClass.GOOGLE_SYSTEM, oemActionable = true,
            ),
        )
        // Core malware still surfaces as a system notice.
        assertEquals(
            ThreatDisposition.SYSTEM_NOTICE,
            ThreatPolicy.disposition(
                danger(DangerKind.OFFLINE_MALWARE, core, DangerSeverity.CRITICAL),
                shizukuChangeable = false,
                systemClass = SystemAppClass.AOSP_CORE, oemActionable = true,
            ),
        )
    }

    // -- (ii) OEM repeated flagged-country → warning + bg-data action ---------

    private fun flaggedFlow(host: String, firstSeenMs: Long, lastSeenMs: Long): FlowRecord =
        FlowRecord(
            uid = 10123, packageName = "com.vivo.bloat", host = host,
            ip = "203.0.113.7", country = "CN", protocol = "TCP",
            txBytes = 10_000, rxBytes = 20_000,
            firstSeenMs = firstSeenMs, lastSeenMs = lastSeenMs,
        )

    @Test
    fun oemRepeatedFlaggedConnectionsWarnWithBgDataAction() {
        val oem = app("com.vivo.bloat")
        val day = 24L * 60 * 60 * 1000
        val flows = listOf(
            flaggedFlow("a.example", nowMs - 3 * day, nowMs - 3 * day),
            flaggedFlow("b.example", nowMs - 2 * day, nowMs - 2 * day),
            flaggedFlow("c.example", nowMs - day, nowMs - 1000),
        )
        val network = OemWarningPolicy.OemNetworkEvidence.fromFlows(flows, nowMs, zone)
        assertTrue("3 sessions / 3 days is regular", network.isRegular)
        assertEquals(3, network.sessions)

        val sig = signals(oem.packageName, setOf("android.permission.INTERNET"))
        val flagged = ScanThresholds.flaggedDanger(
            oem, setOf("CN"), listOf("a.example"), 90_000, 0,
        )
        val decision = OemWarningPolicy.decide(flagged, oemInputs(oem, sig, network))
        val listed = (decision as OemWarningPolicy.OemDecision.List).danger
        assertEquals("oem-flagged-com.vivo.bloat", listed.id)
        assertEquals(DangerAction.RESTRICT_BG_DATA, listed.action)
        assertEquals(SystemAppClass.OEM_PREINSTALLED, listed.systemClass)
        assertEquals(
            ThreatCategory.WARNING, ThreatCategoryClassifier.categoryFor(listed),
        )
        assertTrue(listed.reason.contains("China"))
        // Span-union day count: flow c spans two calendar days, so the
        // three flows cover 4 distinct days (coordinator fix, 8 Dec 2026).
        assertEquals(4, network.distinctDays)
        assertTrue(listed.reason.contains("4 different days"))
        // Listed without Shizuku (deep-link tier is actionable).
        assertEquals(
            ThreatDisposition.SHOW,
            ThreatPolicy.disposition(
                listed, shizukuChangeable = false,
                systemClass = SystemAppClass.OEM_PREINSTALLED, oemActionable = true,
            ),
        )
    }

    @Test
    fun oemSingleStrayFlaggedConnectionDoesNotWarn() {
        val oem = app("com.vivo.bloat")
        val flows = listOf(flaggedFlow("a.example", nowMs - 1000, nowMs - 1000))
        val network = OemWarningPolicy.OemNetworkEvidence.fromFlows(flows, nowMs, zone)
        assertFalse(network.isRegular)
        val sig = signals(oem.packageName, setOf("android.permission.INTERNET"))
        val flagged = ScanThresholds.flaggedDanger(oem, setOf("CN"), listOf("a.example"), 1_000, 0)
        assertTrue(
            OemWarningPolicy.decide(flagged, oemInputs(oem, sig, network))
                is OemWarningPolicy.OemDecision.Suppress,
        )
    }

    // -- (iii)/(iv) permission-removal vs background-data ---------------------

    @Test
    fun oemRemovableSensitivePermissionGetsRemovalAction() {
        val oem = app("com.vivo.bloat")
        val granted = setOf(
            "android.permission.READ_SMS", "android.permission.INTERNET",
        )
        val sig = signals(
            oem.packageName, granted,
            removable = setOf("android.permission.READ_SMS"),
        )
        val combo = ScanThresholds.comboDanger(oem, sig)
        assertNotNull(combo)
        val listed = (OemWarningPolicy.decide(combo!!, oemInputs(oem, sig))
            as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.REVOKE_PERMISSIONS, listed.action)
        assertEquals(listOf("android.permission.READ_SMS"), listed.targetPermissions)
    }

    @Test
    fun oemNonRemovablePermissionFallsBackToBgDataAction() {
        val oem = app("com.vivo.bloat")
        val granted = setOf(
            "android.permission.READ_SMS", "android.permission.INTERNET",
        )
        // Authoritative removable set without READ_SMS: the SMS
        // permission is fixed for this app (no working toggle).
        val sig = signals(
            oem.packageName, granted,
            removable = setOf("android.permission.INTERNET"),
        )
        val combo = ScanThresholds.comboDanger(oem, sig)!!
        val listed = (OemWarningPolicy.decide(combo, oemInputs(oem, sig))
            as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.RESTRICT_BG_DATA, listed.action)
        assertTrue(listed.targetPermissions.isEmpty())
    }

    // -- (v) no effective action → not listed ---------------------------------

    @Test
    fun oemWithNoEffectiveActionIsNotListed() {
        val oem = app("com.vivo.bloat")
        // Three sensitive permissions, none removable, no INTERNET
        // (background-data control cannot take effect), and the
        // app is persistent so it cannot be disabled either — no
        // rung of the v2.1.3 ladder (revoke → bg data → disable)
        // works, so nothing is listed.
        val granted = setOf(
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
            "android.permission.CAMERA",
        )
        val sig = signals(
            oem.packageName, granted,
            removable = setOf("android.permission.INTERNET"),
            persistent = true,
        )
        assertNull(
            OemWarningPolicy.excessivePermissionsDanger(oemInputs(oem, sig)),
        )
        val comboLike = danger(DangerKind.SENSITIVE_COMBO, oem)
        assertTrue(
            OemWarningPolicy.decide(comboLike, oemInputs(oem, sig))
                is OemWarningPolicy.OemDecision.Suppress,
        )
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(
                comboLike, shizukuChangeable = false,
                systemClass = SystemAppClass.OEM_PREINSTALLED, oemActionable = false,
            ),
        )
        // Background data already restricted + nothing removable +
        // persistent (cannot disable): the network warning has no
        // effective fix either.
        val netSig = signals(
            oem.packageName, setOf("android.permission.INTERNET"),
            persistent = true,
        )
        val network = OemWarningPolicy.OemNetworkEvidence(
            countries = setOf("CN"), destinations = listOf("a.example"),
            sessions = 5, distinctDays = 3, totalBytes = 10_000,
        )
        val flagged = ScanThresholds.flaggedDanger(oem, setOf("CN"), listOf("a.example"), 10_000, 0)
        assertTrue(
            OemWarningPolicy.decide(
                flagged, oemInputs(oem, netSig, network, bgAlreadyRestricted = true),
            ) is OemWarningPolicy.OemDecision.Suppress,
        )
    }

    @Test
    fun oemDisableIsLastRungOfTheLadder() {
        // v2.1.3 (Jit): permissions cannot be removed and
        // background data cannot be restricted (no INTERNET), but
        // the app can be disabled — listed with Disable, not
        // suppressed.
        val oem = app("com.vivo.bloat")
        val granted = setOf(
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
            "android.permission.CAMERA",
        )
        val sig = signals(
            oem.packageName, granted,
            removable = setOf("android.permission.INTERNET"),
        )
        val listed = (OemWarningPolicy.decide(
            danger(DangerKind.SENSITIVE_COMBO, oem), oemInputs(oem, sig),
        ) as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.DISABLE_APP, listed.action)

        val excessive = OemWarningPolicy.excessivePermissionsDanger(oemInputs(oem, sig))
        assertNotNull(excessive)
        assertEquals(DangerAction.DISABLE_APP, excessive!!.action)
    }

    @Test
    fun oemWarningCarriesRemovablePermissionsForTheLadder() {
        // v2.1.3: a network-driven OEM warning (bg-data primary)
        // still carries its removable permissions so the detail
        // sheet can offer Remove permission as an alternative.
        val oem = app("com.vivo.bloat")
        val sig = signals(
            oem.packageName,
            setOf("android.permission.READ_SMS", "android.permission.INTERNET"),
            removable = setOf("android.permission.READ_SMS"),
        )
        val network = OemWarningPolicy.OemNetworkEvidence(
            countries = setOf("CN"), destinations = listOf("a.example"),
            sessions = 5, distinctDays = 3, totalBytes = 10_000,
        )
        val flagged = ScanThresholds.flaggedDanger(oem, setOf("CN"), listOf("a.example"), 10_000, 0)
        val listed = (OemWarningPolicy.decide(
            flagged, oemInputs(oem, sig, network),
        ) as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.RESTRICT_BG_DATA, listed.action)
        assertEquals(listOf("android.permission.READ_SMS"), listed.targetPermissions)
    }

    // -- (vi) Shizuku direct action vs deep link ------------------------------

    @Test
    fun oemActionPathsShizukuDirectVsDeepLink() {
        // Guidance: OEM permission warning's primary action is
        // REMOVE_PERMISSION with the Permissions page as its
        // settings target — Shizuku executes it directly
        // (DashboardViewModel → gateway.revokePermissions with
        // readback); without Shizuku the same button deep-links to
        // that exact page and the card re-checks on return.
        val spec = DangerGuidance.specFor(
            kind = DangerKind.SENSITIVE_COMBO,
            dangerId = "combo-com.vivo.bloat",
            severity = DangerSeverity.MEDIUM,
            producerAction = DangerAction.OPEN_SETTINGS,
            isSystemApp = true,
            systemClass = SystemAppClass.OEM_PREINSTALLED,
            hasRemovablePermissions = true,
        )
        assertEquals(UiDangerAction.REMOVE_PERMISSION, spec.primaryAction)
        assertEquals(DangerSettingsTarget.APP_PERMISSIONS, spec.settingsTarget)
        assertEquals("v21_guidance_oem_permissions", spec.guidanceKey)

        val flaggedSpec = DangerGuidance.specFor(
            kind = DangerKind.FLAGGED_COUNTRY,
            dangerId = "oem-flagged-com.vivo.bloat",
            severity = DangerSeverity.MEDIUM,
            producerAction = DangerAction.RESTRICT_BG_DATA,
            isSystemApp = true,
            systemClass = SystemAppClass.OEM_PREINSTALLED,
            hasRemovablePermissions = true,
        )
        assertEquals(UiDangerAction.RESTRICT_DATA, flaggedSpec.primaryAction)
        assertEquals(UiDangerAction.REMOVE_PERMISSION, flaggedSpec.secondaryAction)

        // Policy level: the same primary action is chosen in both
        // tiers; only the execution route differs.
        val actionability = OemWarningPolicy.OemActionability(
            removableSensitivePermissions = setOf("android.permission.READ_SMS"),
            canRestrictBgData = true,
        )
        assertEquals(
            OemWarningPolicy.OemPrimaryAction.REMOVE_PERMISSION,
            OemWarningPolicy.primaryAction(
                OemWarningPolicy.OemDriver.PERMISSIONS, actionability,
            ),
        )
        assertEquals(
            OemWarningPolicy.OemPrimaryAction.TURN_OFF_BG_DATA,
            OemWarningPolicy.primaryAction(
                OemWarningPolicy.OemDriver.NETWORK, actionability,
            ),
        )
    }

    // -- (vii) OEM malware → MALWARE category ---------------------------------

    @Test
    fun oemMalwareMatchIsMalwareCategoryWithDisableAction() {
        val oem = app("com.vivo.bloat")
        val sig = signals(oem.packageName, setOf("android.permission.INTERNET"))
        val malware = danger(
            DangerKind.OFFLINE_MALWARE, oem, DangerSeverity.CRITICAL,
            id = "offline-com.vivo.bloat",
        )
        assertEquals(
            ThreatCategory.MALWARE, ThreatCategoryClassifier.categoryFor(malware),
        )
        val listed = (OemWarningPolicy.decide(malware, oemInputs(oem, sig))
            as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.DISABLE_APP, listed.action)
        assertEquals(
            ThreatDisposition.SHOW,
            ThreatPolicy.disposition(
                listed, shizukuChangeable = false,
                systemClass = SystemAppClass.OEM_PREINSTALLED, oemActionable = false,
            ),
        )
        // Guidance: disable first, background-data secondary, no uninstall.
        val spec = DangerGuidance.specFor(
            kind = DangerKind.OFFLINE_MALWARE,
            dangerId = "offline-com.vivo.bloat",
            severity = DangerSeverity.CRITICAL,
            producerAction = DangerAction.DISABLE_APP,
            isSystemApp = true,
            systemClass = SystemAppClass.OEM_PREINSTALLED,
            hasRemovablePermissions = false,
        )
        assertEquals(UiDangerAction.DISABLE_APP, spec.primaryAction)
        assertEquals(UiDangerAction.RESTRICT_DATA, spec.secondaryAction)
        // Trusted exemption never covers malware.
        val trustedListed = OemWarningPolicy.decide(
            malware, oemInputs(oem, sig, trusted = true),
        )
        assertTrue(trustedListed is OemWarningPolicy.OemDecision.List)
    }

    @Test
    fun trustedOemAppKeepsPermissionExemptionOnly() {
        val oem = app("com.vivo.bloat")
        val granted = setOf(
            "android.permission.READ_SMS", "android.permission.INTERNET",
        )
        val sig = signals(
            oem.packageName, granted,
            removable = setOf("android.permission.READ_SMS"),
        )
        val combo = ScanThresholds.comboDanger(oem, sig)!!
        assertTrue(
            OemWarningPolicy.decide(combo, oemInputs(oem, sig, trusted = true))
                is OemWarningPolicy.OemDecision.Suppress,
        )
        // Network warnings are not permission findings: still listed.
        val network = OemWarningPolicy.OemNetworkEvidence(
            countries = setOf("CN"), destinations = listOf("a.example"),
            sessions = 4, distinctDays = 2, totalBytes = 10_000,
        )
        val flagged = ScanThresholds.flaggedDanger(oem, setOf("CN"), listOf("a.example"), 10_000, 0)
        assertTrue(
            OemWarningPolicy.decide(
                flagged, oemInputs(oem, sig, network, trusted = true),
            ) is OemWarningPolicy.OemDecision.List,
        )
    }

    @Test
    fun oemExcessivePermissionsWithoutComboWarn() {
        val oem = app("com.vivo.bloat")
        val granted = setOf(
            "android.permission.READ_CONTACTS",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.INTERNET",
        )
        val sig = signals(
            oem.packageName, granted,
            removable = setOf(
                "android.permission.READ_CONTACTS",
                "android.permission.CAMERA",
                "android.permission.ACCESS_FINE_LOCATION",
            ),
        )
        val warning = OemWarningPolicy.excessivePermissionsDanger(oemInputs(oem, sig))
        assertNotNull(warning)
        assertEquals("oem-perms-com.vivo.bloat", warning!!.id)
        assertEquals(DangerAction.REVOKE_PERMISSIONS, warning.action)
        assertEquals(3, warning.targetPermissions.size)
        assertEquals(
            ThreatCategory.WARNING, ThreatCategoryClassifier.categoryFor(warning),
        )
    }

    // -- Engine integration ----------------------------------------------------

    private class FakeInventory(private val apps: List<AppRef>) : AppInventory {
        override suspend fun listApps(): List<AppRef> = apps
    }

    private class FakeUsage : UsageSignals {
        override suspend fun bgDataBytes7d(uid: Int): Long? = null
        override suspend fun lastUsedMs(pkg: String): Long? = null
        override suspend fun notificationsPerDay(pkg: String): Double? = null
        override suspend fun standbyBucket(pkg: String): Int? = 10
    }

    private class FakeSignals(private val map: Map<String, AppSignals>) : AppSignalsProvider {
        override suspend fun signalsFor(apps: List<AppRef>): Map<String, AppSignals> =
            map.filterKeys { pkg -> apps.any { it.packageName == pkg } }
    }

    private class FakePosture : DevicePostureProvider {
        override suspend fun posture(): DevicePosture =
            DevicePosture(false, "2026-11-05", 32, "release-keys", false, 36)
    }

    private class FakeRust : RustScanner {
        override suspend fun scan(
            apps: List<AppRef>,
            signals: Map<String, AppSignals>,
            posture: DevicePosture,
        ): RustScanResult = RustScanResult(emptyList(), emptyList(), apps.size, null)
    }

    private class FakeGateway : PrivilegedGateway {
        override val status: StateFlow<ShizukuStatus> =
            MutableStateFlow(ShizukuStatus.NotRunning)
        override suspend fun setNotifications(pkg: String, enabled: Boolean): OpResult = OpResult.Success
        override suspend fun readNotificationState(pkg: String): Boolean? = true
        override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult = OpResult.Success
        override suspend fun readBgDataRestrictedUids(): Set<Int>? = emptySet()
        override suspend fun setBatteryMode(pkg: String, mode: BatteryMode): OpResult = OpResult.Success
        override suspend fun readBatteryMode(pkg: String): BatteryMode? = BatteryMode.SMART
        override suspend fun probeBatteryCapability(pkg: String): Boolean = true
        override suspend fun readPrivateDns(): Pair<String?, String?> = null to null
        override suspend fun setPrivateDns(hostname: String?): OpResult = OpResult.Success
        override suspend fun disableApp(pkg: String): OpResult = OpResult.Success
        override suspend fun enableApp(pkg: String): OpResult = OpResult.Success
        override suspend fun uninstallApp(pkg: String): OpResult = OpResult.Success
        override suspend fun forceStop(pkg: String): OpResult = OpResult.Success
        override suspend fun countNotificationsOff(): Int = 0
        override suspend fun countBatteryDisabled(): Int = 0
    }

    private class FakeFlowStore(private val flows: List<FlowRecord>) : FlowStore {
        override suspend fun record(flows: List<FlowRecord>) = Unit
        override suspend fun destinationsByApp(sinceMs: Long): Map<String, List<FlowRecord>> =
            flows.groupBy { it.packageName ?: "uid:${it.uid}" }
        override suspend fun flaggedDestinations(
            countries: Set<String>,
            sinceMs: Long,
        ): List<FlowRecord> = flows.filter { it.country in countries }
    }

    private fun engine(
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
        flows: List<FlowRecord> = emptyList(),
    ): SmartScanEngine = SmartScanEngine(
        SmartScanEngine.Deps(
            inventory = FakeInventory(apps),
            usageSignals = FakeUsage(),
            gateway = FakeGateway(),
            flowStore = FakeFlowStore(flows),
            signalsProvider = FakeSignals(signals),
            postureProvider = FakePosture(),
            rustScanner = FakeRust(),
            extendedUsage = null,
            flaggedCountries = { setOf("CN", "RU", "KP", "IR") },
            scanStore = null,
            snapshotStore = null,
            clock = Clock { nowMs },
            ioDispatcher = Dispatchers.Unconfined,
            defaultDispatcher = Dispatchers.Unconfined,
        ),
    )

    @Test
    fun engineListsOemWarningsAndKeepsCoreSilent() = runBlocking {
        val core = app("com.android.sms")
        val oem = app("com.vivo.bloat")
        val smsPerms = setOf(
            "android.permission.READ_SMS", "android.permission.INTERNET",
        )
        val day = 24L * 60 * 60 * 1000
        val flows = listOf(
            flaggedFlow("a.example", nowMs - 2 * day, nowMs - 2 * day),
            flaggedFlow("b.example", nowMs - day, nowMs - 1000),
        )
        val report = engine(
            apps = listOf(core, oem),
            signals = mapOf(
                "com.android.sms" to signals(
                    "com.android.sms", smsPerms,
                    signerSubject = "CN=Android, O=Google Inc., C=US",
                    sourceDir = "/system/app/Sms/base.apk",
                    removable = setOf("android.permission.READ_SMS"),
                ),
                "com.vivo.bloat" to signals(
                    "com.vivo.bloat", smsPerms,
                    signerSubject = "CN=Vivo, O=BBK Electronics, C=CN",
                    removable = setOf("android.permission.READ_SMS"),
                ),
            ),
            flows = flows,
        ).scan {}
        // Core: silent despite the SMS+internet combo.
        assertTrue(report.dangers.none { it.app?.packageName == "com.android.sms" })
        // OEM: one merged warning card — the permission finding is
        // primary (permission removal first), the repeated
        // flagged-country finding folds into its reason.
        val oemDangers = report.dangers.filter { it.app?.packageName == "com.vivo.bloat" }
        assertEquals("one merged OEM card: ${oemDangers.map { it.id }}", 1, oemDangers.size)
        val combo = oemDangers.single()
        assertEquals(DangerKind.SENSITIVE_COMBO, combo.kind)
        assertEquals(DangerAction.REVOKE_PERMISSIONS, combo.action)
        assertEquals(listOf("android.permission.READ_SMS"), combo.targetPermissions)
        assertTrue(
            "flagged-country finding folded in: ${combo.reason}",
            combo.reason.contains("China"),
        )
        assertEquals(SystemAppClass.OEM_PREINSTALLED, combo.systemClass)
    }

    @Test
    fun mergeWarningsKeepsOneCardPerOemAppAndMalwareSupersedes() {
        val oem = app("com.vivo.bloat")
        val combo = danger(DangerKind.SENSITIVE_COMBO, oem).copy(
            id = "combo-com.vivo.bloat",
            systemClass = SystemAppClass.OEM_PREINSTALLED,
            action = DangerAction.REVOKE_PERMISSIONS,
            targetPermissions = listOf("android.permission.READ_SMS"),
        )
        val flagged = danger(DangerKind.FLAGGED_COUNTRY, oem).copy(
            id = "oem-flagged-com.vivo.bloat",
            systemClass = SystemAppClass.OEM_PREINSTALLED,
            action = DangerAction.RESTRICT_BG_DATA,
            reason = "Connected to servers in China on 3 different days this week.",
        )
        val merged = OemWarningPolicy.mergeWarnings(listOf(flagged, combo))
        assertEquals(1, merged.size)
        assertEquals(DangerAction.REVOKE_PERMISSIONS, merged.single().action)
        assertTrue(merged.single().reason.contains("China"))
        // Malware supersedes the warnings: only the malware card stays.
        val malware = danger(DangerKind.OFFLINE_MALWARE, oem).copy(
            systemClass = SystemAppClass.OEM_PREINSTALLED,
        )
        val withMalware = OemWarningPolicy.mergeWarnings(listOf(flagged, combo, malware))
        assertEquals(1, withMalware.size)
        assertEquals(DangerKind.OFFLINE_MALWARE, withMalware.single().kind)
    }

    // -- v2.1.4 real actionability (Worker E) -------------------------------

    private fun availabilityInputs(
        app: AppRef,
        sig: AppSignals,
        device: DeviceCapabilities,
        flagged: Set<String>,
        anomalousRuntime: Boolean = false,
    ): OemWarningPolicy.OemInputs {
        val availability = ActionAvailabilityResolver.resolve(
            app, sig, SystemAppClass.OEM_PREINSTALLED, device,
        )
        return OemWarningPolicy.OemInputs(
            app = app,
            signals = sig,
            actionability = OemWarningPolicy.actionabilityOf(app, sig),
            availability = availability,
            flaggedPermissions = flagged,
            hasAnomalousRuntime = anomalousRuntime,
            device = device,
        )
    }

    @Test
    fun albumsEffectiveUnchangeableListsWithBgDataMitigation() {
        val albums = app("com.vivo.gallery")
        val sig = signals(
            "com.vivo.gallery",
            setOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.INTERNET",
            ),
            signerSubject = "CN=Android, O=BBK Electronics",
            overlay = true,
            canInstall = true,
            removableKnown = true,
        )
        val combo = danger(DangerKind.SENSITIVE_COMBO, albums)
        val decision = OemWarningPolicy.decide(
            combo,
            availabilityInputs(
                albums, sig, DeviceCapabilities.DEFAULT,
                flagged = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                ),
            ),
        )
        // Audit §G.3: overlay + install-packages (two special
        // accesses, incl. the install vector) list with the
        // verified background-data mitigation, no removal claim.
        assertTrue(
            "Albums lists with bg-data mitigation",
            decision is OemWarningPolicy.OemDecision.List,
        )
        val mitigated = (decision as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.RESTRICT_BG_DATA, mitigated.action)
        assertTrue(mitigated.targetPermissions.isEmpty())
        assertEquals(
            ActionKind.BACKGROUND_DATA_OFF.name,
            mitigated.permissionRisk?.bestActionKey,
        )
        // Shizuku connected: the appop toggles become real.
        val withShizuku = OemWarningPolicy.decide(
            combo,
            availabilityInputs(
                albums, sig, DeviceCapabilities(shizukuConnected = true),
                flagged = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                ),
            ),
        )
        assertTrue(withShizuku is OemWarningPolicy.OemDecision.List)
        val listed = (withShizuku as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.REVOKE_PERMISSIONS, listed.action)
        assertEquals(
            ActionKind.SPECIAL_ACCESS_TOGGLE.name,
            listed.permissionRisk?.bestActionKey,
        )
    }

    @Test
    fun anomalousRuntimeUnchangeableSuggestsBackgroundData() {
        val bloat = app("com.vivo.bloat")
        val sig = signals(
            "com.vivo.bloat",
            setOf("android.permission.READ_SMS", "android.permission.INTERNET"),
            signerSubject = "CN=Android, O=BBK Electronics",
            removableKnown = true,
        )
        val decision = OemWarningPolicy.decide(
            danger(DangerKind.SENSITIVE_COMBO, bloat),
            availabilityInputs(
                bloat, sig,
                DeviceCapabilities(perAppNetworkToggles = true),
                flagged = setOf("android.permission.READ_SMS"),
                anomalousRuntime = true,
            ),
        )
        assertTrue(decision is OemWarningPolicy.OemDecision.List)
        val listed = (decision as OemWarningPolicy.OemDecision.List).danger
        assertEquals(DangerAction.RESTRICT_BG_DATA, listed.action)
        assertEquals(
            ActionKind.BACKGROUND_DATA_OFF.name,
            listed.permissionRisk?.bestActionKey,
        )
        // The unchangeable permission is never a removal target.
        assertTrue(listed.targetPermissions.isEmpty())
        assertTrue(
            listed.permissionRisk?.availableActionKeys
                ?.contains(ActionKind.DATA_NETWORK_OFF.name) == true,
        )
    }

    @Test
    fun engineSuppressesOemSingleStrayConnection() = runBlocking {
        val oem = app("com.vivo.bloat")
        val report = engine(
            apps = listOf(oem),
            signals = mapOf(
                "com.vivo.bloat" to signals(
                    "com.vivo.bloat", setOf("android.permission.INTERNET"),
                    signerSubject = "CN=Vivo, O=BBK Electronics, C=CN",
                ),
            ),
            flows = listOf(flaggedFlow("a.example", nowMs - 1000, nowMs - 1000)),
        ).scan {}
        assertTrue(report.dangers.none { it.kind == DangerKind.FLAGGED_COUNTRY })
    }
}
