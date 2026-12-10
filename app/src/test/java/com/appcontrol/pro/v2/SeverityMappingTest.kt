package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.engine.ScanThresholds
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/** Severity mapping table tests (task deliverable: mapping table coverage). */
class SeverityMappingTest {

    private fun app(
        pkg: String = "com.example.app",
        system: Boolean = false,
        installer: String? = "com.android.vending",
        hasLauncher: Boolean = true,
        uid: Int = 10123,
    ): AppRef = AppRef(
        packageName = pkg,
        label = "Example",
        uid = uid,
        isSystem = system,
        versionCode = 1,
        installer = installer,
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = hasLauncher,
    )

    private fun signals(
        pkg: String = "com.example.app",
        granted: Set<String> = emptySet(),
        accessibility: Boolean = false,
        admin: Boolean = false,
        listener: Boolean = false,
        overlay: Boolean = false,
        defaultSms: Boolean = false,
        defaultDialer: Boolean = false,
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = accessibility,
        isDeviceAdminEnabled = admin,
        isNotificationListenerEnabled = listener,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = "abc",
        previousSigningDigest = null,
        sourceDir = "/data/app/base.apk",
        splitCount = 0,
        isDefaultSms = defaultSms,
        isDefaultDialer = defaultDialer,
        isDefaultLauncher = false,
        isActiveIme = false,
    )

    // -- Flagged country --------------------------------------------------------

    @Test
    fun flaggedUserAppHighSystemAppMedium() {
        assertEquals(DangerSeverity.HIGH, ScanThresholds.flaggedSeverity(app(system = false)))
        assertEquals(DangerSeverity.MEDIUM, ScanThresholds.flaggedSeverity(app(system = true)))
        val systemDanger = ScanThresholds.flaggedDanger(app(system = true), setOf("CN"), listOf("1.2.3.4"), 1024)
        assertTrue(systemDanger.reason.contains("system app"))
    }

    @Test
    fun flaggedPlusComboEscalatesToHigh() {
        // v2.1.3: escalation caps at HIGH — CRITICAL/red is reserved
        // for malware-database matches only.
        val a = app()
        val combo = ScanThresholds.comboDanger(
            a,
            signals(granted = setOf("android.permission.READ_SMS", "android.permission.INTERNET")),
        )!!
        val flagged = ScanThresholds.flaggedDanger(a, setOf("CN"), listOf("evil.example"), 2048)
        val escalated = ScanThresholds.escalateFlaggedWithCombo(listOf(combo, flagged))
        val flaggedAfter = escalated.first { it.kind == flagged.kind }
        assertEquals(DangerSeverity.HIGH, flaggedAfter.severity)
        assertEquals(
            com.appcontrol.pro.v2.domain.DangerAction.DISABLE_APP, flaggedAfter.action,
        )
        // A MEDIUM system flagged danger escalates to HIGH too.
        val systemFlagged = ScanThresholds.flaggedDanger(
            app(system = true), setOf("CN"), listOf("evil.example"), 2048,
        )
        val systemEscalated = ScanThresholds.escalateFlaggedWithCombo(listOf(combo, systemFlagged))
        assertEquals(
            DangerSeverity.HIGH,
            systemEscalated.first { it.kind == systemFlagged.kind }.severity,
        )
        // Without a combo there is no escalation.
        val alone = ScanThresholds.escalateFlaggedWithCombo(listOf(flagged))
        assertEquals(DangerSeverity.HIGH, alone.first().severity)
    }

    // -- Sensitive combos ---------------------------------------------------------

    @Test
    fun smsPlusInternetIsHighForUnknownUserApp() {
        // Unknown-purpose user app: SMS+internet is genuinely
        // anomalous → HIGH (yellow WARNING category, never red).
        val perms = setOf("android.permission.READ_SMS", "android.permission.INTERNET")
        val danger = ScanThresholds.comboDanger(app(system = false), signals(granted = perms))
        assertEquals(DangerSeverity.HIGH, danger?.severity)
        assertEquals(
            com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            com.appcontrol.pro.v2.engine.ThreatCategoryClassifier.categoryFor(danger!!),
        )
    }

    @Test
    fun coreSystemAppNeverPermissionFlagged() {
        // v2.1.3: Android core / unproven-origin system apps are
        // never permission-flagged (Phone Services etc.).
        val perms = setOf("android.permission.READ_SMS", "android.permission.INTERNET")
        assertNull(
            ScanThresholds.comboDanger(app(system = true), signals(granted = perms)),
        )
    }

    @Test
    fun oemSystemSmsComboWarnsMedium() {
        // OEM preinstalled app with anomalous SMS access: the combo
        // is generated at OEM-calibrated MEDIUM (Worker A's gate
        // decides listing/actionability from here).
        val perms = setOf("android.permission.READ_SMS", "android.permission.INTERNET")
        val oem = app(pkg = "com.vivo.bloat", system = true, installer = null)
        val sig = signals(pkg = "com.vivo.bloat", granted = perms).copy(
            signerSubject = "CN=Android, O=BBK Electronics",
            sourceDir = "/product/app/com.vivo.bloat/base.apk",
        )
        val danger = ScanThresholds.comboDanger(oem, sig)
        assertEquals(DangerSeverity.MEDIUM, danger?.severity)
        assertEquals(listOf("android.permission.READ_SMS"), danger?.targetPermissions)
    }

    @Test
    fun defaultSmsAppExemptFromSmsCombo() {
        val perms = setOf("android.permission.READ_SMS", "android.permission.INTERNET")
        assertNull(ScanThresholds.comboDanger(app(), signals(granted = perms, defaultSms = true)))
    }

    @Test
    fun accessibilityPlusOverlayIsHigh() {
        val danger = ScanThresholds.comboDanger(
            app(),
            signals(accessibility = true, overlay = true),
        )
        assertEquals(DangerSeverity.HIGH, danger?.severity)
        assertTrue(danger!!.evidence.contains("accessibility-overlay"))
    }

    @Test
    fun adminPlusInternetIsHigh() {
        val danger = ScanThresholds.comboDanger(
            app(),
            signals(granted = setOf("android.permission.INTERNET"), admin = true),
        )
        assertEquals(DangerSeverity.HIGH, danger?.severity)
    }

    @Test
    fun backgroundLocationPlusMicIsHigh() {
        val danger = ScanThresholds.comboDanger(
            app(),
            signals(
                granted = setOf(
                    "android.permission.ACCESS_BACKGROUND_LOCATION",
                    "android.permission.RECORD_AUDIO",
                ),
            ),
        )
        assertEquals(DangerSeverity.HIGH, danger?.severity)
    }

    @Test
    fun listenerPlusInternetIsMedium() {
        val danger = ScanThresholds.comboDanger(
            app(),
            signals(granted = setOf("android.permission.INTERNET"), listener = true),
        )
        assertEquals(DangerSeverity.MEDIUM, danger?.severity)
    }

    @Test
    fun cleanPermissionsProduceNoCombo() {
        assertNull(ScanThresholds.comboDanger(app(), signals(granted = setOf("android.permission.INTERNET"))))
        assertNull(ScanThresholds.comboDanger(app(), signals()))
    }

    // -- Hidden / sideloaded -------------------------------------------------------

    @Test
    fun hiddenUserAppIsMedium() {
        assertEquals(
            DangerSeverity.MEDIUM,
            ScanThresholds.hiddenDanger(app(hasLauncher = false))?.severity,
        )
        assertNull(ScanThresholds.hiddenDanger(app(hasLauncher = true)))
        assertNull(ScanThresholds.hiddenDanger(app(system = true, hasLauncher = false)))
    }

    @Test
    fun sideloadedWithSensitivePermissionIsMedium() {
        val sideloaded = app(installer = null)
        val danger = ScanThresholds.sideloadedDanger(
            sideloaded,
            signals(granted = setOf("android.permission.CAMERA")),
        )
        assertEquals(DangerSeverity.MEDIUM, danger?.severity)
    }

    @Test
    fun sideloadedWithoutSensitiveAccessIsNotFlagged() {
        assertNull(
            ScanThresholds.sideloadedDanger(
                app(installer = "com.example.store"),
                signals(granted = setOf("android.permission.INTERNET")),
            ),
        )
    }

    @Test
    fun playStoreAppWithSensitivePermissionIsNotSideloadRisk() {
        assertNull(
            ScanThresholds.sideloadedDanger(
                app(installer = "com.android.vending"),
                signals(granted = setOf("android.permission.READ_SMS")),
            ),
        )
    }

    // -- Excess notifications -------------------------------------------------------

    @Test
    fun excessNotificationsBoundaries() {
        assertNull(ScanThresholds.excessNotificationsDanger(app(), 100.0, 300.0))
        assertNotNull(ScanThresholds.excessNotificationsDanger(app(), 100.1, null))
        assertNotNull(ScanThresholds.excessNotificationsDanger(app(), null, 300.1))
        assertNull(ScanThresholds.excessNotificationsDanger(app(), null, null))
        assertEquals(
            DangerSeverity.MEDIUM,
            ScanThresholds.excessNotificationsDanger(app(), 500.0, null)?.severity,
        )
    }

    // -- Excess background data ------------------------------------------------------

    @Test
    fun excessBgDataRequiresShareOrUnused() {
        val now = 1_800_000_000_000L
        val mb = 1024L * 1024
        // Below 50 MB never flags.
        assertNull(ScanThresholds.excessBgDataDanger(app(), 49 * mb, 50 * mb, now - 10 * 86_400_000L, now))
        // 60 MB with 60% share and recently used → no flag.
        assertNull(ScanThresholds.excessBgDataDanger(app(), 60 * mb, 100 * mb, now - 86_400_000L, now))
        // 60 MB with 70% share → flag.
        assertNotNull(ScanThresholds.excessBgDataDanger(app(), 70 * mb, 100 * mb, now - 86_400_000L, now))
        // 60 MB, low share, but unused for 3+ days → flag.
        assertNotNull(ScanThresholds.excessBgDataDanger(app(), 60 * mb, 200 * mb, now - 3 * 86_400_000L, now))
        // Unknown share + unknown last-used → insufficient evidence.
        assertNull(ScanThresholds.excessBgDataDanger(app(), 60 * mb, null, null, now))
        // Unknown data → no flag.
        assertNull(ScanThresholds.excessBgDataDanger(app(), null, null, null, now))
    }

    // -- Excess background battery -----------------------------------------------------

    @Test
    fun excessBgBatteryGating() {
        val now = 1_800_000_000_000L
        val unused = now - 4 * 86_400_000L
        val used = now - 86_400_000L
        // Wakelock 60 + rare bucket → flag.
        assertNotNull(
            ScanThresholds.excessBgBatteryDanger(app(), 60.0, null, false, 40, used, now),
        )
        // Wakelock 59 → no flag.
        assertNull(
            ScanThresholds.excessBgBatteryDanger(app(), 59.0, null, false, 40, unused, now),
        )
        // Alarms 500 + unused → flag.
        assertNotNull(
            ScanThresholds.excessBgBatteryDanger(app(), null, 500.0, false, 10, unused, now),
        )
        // Whitelisted by user → never flag.
        assertNull(
            ScanThresholds.excessBgBatteryDanger(app(), 120.0, 900.0, true, 45, unused, now),
        )
        // Heavy but actively used and active bucket → no flag.
        assertNull(
            ScanThresholds.excessBgBatteryDanger(app(), 120.0, null, false, 10, used, now),
        )
        // No battery detail → no flag.
        assertNull(
            ScanThresholds.excessBgBatteryDanger(app(), null, null, false, 45, unused, now),
        )
    }

    // -- Device posture ------------------------------------------------------------------

    @Test
    fun patchAgeComputation() {
        val today = LocalDate.of(2026, 12, 7)
        assertEquals(90, ScanThresholds.patchAgeDays("2026-09-08", today))
        assertEquals(91, ScanThresholds.patchAgeDays("2026-09-07", today))
        assertNull(ScanThresholds.patchAgeDays("not-a-date", today))
        assertNull(ScanThresholds.patchAgeDays("", today))
    }

    @Test
    fun postureDangersAreLow() {
        val posture = DevicePosture(
            adbEnabled = true,
            securityPatch = "2026-08-01",
            patchAgeDays = 128,
            buildTags = "release-keys",
            httpProxyConfigured = false,
            sdkInt = 36,
        )
        val dangers = ScanThresholds.postureDangers(posture)
        assertEquals(2, dangers.size)
        assertTrue(dangers.all { it.severity == DangerSeverity.LOW })
        assertTrue(dangers.all { it.app == null })
    }

    @Test
    fun freshPatchAndNoAdbProduceNoPostureDangers() {
        val posture = DevicePosture(
            adbEnabled = false,
            securityPatch = "2026-11-05",
            patchAgeDays = 32,
            buildTags = "release-keys",
            httpProxyConfigured = false,
            sdkInt = 36,
        )
        assertTrue(ScanThresholds.postureDangers(posture).isEmpty())
        // Exactly 90 days is not "older than 90".
        assertTrue(
            ScanThresholds.postureDangers(posture.copy(patchAgeDays = 90)).isEmpty(),
        )
    }
}
