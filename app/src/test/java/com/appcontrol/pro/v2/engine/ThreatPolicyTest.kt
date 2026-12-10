package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * System-app threat policy + legitimate-admin allowlist
 * (Jit, 7 Dec 23:59 + 8 Dec 00:00):
 *  - genuine system apps: permission/behavior findings suppressed,
 *    malware fingerprints surface as system notices;
 *  - user apps: normal rules; device admin warns;
 *  - Google Find My Device & co.: allowlisted by package + origin
 *    + signer; a spoofed package with the wrong signer is flagged.
 */
class ThreatPolicyTest {

    private fun app(
        pkg: String = "com.example.app",
        system: Boolean = false,
        installer: String? = "com.android.vending",
    ): AppRef = AppRef(
        packageName = pkg,
        label = "Example",
        uid = 10123,
        isSystem = system,
        versionCode = 1L,
        installer = installer,
        firstInstallMs = 0L,
        lastUpdateMs = 0L,
        hasLauncher = true,
    )

    private fun danger(
        kind: DangerKind,
        system: Boolean = false,
        severity: DangerSeverity = DangerSeverity.HIGH,
        pkg: String = "com.example.app",
    ): Danger = Danger(
        id = "d-$pkg",
        app = app(pkg, system),
        kind = kind,
        severity = severity,
        title = "t",
        reason = "r",
        evidence = "e",
        action = null,
    )

    private fun signals(signerSubject: String): AppSignals = AppSignals(
        packageName = "com.google.android.apps.adm",
        grantedPermissions = emptySet(),
        requestedPermissions = emptySet(),
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = true,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = false,
        isDebuggable = false,
        targetSdk = 34,
        hasLauncher = true,
        signingDigest = "abc",
        previousSigningDigest = null,
        sourceDir = null,
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
        signerSubject = signerSubject,
    )

    // -- System-app exclusion -------------------------------------------

    @Test
    fun systemAppBehaviorFindingsSuppressedWithoutShizuku() {
        for (kind in listOf(
            DangerKind.SENSITIVE_COMBO,
            DangerKind.EXCESS_NOTIFICATIONS,
            DangerKind.EXCESS_BG_DATA,
            DangerKind.EXCESS_BG_BATTERY,
            DangerKind.FLAGGED_COUNTRY,
            DangerKind.HIDDEN_APP,
            DangerKind.BEHAVIOR_ANOMALY,
            DangerKind.DEVICE_ADMIN_ACTIVE,
            DangerKind.ACCESSIBILITY_ACTIVE,
        )) {
            assertEquals(
                "$kind on system app",
                ThreatDisposition.SUPPRESS,
                ThreatPolicy.disposition(
                    danger(kind, system = true), shizukuChangeable = false,
                ),
            )
        }
    }

    @Test
    fun systemAppMalwareSurfacesAsNotice() {
        for (kind in listOf(
            DangerKind.OFFLINE_MALWARE,
            DangerKind.KNOWN_SPYWARE,
            DangerKind.KNOWN_STALKERWARE,
        )) {
            assertEquals(
                "$kind on system app",
                ThreatDisposition.SYSTEM_NOTICE,
                ThreatPolicy.disposition(
                    danger(kind, system = true), shizukuChangeable = false,
                ),
            )
        }
        // v2.1.2: disposition follows the threat category — a strong
        // feed match (MALWARE) surfaces as a notice; weak feed hits
        // and DoH-bypass behavior (WARNING) are suppressed like any
        // other non-actionable system-app finding.
        val strongFeed = danger(DangerKind.NETWORK_THREAT_FEED, system = true)
            .copy(id = "feedmatch-com.example.app", severity = DangerSeverity.HIGH)
        assertEquals(
            ThreatDisposition.SYSTEM_NOTICE,
            ThreatPolicy.disposition(strongFeed, shizukuChangeable = false),
        )
        val weakFeed = strongFeed.copy(severity = DangerSeverity.MEDIUM)
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(weakFeed, shizukuChangeable = false),
        )
        val dohBypass = danger(DangerKind.NETWORK_THREAT_FEED, system = true)
            .copy(id = "doh-com.example.app")
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(dohBypass, shizukuChangeable = false),
        )
        val threatListMatch = danger(DangerKind.SIDELOADED_RISK, system = true)
            .copy(id = "threat-com.example.app")
        assertEquals(
            ThreatDisposition.SYSTEM_NOTICE,
            ThreatPolicy.disposition(threatListMatch, shizukuChangeable = false),
        )
    }

    @Test
    fun shizukuMakesSystemFindingsActionable() {
        // v2.1.3 (Jit): core system components are NEVER
        // permission-flagged — permission findings stay suppressed
        // even with Shizuku. Behavior findings remain actionable.
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(
                danger(DangerKind.SENSITIVE_COMBO, system = true),
                shizukuChangeable = true,
            ),
        )
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(
                danger(DangerKind.ACCESSIBILITY_ACTIVE, system = true),
                shizukuChangeable = true,
            ),
        )
        assertEquals(
            ThreatDisposition.SHOW,
            ThreatPolicy.disposition(
                danger(DangerKind.BEHAVIOR_ANOMALY, system = true),
                shizukuChangeable = true,
            ),
        )
        assertEquals(
            ThreatDisposition.SHOW,
            ThreatPolicy.disposition(
                danger(DangerKind.OFFLINE_MALWARE, system = true),
                shizukuChangeable = true,
            ),
        )
    }

    @Test
    fun permissionSeverityCapAtPolicyBoundary() {
        // A CRITICAL permission finding from any producer leaves
        // the policy boundary at HIGH; malware stays CRITICAL.
        val combo = danger(DangerKind.SENSITIVE_COMBO, system = false)
            .copy(severity = DangerSeverity.CRITICAL)
        val malware = danger(DangerKind.OFFLINE_MALWARE, system = false)
            .copy(severity = DangerSeverity.CRITICAL)
        val filtered = ThreatPolicy.filter(listOf(combo, malware), shizukuChangeable = false)
        assertEquals(
            DangerSeverity.HIGH,
            filtered.first { it.kind == DangerKind.SENSITIVE_COMBO }.severity,
        )
        assertEquals(
            DangerSeverity.CRITICAL,
            filtered.first { it.kind == DangerKind.OFFLINE_MALWARE }.severity,
        )
    }

    @Test
    fun userAppsAlwaysShow() {
        for (kind in DangerKind.entries) {
            assertEquals(
                "$kind on user app",
                ThreatDisposition.SHOW,
                ThreatPolicy.disposition(
                    danger(kind, system = false), shizukuChangeable = false,
                ),
            )
        }
    }

    @Test
    fun devicePostureWithoutAppShows() {
        val posture = danger(DangerKind.DEVICE_POSTURE).copy(app = null)
        assertEquals(
            ThreatDisposition.SHOW,
            ThreatPolicy.disposition(posture, shizukuChangeable = false),
        )
    }

    @Test
    fun filterDropsSuppressedKeepsNotices() {
        val dangers = listOf(
            danger(DangerKind.SENSITIVE_COMBO, system = true),
            danger(DangerKind.OFFLINE_MALWARE, system = true),
            danger(DangerKind.SENSITIVE_COMBO, system = false, pkg = "com.user.app"),
        )
        val filtered = ThreatPolicy.filter(dangers, shizukuChangeable = false)
        assertEquals(2, filtered.size)
        assertTrue(filtered.any { it.kind == DangerKind.OFFLINE_MALWARE })
        assertTrue(filtered.any { it.app?.packageName == "com.user.app" })
    }

    // -- Legitimate-admin allowlist -------------------------------------

    @Test
    fun googleFindMyDeviceAllowlistedWithGoogleSigner() {
        assertTrue(
            AdminAllowlist.isAllowlisted(
                packageName = "com.google.android.apps.adm",
                isSystemApp = false,
                installer = "com.android.vending",
                signerSubject = "CN=Android, O=Google Inc., L=Mountain View, C=US",
            ),
        )
    }

    @Test
    fun spoofedPackageWithWrongSignerFlagged() {
        assertFalse(
            AdminAllowlist.isAllowlisted(
                packageName = "com.google.android.apps.adm",
                isSystemApp = false,
                installer = "com.android.vending",
                signerSubject = "CN=Evil, O=Evil Corp, C=XX",
            ),
        )
    }

    @Test
    fun sideloadedImpostorFlaggedEvenWithGoogleSubject() {
        assertFalse(
            AdminAllowlist.isAllowlisted(
                packageName = "com.google.android.apps.adm",
                isSystemApp = false,
                installer = null,
                signerSubject = "CN=Android, O=Google Inc., C=US",
            ),
        )
    }

    @Test
    fun systemAdminComponentAllowlisted() {
        assertTrue(
            AdminAllowlist.isAllowlisted(
                packageName = "com.google.android.gms",
                isSystemApp = true,
                installer = null,
                signerSubject = "CN=Android, O=Google Inc., C=US",
            ),
        )
        // Unreadable signer: system origin alone passes.
        assertTrue(
            AdminAllowlist.isAllowlisted(
                packageName = "com.google.android.gms",
                isSystemApp = true,
                installer = null,
                signerSubject = "",
            ),
        )
    }

    @Test
    fun unknownPackageNeverAllowlisted() {
        assertFalse(
            AdminAllowlist.isAllowlisted(
                packageName = "com.evil.admin",
                isSystemApp = false,
                installer = "com.android.vending",
                signerSubject = "CN=Android, O=Google Inc., C=US",
            ),
        )
    }

    @Test
    fun allowlistOverSignals() {
        val adm = app("com.google.android.apps.adm", system = false)
        assertTrue(
            AdminAllowlist.isAllowlisted(
                adm, signals("CN=Android, O=Google Inc., C=US"),
            ),
        )
        assertFalse(
            AdminAllowlist.isAllowlisted(
                adm, signals("CN=Fake, O=Fake, C=XX"),
            ),
        )
    }

    // -- deviceAdminDangers integration ---------------------------------

    @Test
    fun userAppWithAdminWarnsAllowlistedStaysSilent() {
        val evil = app("com.evil.admin")
        val adm = app("com.google.android.apps.adm")
        val dangers = ScanThresholds.deviceAdminDangers(
            activeAdminPackages = setOf("com.evil.admin", "com.google.android.apps.adm"),
            appsByPkg = mapOf(
                "com.evil.admin" to evil,
                "com.google.android.apps.adm" to adm,
            ),
            isAllowlistedAdmin = { it == "com.google.android.apps.adm" },
        )
        assertEquals(1, dangers.size)
        assertEquals("device-admin-com.evil.admin", dangers.first().id)
        assertEquals(DangerKind.DEVICE_ADMIN_ACTIVE, dangers.first().kind)
    }

    @Test
    fun systemAppWithAdminNeverWarns() {
        val sys = app("com.android.systemadmin", system = true)
        val dangers = ScanThresholds.deviceAdminDangers(
            activeAdminPackages = setOf("com.android.systemadmin"),
            appsByPkg = mapOf("com.android.systemadmin" to sys),
        )
        assertTrue(dangers.isEmpty())
    }
}
