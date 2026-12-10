package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Changeability enumeration (Danger Mode support) + Safe List
 * policy interaction (v2.1.4, Worker E).
 */
class ChangeabilitySurfacesTest {

    private fun app(system: Boolean = false): AppRef = AppRef(
        packageName = "com.example.app", label = "Example", uid = 10123,
        isSystem = system, versionCode = 1,
        installer = if (system) null else "com.android.vending",
        firstInstallMs = 0, lastUpdateMs = 0, hasLauncher = true,
    )

    private fun signals(
        granted: Set<String> = emptySet(),
        requested: Set<String> = granted,
        removable: Set<String> = emptySet(),
        overlay: Boolean = false,
        accessibility: Boolean = false,
        admin: Boolean = false,
        listener: Boolean = false,
        vpnConsent: Boolean = false,
        roles: Set<String> = emptySet(),
        appOpModes: Map<String, Int> = emptyMap(),
        updatedSystemApp: Boolean = false,
    ): AppSignals = AppSignals(
        packageName = "com.example.app",
        grantedPermissions = granted,
        requestedPermissions = requested,
        isAccessibilityEnabled = accessibility,
        isDeviceAdminEnabled = admin,
        isNotificationListenerEnabled = listener,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = "digest",
        previousSigningDigest = null,
        sourceDir = "/data/app/com.example.app/base.apk",
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
        removablePermissions = removable,
        removablePermissionsKnown = true,
        vpnConsentGranted = vpnConsent,
        heldRoles = roles,
        appOpModes = appOpModes,
        isUpdatedSystemApp = updatedSystemApp,
    )

    private fun perms(vararg names: String): Set<String> =
        names.map { "android.permission.$it" }.toSet()

    @Test
    fun catalogIsVersionedBySdk() {
        val sdk26 = SpecialAccessCatalog.forSdk(26).map { it.permission }
        assertTrue("android.permission.SYSTEM_ALERT_WINDOW" in sdk26)
        assertTrue("android.permission.MANAGE_EXTERNAL_STORAGE" !in sdk26)
        val sdk35 = SpecialAccessCatalog.forSdk(35).map { it.permission }
        assertTrue("android.permission.MANAGE_EXTERNAL_STORAGE" in sdk35)
        assertTrue("android.permission.SCHEDULE_EXACT_ALARM" in sdk35)
    }

    @Test
    fun enumerationCoversAllSurfaces() {
        val surfaces = ChangeabilityEnumerator.enumerate(
            app(),
            signals(
                granted = perms("READ_SMS", "INTERNET"),
                requested = perms(
                    "READ_SMS", "INTERNET",
                    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
                    "BIND_VPN_SERVICE",
                ),
                removable = perms("READ_SMS"),
                accessibility = true,
                admin = true,
                vpnConsent = true,
                roles = setOf("android.app.role.SMS"),
                appOpModes = mapOf(
                    "android:run_any_in_background" to AppOpModes.ALLOWED,
                ),
            ),
            DeviceCapabilities(shizukuConnected = true),
            sdkInt = 35,
        )
        val bySurface = surfaces.groupBy { it.surface }
        assertTrue(ChangeabilitySurface.RUNTIME_PERMISSION in bySurface)
        assertTrue(ChangeabilitySurface.SPECIAL_ACCESS in bySurface)
        assertTrue(ChangeabilitySurface.ACCESSIBILITY_SERVICE in bySurface)
        assertTrue(ChangeabilitySurface.DEVICE_ADMIN in bySurface)
        assertTrue(ChangeabilitySurface.VPN_CONSENT in bySurface)
        assertTrue(ChangeabilitySurface.ROLE in bySurface)
        assertTrue(ChangeabilitySurface.APP_OP in bySurface)

        val sms = surfaces.first { it.key == "android.permission.READ_SMS" }
        assertTrue(sms.present && sms.changeable)
        assertEquals(ExecutionPath.AUTO_SHIZUKU, sms.path)
        val a11y = bySurface[ChangeabilitySurface.ACCESSIBILITY_SERVICE]!!.single()
        assertTrue(a11y.present && a11y.changeable)
        assertEquals(ExecutionPath.GUIDED_SETTINGS, a11y.path)
        val admin = bySurface[ChangeabilitySurface.DEVICE_ADMIN]!!.single()
        assertEquals(ExecutionPath.AUTO_SHIZUKU, admin.path)
        val vpn = bySurface[ChangeabilitySurface.VPN_CONSENT]!!.single()
        assertTrue(vpn.present && vpn.changeable)
    }

    @Test
    fun systemSpecialAccessChangeabilityNeedsEvidence() {
        val sig = signals(
            granted = perms("SYSTEM_ALERT_WINDOW", "INTERNET"),
            overlay = true,
        )
        val noShizuku = ChangeabilityEnumerator.enumerate(
            app(system = true), sig, DeviceCapabilities.DEFAULT, sdkInt = 35,
        ).first { it.key == "android.permission.SYSTEM_ALERT_WINDOW" }
        assertTrue(noShizuku.present)
        assertTrue("unconfirmed system toggle is not changeable", !noShizuku.changeable)

        val shizuku = ChangeabilityEnumerator.enumerate(
            app(system = true), sig,
            DeviceCapabilities(shizukuConnected = true), sdkInt = 35,
        ).first { it.key == "android.permission.SYSTEM_ALERT_WINDOW" }
        assertTrue(shizuku.changeable)
        assertEquals(ExecutionPath.AUTO_SHIZUKU, shizuku.path)

        val updated = ChangeabilityEnumerator.enumerate(
            app(system = true), signals(
                granted = perms("SYSTEM_ALERT_WINDOW", "INTERNET"),
                overlay = true, updatedSystemApp = true,
            ),
            DeviceCapabilities.DEFAULT, sdkInt = 35,
        ).first { it.key == "android.permission.SYSTEM_ALERT_WINDOW" }
        assertTrue(updated.changeable)
        assertEquals(ExecutionPath.GUIDED_SETTINGS, updated.path)
    }

    @Test
    fun declaredButDisabledBindingsEnumerateAsNotPresent() {
        val surfaces = ChangeabilityEnumerator.enumerate(
            app(),
            signals(
                requested = perms("BIND_ACCESSIBILITY_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE"),
            ),
            DeviceCapabilities.DEFAULT,
            sdkInt = 35,
        )
        val a11y = surfaces.first {
            it.surface == ChangeabilitySurface.ACCESSIBILITY_SERVICE
        }
        assertTrue(!a11y.present && a11y.changeable)
        val listener = surfaces.first {
            it.surface == ChangeabilitySurface.NOTIFICATION_LISTENER
        }
        assertTrue(!listener.present && listener.changeable)
    }

    // -- Safe List policy -----------------------------------------------------

    private fun danger(
        kind: DangerKind,
        id: String,
        severity: DangerSeverity = DangerSeverity.MEDIUM,
    ): Danger = Danger(
        id = id, app = app(), kind = kind, severity = severity,
        title = "t", reason = "r", evidence = "e", action = null,
    )

    @Test
    fun safeListedPermissionFindingBecomesInfoNote() {
        val combo = danger(DangerKind.SENSITIVE_COMBO, "combo-com.example.app")
        val outcome = SafeListPolicy.apply(listOf(combo)) { it == "com.example.app" }
        assertTrue(outcome.dangers.isEmpty())
        assertEquals(1, outcome.infoNotes.size)
        assertEquals("info-safelist-combo-com.example.app", outcome.infoNotes.single().id)
        // No danger → no score deduction.
        assertEquals(100, ScoreEngine.score(outcome.dangers))
    }

    @Test
    fun safeListNeverHidesMalware() {
        val malware = danger(
            DangerKind.OFFLINE_MALWARE, "offline-com.example.app",
            DangerSeverity.CRITICAL,
        )
        val outcome = SafeListPolicy.apply(listOf(malware)) { true }
        assertEquals(listOf(malware), outcome.dangers)
        assertTrue(outcome.infoNotes.isEmpty())
        assertEquals(40, ScoreEngine.score(outcome.dangers))
    }

    @Test
    fun safeListKeepsNetworkAndIntegrityFindings() {
        val flagged = danger(DangerKind.FLAGGED_COUNTRY, "flagged-com.example.app")
        val certDrift = danger(DangerKind.SIDELOADED_RISK, "certdrift-com.example.app")
        val sideloadPerms = danger(DangerKind.SIDELOADED_RISK, "sideload-com.example.app")
        val outcome = SafeListPolicy.apply(
            listOf(flagged, certDrift, sideloadPerms),
        ) { true }
        assertEquals(setOf(flagged, certDrift), outcome.dangers.toSet())
        assertEquals(1, outcome.infoNotes.size)
        assertEquals(DangerKind.SIDELOADED_RISK, outcome.infoNotes.single().sourceKind)
    }

    @Test
    fun unlistedAppsUnchanged() {
        val combo = danger(DangerKind.SENSITIVE_COMBO, "combo-com.example.app")
        val outcome = SafeListPolicy.apply(listOf(combo)) { false }
        assertEquals(listOf(combo), outcome.dangers)
        assertTrue(outcome.infoNotes.isEmpty())
    }
}
