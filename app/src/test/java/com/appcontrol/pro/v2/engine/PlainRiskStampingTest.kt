package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.DangerKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.4 Worker D: permission warnings carry structured
 * [com.appcontrol.pro.v2.domain.PermissionRiskInfo] (purpose,
 * driving permissions, combo keys) so the UI can explain them
 * in plain language without parsing technical evidence.
 */
class PlainRiskStampingTest {

    private fun app(pkg: String, label: String, system: Boolean = false): AppRef = AppRef(
        packageName = pkg, label = label, uid = 10123, isSystem = system,
        versionCode = 1, installer = "com.android.vending",
        firstInstallMs = 0, lastUpdateMs = 0, hasLauncher = true,
    )

    private fun signals(
        pkg: String,
        granted: Set<String>,
        overlay: Boolean = false,
        accessibility: Boolean = false,
        canInstall: Boolean = false,
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = accessibility,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = overlay,
        canInstallPackages = canInstall,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = "digest-$pkg",
        previousSigningDigest = null,
        sourceDir = "/data/app/$pkg/base.apk",
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
    )

    @Test
    fun comboDangerStampsRiskInfo() {
        val pkg = "com.example.gallery"
        val danger = ScanThresholds.comboDanger(
            app(pkg, "Gallery"),
            signals(
                pkg,
                granted = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                ),
                overlay = true,
                canInstall = true,
            ),
        )
        assertNotNull("combo danger expected", danger)
        val risk = danger!!.permissionRisk
        assertNotNull("permissionRisk stamped", risk)
        assertTrue(
            "overlay drives the warning: ${risk!!.drivingPermissions}",
            "android.permission.SYSTEM_ALERT_WINDOW" in risk.drivingPermissions,
        )
        assertTrue(
            "install-apps drives the warning: ${risk.drivingPermissions}",
            "android.permission.REQUEST_INSTALL_PACKAGES" in risk.drivingPermissions,
        )
        assertTrue("purpose key present", risk.purposeKey.isNotBlank())
    }

    @Test
    fun comboDangerStampsComboKeys() {
        val pkg = "com.example.smsleak"
        val danger = ScanThresholds.comboDanger(
            app(pkg, "SmsLeak"),
            signals(
                pkg,
                granted = setOf(
                    "android.permission.READ_SMS",
                    "android.permission.INTERNET",
                ),
            ),
        )
        assertNotNull(danger)
        assertTrue(
            "sms-internet combo stamped: ${danger!!.permissionRisk?.comboKeys}",
            "sms-internet" in danger.permissionRisk!!.comboKeys,
        )
    }

    @Test
    fun accessibilityDangerStampsRiskInfo() {
        val pkg = "com.example.helper"
        val dangers = ScanThresholds.accessibilityDangers(
            enabledPackages = setOf(pkg),
            appsByPkg = mapOf(pkg to app(pkg, "Helper")),
            overlayPackages = setOf(pkg),
        )
        assertEquals(1, dangers.size)
        val risk = dangers.first().permissionRisk
        assertNotNull(risk)
        assertEquals(
            listOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ),
            risk!!.drivingPermissions,
        )
        assertEquals(listOf("accessibility-overlay"), risk.comboKeys)
        assertEquals(DangerKind.ACCESSIBILITY_ACTIVE, dangers.first().kind)
    }

    @Test
    fun escalatedFlaggedDangerCarriesComboRisk() {
        val pkg = "com.example.chatty"
        val appRef = app(pkg, "Chatty")
        val combo = ScanThresholds.comboDanger(
            appRef,
            signals(
                pkg,
                granted = setOf("android.permission.RECORD_AUDIO"),
                overlay = true,
            ),
        )
        assertNotNull(combo)
        val flagged = ScanThresholds.flaggedDanger(
            appRef,
            countries = setOf("CN"),
            destinations = listOf("api.example.cn"),
            totalBytes = 4096,
        )
        val escalated = ScanThresholds.escalateFlaggedWithCombo(listOf(flagged, combo!!))
            .first { it.kind == DangerKind.FLAGGED_COUNTRY }
        assertNotNull(
            "escalated flagged danger carries combo risk facts",
            escalated.permissionRisk,
        )
    }

    @Test
    fun historyCodecRoundTripsRiskInfo() {
        val entry = DangerHistoryEntry.from(
            ScanThresholds.comboDanger(
                app("com.example.gallery", "Gallery"),
                signals(
                    "com.example.gallery",
                    granted = setOf(
                        "android.permission.SYSTEM_ALERT_WINDOW",
                        "android.permission.REQUEST_INSTALL_PACKAGES",
                    ),
                    overlay = true,
                    canInstall = true,
                ),
            )!!,
            nowMs = 1_800_000_000_000L,
        )
        val decoded = DangerHistoryCodec.decode(
            DangerHistoryCodec.encode(listOf(entry)),
        ).single()
        assertEquals(entry.permissionRisk, decoded.permissionRisk)
        assertEquals(entry.permissionRisk, decoded.toDanger().permissionRisk)
    }
    @Test
    fun inactiveOverlayStampedButNeverDriving() {
        // Audit B3: overlay flag-granted but AppOps off. The
        // warning is driven by install-packages only; overlay is
        // stamped inactive for the details distinction.
        val pkg = "com.example.gallery2"
        val danger = ScanThresholds.comboDanger(
            app(pkg, "Gallery2"),
            signals(
                pkg,
                granted = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                ),
                overlay = false,
                canInstall = true,
            ),
        )
        assertNotNull("install-driven danger expected", danger)
        val risk = danger!!.permissionRisk!!
        assertTrue(
            "overlay must not drive: ${risk.drivingPermissions}",
            "android.permission.SYSTEM_ALERT_WINDOW" !in risk.drivingPermissions,
        )
        assertTrue(
            "install drives: ${risk.drivingPermissions}",
            "android.permission.REQUEST_INSTALL_PACKAGES" in risk.drivingPermissions,
        )
        assertEquals(
            listOf("android.permission.SYSTEM_ALERT_WINDOW"),
            risk.inactivePermissions,
        )
    }

    @Test
    fun availableActionKeysStampedBestFirst() {
        val pkg = "com.example.gallery3"
        val danger = ScanThresholds.comboDanger(
            app(pkg, "Gallery3"),
            signals(
                pkg,
                granted = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                ),
                overlay = true,
                canInstall = true,
            ),
        )
        assertNotNull(danger)
        val risk = danger!!.permissionRisk!!
        assertTrue(
            "actionable permissions stamped: ${risk.actionablePermissions}",
            risk.actionablePermissions.isNotEmpty(),
        )
        assertTrue(
            "best action stamped: ${risk.bestActionKey}",
            risk.bestActionKey != null,
        )
        assertTrue(
            "available actions stamped: ${risk.availableActionKeys}",
            risk.availableActionKeys.isNotEmpty(),
        )
        assertEquals(
            "best action is first available",
            risk.bestActionKey,
            risk.availableActionKeys.first(),
        )
    }

}
