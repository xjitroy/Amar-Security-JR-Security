package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.PermissionRiskInfo
import com.appcontrol.pro.v2.domain.SystemAppClass
import com.appcontrol.pro.v2.vpnmode.DashboardDestination
import com.appcontrol.pro.v2.vpnmode.DestinationStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Jit's standing rule, re-stated 9 Dec 2026 16:24 IST:
 * native system apps are NEVER malicious/threat for
 * sensitive permissions alone; any TWO faults/signals →
 * shown, permission alone → never shown. Only a real
 * malware-database finding surfaces a native system app.
 * Country-blocked traffic from a system app is a blocked
 * NETWORK event — the app itself is not labeled malicious
 * for its permissions.
 */
class NativeSystemStandingRuleTest {

    private fun nativeSystemApp() = AppRef(
        packageName = "com.android.phone",
        label = "Phone Services",
        uid = 1001,
        isSystem = true,
        versionCode = 1L,
        installer = null,
        firstInstallMs = 0L, lastUpdateMs = 0L, hasLauncher = false,
    )

    private fun permissionDanger(
        app: AppRef,
        driving: List<String>,
    ) = Danger(
        id = "combo-${app.packageName}",
        app = app,
        kind = DangerKind.SENSITIVE_COMBO,
        severity = DangerSeverity.MEDIUM,
        title = "t", reason = "r", evidence = "e", action = null,
        permissionRisk = PermissionRiskInfo(
            purposeKey = "unknown",
            drivingPermissions = driving,
            comboKeys = emptyList(),
        ),
    )

    @Test
    fun nativeSystemAppClassifiedCore() {
        val app = nativeSystemApp()
        val systemClass = SystemAppClassifier.classOf(app, null)
        assertTrue(
            "native platform component must be core-class, was $systemClass",
            systemClass == SystemAppClass.AOSP_CORE ||
                systemClass == SystemAppClass.GOOGLE_SYSTEM,
        )
    }

    @Test
    fun nativeSystemPermissionsAloneNeverThreat() {
        // Permission signal alone: demoted to an info note —
        // no threat listing, no deduction, not a Review
        // either (the gate output feeds Threats/Review
        // surfaces). Multi-class permission findings on core
        // apps are suppressed even earlier by the scan engine
        // (CoreSystemRegressionTest covers that layer).
        val app = nativeSystemApp()
        val dangers = listOf(
            permissionDanger(
                app,
                listOf("android.permission.READ_CONTACTS"),
            ),
        )
        val outcome = TwoSignalGate.apply(dangers)
        assertTrue(
            "permissions alone must not declare a threat: ${outcome.dangers}",
            outcome.dangers.isEmpty(),
        )
        assertEquals(1, outcome.infoNotes.size)
    }

    @Test
    fun nativeSystemMalwareMatchStillDeclares() {
        val app = nativeSystemApp()
        val malware = Danger(
            id = "malware-${app.packageName}",
            app = app,
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            title = "t", reason = "r", evidence = "e", action = null,
        )
        val outcome = TwoSignalGate.apply(listOf(malware))
        assertEquals(listOf(malware), outcome.dangers)
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun actionableAppPermissionsOnlyIsInfoNote() {
        val userApp = AppRef(
            packageName = "com.example.userapp",
            label = "User App",
            uid = 10200,
            isSystem = false,
            versionCode = 1L,
            installer = "com.android.vending",
            firstInstallMs = 0L, lastUpdateMs = 0L, hasLauncher = true,
        )
        val outcome = TwoSignalGate.apply(
            listOf(
                permissionDanger(
                    userApp,
                    listOf("android.permission.CAMERA"),
                ),
            ),
        )
        assertTrue(outcome.dangers.isEmpty())
        assertEquals(1, outcome.infoNotes.size)
    }

    @Test
    fun twoCorroboratingSignalsAreShown() {
        val userApp = AppRef(
            packageName = "com.example.userapp",
            label = "User App",
            uid = 10200,
            isSystem = false,
            versionCode = 1L,
            installer = "com.android.vending",
            firstInstallMs = 0L, lastUpdateMs = 0L, hasLauncher = true,
        )
        val perm = permissionDanger(
            userApp,
            listOf(
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ),
        )
        val outcome = TwoSignalGate.apply(listOf(perm))
        assertEquals(listOf(perm), outcome.dangers)
    }

    @Test
    fun countryBlockedSystemTrafficIsNetworkEventNotAppThreat() {
        // A blocked destination for a native system app is a
        // Threat-class NETWORK event (actually blocked), and
        // the scan side stays empty for permissions — the two
        // labelings never mix.
        val destination = DashboardDestination(
            host = "example.cn",
            ip = "203.0.113.7",
            countryCode = "CN",
            status = DestinationStatus.BLOCKED,
            bytesLabel = "1 KB",
            lastSeenLabel = "now",
            viaTunnel = false,
            decision = com.appcontrol.pro.v2.vpnmode.DestinationDecision.BLOCK,
        )
        assertTrue(destination.isThreat)
        assertTrue(!destination.isReview)
        val app = nativeSystemApp()
        val scanOutcome = TwoSignalGate.apply(
            listOf(
                permissionDanger(
                    app,
                    listOf("android.permission.READ_CONTACTS"),
                ),
            ),
        )
        assertTrue(
            "the app itself is not labeled a threat for permissions",
            scanOutcome.dangers.isEmpty(),
        )
    }
}
