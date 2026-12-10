package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.PermissionRiskInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Two-signal corroboration gate (Jit, 9 Dec 2026): a single
 * weak reason never declares a threat; two matching signals
 * do. Malware matches always declare.
 */
class TwoSignalGateTest {

    private fun app(pkg: String, label: String) = AppRef(
        packageName = pkg, label = label, uid = 10200,
        isSystem = false, versionCode = 1L,
        installer = "com.android.vending",
        firstInstallMs = 0L, lastUpdateMs = 0L, hasLauncher = true,
    )

    private fun danger(
        id: String,
        pkg: String,
        kind: DangerKind,
        driving: List<String> = emptyList(),
        severity: DangerSeverity = DangerSeverity.MEDIUM,
    ) = Danger(
        id = id,
        app = app(pkg, "App $pkg"),
        kind = kind,
        severity = severity,
        title = "t", reason = "r", evidence = "e", action = null,
        permissionRisk = if (driving.isEmpty()) {
            null
        } else {
            PermissionRiskInfo(
                purposeKey = "unknown",
                drivingPermissions = driving,
                comboKeys = emptyList(),
            )
        },
    )

    @Test
    fun notificationExcessAloneBecomesInfoNote() {
        // ZArchiver case (Jit, 12:29 IST): flagged only for
        // sending many notifications — info note, no threat.
        val outcome = TwoSignalGate.apply(
            listOf(
                danger(
                    "notif-com.zarchiver", "com.zarchiver",
                    DangerKind.EXCESS_NOTIFICATIONS,
                ),
            ),
        )
        assertTrue(outcome.dangers.isEmpty())
        assertEquals(1, outcome.infoNotes.size)
        assertEquals(
            DangerKind.EXCESS_NOTIFICATIONS, outcome.infoNotes.single().sourceKind,
        )
        assertEquals(100, ScoreEngine.score(outcome.dangers))
    }

    @Test
    fun notificationsPlusBackgroundDataIsThreat() {
        val outcome = TwoSignalGate.apply(
            listOf(
                danger(
                    "notif-com.chatty", "com.chatty",
                    DangerKind.EXCESS_NOTIFICATIONS,
                ),
                danger(
                    "bgdata-com.chatty", "com.chatty",
                    DangerKind.EXCESS_BG_DATA,
                ),
            ),
        )
        assertEquals(2, outcome.dangers.size)
        assertTrue(outcome.infoNotes.isEmpty())
        assertTrue(ScoreEngine.score(outcome.dangers) < 100)
    }

    @Test
    fun installPlusOverlayPermissionsIsThreat() {
        val outcome = TwoSignalGate.apply(
            listOf(
                danger(
                    "combo-com.sneaky", "com.sneaky",
                    DangerKind.SENSITIVE_COMBO,
                    driving = listOf(
                        "android.permission.REQUEST_INSTALL_PACKAGES",
                        "android.permission.SYSTEM_ALERT_WINDOW",
                    ),
                ),
            ),
        )
        assertEquals(1, outcome.dangers.size)
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun singlePermissionClassAloneBecomesInfoNote() {
        // Overlay only (one class) and SMS+INTERNET (one risky
        // class; INTERNET is not a risky class) stay info.
        val overlayOnly = TwoSignalGate.apply(
            listOf(
                danger(
                    "combo-com.overlay", "com.overlay",
                    DangerKind.SENSITIVE_COMBO,
                    driving = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
                ),
            ),
        )
        assertTrue(overlayOnly.dangers.isEmpty())
        assertEquals(1, overlayOnly.infoNotes.size)

        val smsOnly = TwoSignalGate.apply(
            listOf(
                danger(
                    "combo-com.sms", "com.sms",
                    DangerKind.SENSITIVE_COMBO,
                    driving = listOf("android.permission.READ_SMS"),
                ),
            ),
        )
        assertTrue(smsOnly.dangers.isEmpty())
        assertEquals(1, smsOnly.infoNotes.size)
    }

    @Test
    fun sensitivePermissionsPlusBackgroundActivityIsThreat() {
        val outcome = TwoSignalGate.apply(
            listOf(
                danger(
                    "combo-com.tracker", "com.tracker",
                    DangerKind.SENSITIVE_COMBO,
                    driving = listOf("android.permission.READ_SMS"),
                ),
                danger(
                    "bgbattery-com.tracker", "com.tracker",
                    DangerKind.EXCESS_BG_BATTERY,
                ),
            ),
        )
        assertEquals(2, outcome.dangers.size)
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun malwareMatchAlwaysDeclares() {
        val outcome = TwoSignalGate.apply(
            listOf(
                danger(
                    "malware-com.evil", "com.evil",
                    DangerKind.OFFLINE_MALWARE,
                    severity = DangerSeverity.CRITICAL,
                ),
            ),
        )
        assertEquals(1, outcome.dangers.size)
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun flaggedCountryStaysDecisionSurfaceAndCorroborates() {
        // Flagged-country alone: stays (blocked + decision).
        val flaggedOnly = TwoSignalGate.apply(
            listOf(
                danger(
                    "flagged-com.browser", "com.browser",
                    DangerKind.FLAGGED_COUNTRY,
                ),
            ),
        )
        assertEquals(1, flaggedOnly.dangers.size)

        // Flagged + SMS access: the combo is corroborated.
        val corroborated = TwoSignalGate.apply(
            listOf(
                danger(
                    "flagged-com.spy", "com.spy",
                    DangerKind.FLAGGED_COUNTRY,
                ),
                danger(
                    "combo-com.spy", "com.spy",
                    DangerKind.SENSITIVE_COMBO,
                    driving = listOf("android.permission.READ_SMS"),
                ),
            ),
        )
        assertEquals(2, corroborated.dangers.size)
        assertTrue(corroborated.infoNotes.isEmpty())
    }

    @Test
    fun signalsCountDistinctPermissionClasses() {
        val signals = TwoSignalGate.signalsByPackage(
            listOf(
                danger(
                    "combo-com.multi", "com.multi",
                    DangerKind.SENSITIVE_COMBO,
                    driving = listOf(
                        "android.permission.ACCESS_FINE_LOCATION",
                        "android.permission.ACCESS_COARSE_LOCATION",
                        "android.permission.ACCESS_BACKGROUND_LOCATION",
                        "android.permission.READ_SMS",
                        "android.permission.INTERNET",
                    ),
                ),
            ),
        )
        // Location trio = one class; SMS = second; INTERNET none.
        assertEquals(
            setOf(TwoSignalGate.Signal.PERM_LOCATION, TwoSignalGate.Signal.PERM_SMS),
            signals["com.multi"],
        )
    }
}
