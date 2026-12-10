package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Install-scan contract (v2.1.4 Worker M): classification,
 * primary-finding order, fresh/update derivation, the
 * always-notify decision, and the island event priorities
 * Worker K consumes.
 */
class InstallScanLogicTest {

    private fun danger(
        id: String,
        kind: DangerKind,
        severity: DangerSeverity,
    ): Danger = Danger(
        id = id,
        app = null,
        kind = kind,
        severity = severity,
        title = id,
        reason = "reason",
        evidence = "evidence",
        action = null,
    )

    private val malware = danger(
        "offline-malware-1", DangerKind.OFFLINE_MALWARE, DangerSeverity.MEDIUM,
    )
    private val warningHigh = danger(
        "combo-1", DangerKind.SENSITIVE_COMBO, DangerSeverity.HIGH,
    )
    private val warningLow = danger(
        "combo-2", DangerKind.SENSITIVE_COMBO, DangerSeverity.LOW,
    )

    @Test
    fun classifySafeWarningMalware() {
        assertEquals(
            InstallOutcome.SAFE, InstallScanLogic.classify(emptyList()),
        )
        assertEquals(
            InstallOutcome.RISKY_WARNING,
            InstallScanLogic.classify(listOf(warningHigh)),
        )
        assertEquals(
            InstallOutcome.MALWARE,
            InstallScanLogic.classify(listOf(warningHigh, malware)),
        )
        // Strong feed match is malware; weak feed hit stays warning.
        assertEquals(
            InstallOutcome.MALWARE,
            InstallScanLogic.classify(
                listOf(
                    danger(
                        "feedmatch-1", DangerKind.NETWORK_THREAT_FEED,
                        DangerSeverity.HIGH,
                    ),
                ),
            ),
        )
        assertEquals(
            InstallOutcome.RISKY_WARNING,
            InstallScanLogic.classify(
                listOf(
                    danger(
                        "feedmatch-2", DangerKind.NETWORK_THREAT_FEED,
                        DangerSeverity.MEDIUM,
                    ),
                ),
            ),
        )
    }

    @Test
    fun primaryDangerIsMalwareFirstThenSeverity() {
        assertNull(InstallScanLogic.primaryDanger(emptyList()))
        assertEquals(
            malware.id,
            InstallScanLogic.primaryDanger(
                listOf(warningHigh, malware, warningLow),
            )?.id,
        )
        assertEquals(
            warningHigh.id,
            InstallScanLogic.primaryDanger(listOf(warningLow, warningHigh))?.id,
        )
        assertEquals(
            listOf(malware.id, warningHigh.id, warningLow.id),
            InstallScanLogic.orderedDangerIds(
                listOf(warningLow, malware, warningHigh),
            ),
        )
    }

    @Test
    fun islandEventCarriesPriorityContract() {
        val safe = InstallScanLogic.islandEvent(
            packageName = "com.example.app",
            appLabel = "Example",
            kind = InstallKind.FRESH_INSTALL,
            visibleDangers = emptyList(),
            checkedAtMs = 123L,
        )
        assertEquals(InstallOutcome.SAFE, safe.outcome)
        assertEquals(InstallScanIslandEvent.PRIORITY_SAFE, safe.islandPriority)
        assertNull(safe.primaryDangerId)
        assertTrue(safe.dangerIds.isEmpty())
        assertEquals(0, safe.threatsFound)

        val warning = InstallScanLogic.islandEvent(
            packageName = "com.example.app",
            appLabel = "Example",
            kind = InstallKind.UPDATE,
            visibleDangers = listOf(warningLow, warningHigh),
            checkedAtMs = 124L,
        )
        assertEquals(InstallOutcome.RISKY_WARNING, warning.outcome)
        assertEquals(InstallScanIslandEvent.PRIORITY_WARNING, warning.islandPriority)
        assertEquals(warningHigh.id, warning.primaryDangerId)
        assertEquals(2, warning.threatsFound)

        val malwareEvent = InstallScanLogic.islandEvent(
            packageName = "com.example.app",
            appLabel = "Example",
            kind = InstallKind.UPDATE,
            visibleDangers = listOf(warningHigh, malware),
            checkedAtMs = 125L,
        )
        assertEquals(InstallOutcome.MALWARE, malwareEvent.outcome)
        assertEquals(InstallScanIslandEvent.PRIORITY_MALWARE, malwareEvent.islandPriority)
        assertEquals(malware.id, malwareEvent.primaryDangerId)
        assertEquals(listOf(malware.id, warningHigh.id), malwareEvent.dangerIds)
    }

    @Test
    fun deriveKindFromSnapshotKnowledge() {
        assertEquals(
            InstallKind.FRESH_INSTALL,
            InstallScanLogic.deriveKind(
                hadPreviousSnapshot = false,
                versionChanged = false,
                permissionOnly = false,
            ),
        )
        assertEquals(
            InstallKind.UPDATE,
            InstallScanLogic.deriveKind(
                hadPreviousSnapshot = true,
                versionChanged = true,
                permissionOnly = false,
            ),
        )
        assertEquals(
            InstallKind.PERMISSION_CHANGE,
            InstallScanLogic.deriveKind(
                hadPreviousSnapshot = true,
                versionChanged = false,
                permissionOnly = false,
            ),
        )
        assertEquals(
            InstallKind.PERMISSION_CHANGE,
            InstallScanLogic.deriveKind(
                hadPreviousSnapshot = false,
                versionChanged = true,
                permissionOnly = true,
            ),
        )
    }

    @Test
    fun kindForBroadcastDistinguishesFreshAndUpdate() {
        assertEquals(
            InstallKind.UPDATE,
            InstallScanLogic.kindForBroadcast(
                PackageChangeDecision.ACTION_PACKAGE_ADDED, replacing = true,
            ),
        )
        assertEquals(
            InstallKind.UPDATE,
            InstallScanLogic.kindForBroadcast(
                PackageChangeDecision.ACTION_PACKAGE_REPLACED, replacing = false,
            ),
        )
        assertEquals(
            InstallKind.FRESH_INSTALL,
            InstallScanLogic.kindForBroadcast(
                PackageChangeDecision.ACTION_PACKAGE_ADDED, replacing = false,
            ),
        )
        assertEquals(
            InstallKind.UNKNOWN,
            InstallScanLogic.kindForBroadcast(null, replacing = false),
        )
        assertEquals(
            InstallKind.UNKNOWN,
            InstallScanLogic.kindForBroadcast(
                "android.intent.action.PACKAGE_REMOVED", replacing = false,
            ),
        )
    }

    @Test
    fun alwaysNotifyDecision() {
        assertEquals(
            InstallNotifyDecision.POST_SAFE,
            InstallNotifyPolicy.decide(InstallOutcome.SAFE, 0, true),
        )
        assertEquals(
            InstallNotifyDecision.DANGER_ALREADY_POSTED,
            InstallNotifyPolicy.decide(InstallOutcome.MALWARE, 1, true),
        )
        assertEquals(
            InstallNotifyDecision.POST_STILL_NEEDS_ATTENTION,
            InstallNotifyPolicy.decide(InstallOutcome.RISKY_WARNING, 0, true),
        )
        assertEquals(
            InstallNotifyDecision.SUPPRESSED_BY_USER_SETTING,
            InstallNotifyPolicy.decide(InstallOutcome.SAFE, 0, false),
        )
        assertEquals(
            InstallNotifyDecision.SUPPRESSED_BY_USER_SETTING,
            InstallNotifyPolicy.decide(InstallOutcome.MALWARE, 3, false),
        )
    }

    @Test
    fun installKindFromStoredRoundTrips() {
        for (kind in InstallKind.entries) {
            assertEquals(kind, InstallKind.fromStored(kind.name))
        }
        assertEquals(InstallKind.UNKNOWN, InstallKind.fromStored(null))
        assertEquals(InstallKind.UNKNOWN, InstallKind.fromStored(""))
        assertEquals(InstallKind.UNKNOWN, InstallKind.fromStored("bogus"))
    }
}
