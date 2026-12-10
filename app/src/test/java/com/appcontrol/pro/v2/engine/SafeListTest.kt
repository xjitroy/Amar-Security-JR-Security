package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Safe List semantics (v2.1.4, Worker J): every transition is
 * tested explicitly — add / re-add / remove / update /
 * uninstall / malware-override — plus the score contract
 * (permission finding on a safe-listed app = info only, no
 * deduction; malware = full deduction) and the query API
 * Worker D (cards) and Worker I (History) consume.
 * Plain JVM tests: org.json comes from the test classpath.
 */
class SafeListTest {

    private fun entry(
        pkg: String,
        label: String = pkg,
        addedAtMs: Long = 1_000L,
        isSystem: Boolean = false,
    ): SafeListEntry = SafeListEntry(
        packageName = pkg,
        labelAtAdd = label,
        isSystemApp = isSystem,
        addedAtMs = addedAtMs,
    )

    private fun app(pkg: String, label: String = pkg): AppRef = AppRef(
        packageName = pkg, label = label, uid = 10123, isSystem = false,
        versionCode = 1, installer = "com.android.vending",
        firstInstallMs = 0, lastUpdateMs = 0, hasLauncher = true,
    )

    private fun danger(
        id: String,
        kind: DangerKind,
        severity: DangerSeverity = DangerSeverity.HIGH,
        pkg: String? = "com.example.app",
    ): Danger = Danger(
        id = id,
        app = pkg?.let { app(it) },
        kind = kind,
        severity = severity,
        title = "Title $id",
        reason = "Reason",
        evidence = "Evidence",
        action = DangerAction.REVOKE_PERMISSIONS,
    )

    // -----------------------------------------------------------------
    // Add / re-add / remove transitions
    // -----------------------------------------------------------------

    @Test
    fun addCreatesEntryAndReAddRefreshesLabelKeepingAddTime() {
        val added = SafeListLogic.add(emptyList(), entry("com.a", "A", 100L))
        assertEquals(1, added.size)
        assertTrue(SafeListLogic.isSafeListed("com.a", added))

        // Update transition: same package, new label → one entry,
        // label refreshed, original add time kept.
        val updated = SafeListLogic.add(added, entry("com.a", "A Renamed", 500L))
        assertEquals(1, updated.size)
        assertEquals("A Renamed", updated.single().labelAtAdd)
        assertEquals(100L, updated.single().addedAtMs)
        assertEquals(setOf("com.a"), SafeListLogic.packagesOf(updated))
    }

    @Test
    fun addRefusesFunctionalNecessitiesAndBlankPackages() {
        val base = SafeListLogic.add(emptyList(), entry("com.a"))
        assertEquals(
            base,
            SafeListLogic.add(base, entry(DangerModePlanner.SELF_PACKAGE)),
        )
        assertEquals(
            base,
            SafeListLogic.add(base, entry(DangerModePlanner.SHIZUKU_PACKAGE)),
        )
        assertEquals(base, SafeListLogic.add(base, entry("")))
        assertFalse(SafeListLogic.isListable(DangerModePlanner.SELF_PACKAGE))
        assertFalse(SafeListLogic.isListable(DangerModePlanner.SHIZUKU_PACKAGE))
        assertTrue(SafeListLogic.isListable("com.a"))
    }

    @Test
    fun removeDropsEntryAndUnknownPackageIsNoOp() {
        val list = SafeListLogic.add(
            SafeListLogic.add(emptyList(), entry("com.a")),
            entry("com.b"),
        )
        val removed = SafeListLogic.remove(list, "com.a")
        assertEquals(listOf("com.b"), removed.map { it.packageName })
        assertEquals(removed, SafeListLogic.remove(removed, "com.unknown"))
        assertFalse(SafeListLogic.isSafeListed("com.a", removed))
    }

    // -----------------------------------------------------------------
    // Uninstall / reinstall transitions
    // -----------------------------------------------------------------

    @Test
    fun uninstallPartitionsEntryAsRemovedAndReinstallReactivates() {
        val list = listOf(entry("com.a"), entry("com.b"))
        val (installed, removed) = SafeListLogic.partitionInstalled(
            list, setOf("com.a"),
        )
        assertEquals(listOf("com.a"), installed.map { it.packageName })
        assertEquals(listOf("com.b"), removed.map { it.packageName })
        // Reinstall: the same entry matches again with no action.
        val (installedAgain, removedAgain) = SafeListLogic.partitionInstalled(
            list, setOf("com.a", "com.b"),
        )
        assertEquals(2, installedAgain.size)
        assertTrue(removedAgain.isEmpty())
        // Explicit cleanup drops uninstalled entries only.
        assertEquals(
            listOf("com.a"),
            SafeListLogic.pruneUninstalled(list, setOf("com.a"))
                .map { it.packageName },
        )
    }

    // -----------------------------------------------------------------
    // Codec / persistence semantics
    // -----------------------------------------------------------------

    @Test
    fun codecRoundTripsAndCorruptStoreDecodesEmpty() {
        val list = listOf(
            entry("com.a", "App A", 111L),
            entry("com.b", "App B", 222L, isSystem = true),
        )
        assertEquals(list, SafeListCodec.decode(SafeListCodec.encode(list)))
        assertEquals(emptyList<SafeListEntry>(), SafeListCodec.decode(null))
        assertEquals(emptyList<SafeListEntry>(), SafeListCodec.decode(""))
        assertEquals(
            emptyList<SafeListEntry>(),
            SafeListCodec.decode("{not json"),
        )
        // Duplicate packages collapse to one entry.
        val dupJson = SafeListCodec.encode(listOf(entry("com.a"), entry("com.a")))
        assertEquals(1, SafeListCodec.decode(dupJson).size)
    }

    // -----------------------------------------------------------------
    // Finding treatment (malware-override + info-only contract)
    // -----------------------------------------------------------------

    @Test
    fun permissionFindingOnSafeListedAppIsInfoOnly() {
        val safe = setOf("com.example.app")
        assertEquals(
            SafeListTreatment.INFO_ONLY,
            SafeListQuery.treatmentFor(
                danger("combo-com.example.app", DangerKind.SENSITIVE_COMBO),
                safe,
            ),
        )
        assertEquals(
            SafeListTreatment.INFO_ONLY,
            SafeListQuery.treatmentFor(
                danger("accessibility-com.example.app", DangerKind.ACCESSIBILITY_ACTIVE),
                safe,
            ),
        )
        assertEquals(
            SafeListTreatment.INFO_ONLY,
            SafeListQuery.treatmentFor(
                danger("sideload-com.example.app", DangerKind.SIDELOADED_RISK),
                safe,
            ),
        )
        // Same finding, app not safe-listed → normal danger.
        assertEquals(
            SafeListTreatment.NORMAL,
            SafeListQuery.treatmentFor(
                danger("combo-com.example.app", DangerKind.SENSITIVE_COMBO),
                emptySet(),
            ),
        )
    }

    @Test
    fun malwareOnSafeListedAppStaysFullHandling() {
        val safe = setOf("com.example.app")
        assertEquals(
            SafeListTreatment.MALWARE_FULL,
            SafeListQuery.treatmentFor(
                danger(
                    "malware-com.example.app", DangerKind.OFFLINE_MALWARE,
                    DangerSeverity.CRITICAL,
                ),
                safe,
            ),
        )
        // Strong known-bad-destination match is malware category.
        assertEquals(
            SafeListTreatment.MALWARE_FULL,
            SafeListQuery.treatmentFor(
                danger(
                    "feedmatch-com.example.app", DangerKind.NETWORK_THREAT_FEED,
                    DangerSeverity.HIGH,
                ),
                safe,
            ),
        )
        // Integrity signals: a cert-changed or impersonating build
        // is not the app the user safe-listed.
        assertEquals(
            SafeListTreatment.NORMAL,
            SafeListQuery.treatmentFor(
                danger("spoof-com.example.app", DangerKind.SIDELOADED_RISK),
                safe,
            ),
        )
        assertEquals(
            SafeListTreatment.NORMAL,
            SafeListQuery.treatmentFor(
                danger("certdrift-com.example.app", DangerKind.SIDELOADED_RISK),
                safe,
            ),
        )
    }

    @Test
    fun behaviorAndDeviceFindingsStayNormal() {
        val safe = setOf("com.example.app")
        assertEquals(
            SafeListTreatment.NORMAL,
            SafeListQuery.treatmentFor(
                danger("behavior-com.example.app", DangerKind.BEHAVIOR_ANOMALY),
                safe,
            ),
        )
        assertEquals(
            SafeListTreatment.NORMAL,
            SafeListQuery.treatmentFor(
                danger("posture-patch", DangerKind.DEVICE_POSTURE, pkg = null),
                safe,
            ),
        )
    }

    // -----------------------------------------------------------------
    // Score contract
    // -----------------------------------------------------------------

    @Test
    fun permissionFindingOnSafeListedAppDeductsNoScore() {
        val safe = setOf("com.example.app")
        val permission = danger(
            "combo-com.example.app", DangerKind.SENSITIVE_COMBO,
            DangerSeverity.HIGH,
        )
        // Without the safe list the finding deducts.
        assertTrue(ScoreEngine.score(listOf(permission)) < 100)
        // Safe-listed: converted to an info record, score intact.
        val outcome = SafeListPolicy.apply(listOf(permission)) { it in safe }
        assertTrue(outcome.dangers.isEmpty())
        assertEquals(1, outcome.infoNotes.size)
        assertEquals(100, ScoreEngine.score(outcome.dangers))
        assertEquals(
            100,
            ScoreEngine.score(
                SafeListQuery.scorableDangers(listOf(permission), safe),
            ),
        )
        // The info record carries the safe-list badge key for D/I.
        assertTrue(SafeListQuery.isSafeListInfoNote(outcome.infoNotes.single().id))
        assertFalse(SafeListQuery.isSafeListInfoNote("info-other"))
    }

    @Test
    fun malwareOnSafeListedAppDeductsInFull() {
        val safe = setOf("com.example.app")
        val malware = danger(
            "malware-com.example.app", DangerKind.OFFLINE_MALWARE,
            DangerSeverity.CRITICAL,
        )
        val outcome = SafeListPolicy.apply(listOf(malware)) { it in safe }
        assertEquals(listOf(malware), outcome.dangers)
        assertTrue(outcome.infoNotes.isEmpty())
        assertEquals(40, ScoreEngine.score(outcome.dangers))
    }

    @Test
    fun mixedFindingsConvertOnlySafeListedPermissionFindings() {
        val safe = setOf("com.example.app")
        val permission = danger(
            "combo-com.example.app", DangerKind.SENSITIVE_COMBO,
            DangerSeverity.HIGH,
        )
        val behavior = danger(
            "behavior-com.example.app", DangerKind.BEHAVIOR_ANOMALY,
            DangerSeverity.MEDIUM,
        )
        val otherPermission = danger(
            "combo-com.other.app", DangerKind.SENSITIVE_COMBO,
            DangerSeverity.HIGH, pkg = "com.other.app",
        )
        val outcome = SafeListPolicy.apply(
            listOf(permission, behavior, otherPermission),
        ) { it in safe }
        assertEquals(
            setOf(behavior.id, otherPermission.id),
            outcome.dangers.map { it.id }.toSet(),
        )
        assertEquals(
            listOf("info-safelist-${permission.id}"),
            outcome.infoNotes.map { it.id },
        )
    }
}
