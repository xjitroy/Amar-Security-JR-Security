package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.platform.SafeListStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Safe List policy regression tests (v2.1.4 Worker C,
 * Worker J "Keep these apps safe"): a permission finding on a
 * safe-listed app becomes an info record — no danger card, no
 * score deduction; a malware match on a safe-listed app still
 * flags absolutely (red card, deletion); network/behavior and
 * integrity findings are unchanged. Add/remove persists
 * through SafeListStore across instances (app restart).
 */
@RunWith(RobolectricTestRunner::class)
class SafeListPolicyTest {

    private fun app(pkg: String, label: String): AppRef = AppRef(
        packageName = pkg,
        label = label,
        uid = 10123,
        isSystem = false,
        versionCode = 1,
        installer = "com.android.vending",
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    private fun danger(
        id: String,
        pkg: String,
        label: String,
        kind: DangerKind,
        severity: DangerSeverity,
    ): Danger = Danger(
        id = id,
        app = app(pkg, label),
        kind = kind,
        severity = severity,
        title = label,
        reason = "Recorded finding",
        evidence = "Recorded evidence",
        action = DangerAction.REVOKE_PERMISSIONS,
    )

    private val flashlightPkg = "com.vivo.flashlight"
    private val fakeBankPkg = "com.evil.fakebank"

    private fun permissionDanger(): Danger = danger(
        "combo-flashlight", flashlightPkg, "Flashlight",
        DangerKind.SENSITIVE_COMBO, DangerSeverity.HIGH,
    )

    private fun malwareDanger(): Danger = danger(
        "malware-fakebank", fakeBankPkg, "FakeBank",
        DangerKind.OFFLINE_MALWARE, DangerSeverity.CRITICAL,
    )

    @Test
    fun safeListedPermissionFindingBecomesInfoOnly() {
        val outcome = SafeListPolicy.apply(
            listOf(permissionDanger()),
        ) { it == flashlightPkg }
        assertTrue(outcome.dangers.isEmpty())
        assertEquals(1, outcome.infoNotes.size)
        val note = outcome.infoNotes.single()
        assertEquals("info-safelist-combo-flashlight", note.id)
        assertEquals(flashlightPkg, note.packageName)
        assertEquals(DangerKind.SENSITIVE_COMBO, note.sourceKind)
        assertEquals(
            "safe-listed permission finding must not deduct score",
            100, ScoreEngine.score(outcome.dangers),
        )
    }

    @Test
    fun infoNoteCarriesStructuredPlainLanguageFacts() {
        // Checker 1 D-1: the note must carry the structured
        // facts so the UI renders a localized plain reason
        // instead of the engine's English reason text.
        val risk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
            purposeKey = "PHOTOGRAPHY_MEDIA",
            drivingPermissions = listOf("android.permission.CAMERA"),
            comboKeys = listOf("camera-mic"),
        )
        val source = permissionDanger().copy(
            permissionRisk = risk,
            targetPermissions = listOf("android.permission.CAMERA"),
        )
        val outcome = SafeListPolicy.apply(listOf(source)) { it == flashlightPkg }
        val note = outcome.infoNotes.single()
        assertEquals(risk, note.permissionRisk)
        assertEquals(listOf("android.permission.CAMERA"), note.targetPermissions)
    }

    @Test
    fun safeListedMalwareStillFlagsAbsolutely() {
        val outcome = SafeListPolicy.apply(
            listOf(malwareDanger()),
        ) { it == fakeBankPkg }
        assertEquals(listOf("malware-fakebank"), outcome.dangers.map { it.id })
        assertTrue(outcome.infoNotes.isEmpty())
        assertEquals(
            "safe-listed malware still deducts as malware",
            40, ScoreEngine.score(outcome.dangers),
        )
    }

    @Test
    fun safeListedNetworkAndIntegrityFindingsUnchanged() {
        val network = danger(
            "country-flashlight", flashlightPkg, "Flashlight",
            DangerKind.FLAGGED_COUNTRY, DangerSeverity.MEDIUM,
        )
        val certDrift = danger(
            "certdrift-flashlight", flashlightPkg, "Flashlight",
            DangerKind.SIDELOADED_RISK, DangerSeverity.HIGH,
        )
        val outcome = SafeListPolicy.apply(
            listOf(network, certDrift),
        ) { it == flashlightPkg }
        assertEquals(
            setOf("country-flashlight", "certdrift-flashlight"),
            outcome.dangers.map { it.id }.toSet(),
        )
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun safeListedSideloadQualityFindingBecomesInfo() {
        val sideload = danger(
            "sideload-flashlight", flashlightPkg, "Flashlight",
            DangerKind.SIDELOADED_RISK, DangerSeverity.MEDIUM,
        )
        val outcome = SafeListPolicy.apply(
            listOf(sideload),
        ) { it == flashlightPkg }
        assertTrue(outcome.dangers.isEmpty())
        assertEquals(1, outcome.infoNotes.size)
    }

    @Test
    fun nonSafeListedFindingsUnchanged() {
        val outcome = SafeListPolicy.apply(
            listOf(permissionDanger(), malwareDanger()),
        ) { false }
        assertEquals(2, outcome.dangers.size)
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun addRemovePersistsThroughStore() {
        val context = RuntimeEnvironment.getApplication()
        val store = SafeListStore(context)
        store.remove(flashlightPkg)
        val entry = SafeListEntry(
            packageName = flashlightPkg,
            labelAtAdd = "Flashlight",
            isSystemApp = true,
            addedAtMs = 1_000L,
        )
        store.add(entry)
        // Fresh instance = app restart: the entry survives.
        val reopened = SafeListStore(context)
        assertTrue(reopened.isSafeListed(flashlightPkg))
        assertEquals(setOf(flashlightPkg), reopened.packages())
        assertEquals(entry, reopened.load().single { it.packageName == flashlightPkg })
        reopened.remove(flashlightPkg)
        assertFalse(SafeListStore(context).isSafeListed(flashlightPkg))
        assertTrue(SafeListStore(context).load().isEmpty())
    }

    @Test
    fun functionalNecessitiesCannotBeSafeListed() {
        val entries = SafeListLogic.add(
            emptyList(),
            SafeListEntry(
                DangerModePlanner.SELF_PACKAGE, "Amar Security", false, 1L,
            ),
        )
        assertTrue(entries.isEmpty())
        assertFalse(SafeListLogic.isListable(DangerModePlanner.SHIZUKU_PACKAGE))
    }

    @Test
    fun uninstalledEntriesAreKeptAndPartitioned() {
        val entries = listOf(
            SafeListEntry(flashlightPkg, "Flashlight", true, 1L),
            SafeListEntry("com.gone.app", "Gone App", false, 2L),
        )
        val (installed, uninstalled) = SafeListLogic.partitionInstalled(
            entries, setOf(flashlightPkg),
        )
        assertEquals(listOf(flashlightPkg), installed.map { it.packageName })
        assertEquals(listOf("com.gone.app"), uninstalled.map { it.packageName })
        assertEquals(
            listOf(flashlightPkg),
            SafeListLogic.pruneUninstalled(entries, setOf(flashlightPkg))
                .map { it.packageName },
        )
    }

    @Test
    fun mixedListKeepsMalwareAndInfosPermission() {
        val outcome = SafeListPolicy.apply(
            listOf(permissionDanger(), malwareDanger()),
        ) { it == flashlightPkg || it == fakeBankPkg }
        assertEquals(listOf("malware-fakebank"), outcome.dangers.map { it.id })
        assertEquals(1, outcome.infoNotes.size)
        assertEquals(40, ScoreEngine.score(outcome.dangers))
    }
}
