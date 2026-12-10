package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.db.SnapshotStore
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.PackageSnapshotEntry
import com.appcontrol.pro.v2.platform.RemovalActions
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Package-diff detection + auto-removal eligibility (only CRITICAL). */
class PackageDiffAndRemovalTest {

    private fun app(pkg: String, versionCode: Long = 1, lastUpdate: Long = 100, uid: Int = 10123, system: Boolean = false): AppRef =
        AppRef(pkg, pkg, uid, system, versionCode, "com.android.vending", 0, lastUpdate, true)

    private fun entry(pkg: String, versionCode: Long = 1, lastUpdate: Long = 100): PackageSnapshotEntry =
        PackageSnapshotEntry(pkg, versionCode, 0, lastUpdate, "digest-$pkg")

    @Test
    fun diffDetectsNewUpdatedRemoved() {
        val previous = mapOf(
            "com.same" to entry("com.same"),
            "com.version" to entry("com.version", versionCode = 1),
            "com.touched" to entry("com.touched", lastUpdate = 100),
            "com.gone" to entry("com.gone"),
        )
        val current = listOf(
            app("com.same"),
            app("com.version", versionCode = 2),
            app("com.touched", lastUpdate = 200),
            app("com.brandnew"),
        )
        val diff = SnapshotStore.diffAgainst(previous, current)
        assertEquals(listOf("com.brandnew"), diff.newPackages)
        assertEquals(listOf("com.touched", "com.version"), diff.updatedPackages)
        assertEquals(listOf("com.gone"), diff.removedPackages)
        assertTrue(diff.hasChanges)
    }

    @Test
    fun diffEmptyWhenNothingChanged() {
        val previous = mapOf("com.same" to entry("com.same"))
        val diff = SnapshotStore.diffAgainst(previous, listOf(app("com.same")))
        assertFalse(diff.hasChanges)
        assertTrue(diff.removedPackages.isEmpty())
    }

    @Test
    fun diffAgainstEmptySnapshotMarksAllNew() {
        val diff = SnapshotStore.diffAgainst(emptyMap(), listOf(app("com.a"), app("com.b")))
        assertEquals(listOf("com.a", "com.b"), diff.newPackages)
    }

    // -- Auto-removal eligibility ---------------------------------------------------

    private fun danger(
        severity: DangerSeverity,
        pkg: String = "com.evil.app",
        uid: Int = 10555,
        system: Boolean = false,
    ): Danger = Danger(
        id = "offline-$pkg",
        app = app(pkg, uid = uid, system = system),
        kind = DangerKind.OFFLINE_MALWARE,
        severity = severity,
        title = "Flagged",
        reason = "r",
        evidence = "e",
        action = null,
    )

    @Test
    fun onlyCriticalIsEligible() {
        assertTrue(RemovalActions.isAutoRemovalEligible(danger(DangerSeverity.CRITICAL)))
        assertFalse(RemovalActions.isAutoRemovalEligible(danger(DangerSeverity.HIGH)))
        assertFalse(RemovalActions.isAutoRemovalEligible(danger(DangerSeverity.MEDIUM)))
        assertFalse(RemovalActions.isAutoRemovalEligible(danger(DangerSeverity.LOW)))
    }

    @Test
    fun protectedPackagesNeverEligible() {
        assertFalse(
            RemovalActions.isAutoRemovalEligible(
                danger(DangerSeverity.CRITICAL, pkg = "com.google.android.gms"),
            ),
        )
        assertFalse(
            RemovalActions.isAutoRemovalEligible(
                danger(DangerSeverity.CRITICAL, pkg = "com.appcontrol.pro"),
            ),
        )
        assertFalse(
            RemovalActions.isAutoRemovalEligible(
                danger(DangerSeverity.CRITICAL, pkg = "moe.shizuku.privileged.api"),
            ),
        )
    }

    @Test
    fun roleHoldersAndSystemUidsNeverEligible() {
        assertFalse(
            RemovalActions.isAutoRemovalEligible(
                danger(DangerSeverity.CRITICAL, pkg = "com.example.dialer"),
                rolePackages = setOf("com.example.dialer"),
            ),
        )
        assertFalse(
            RemovalActions.isAutoRemovalEligible(
                danger(DangerSeverity.CRITICAL, uid = 1000),
            ),
        )
        assertFalse(
            RemovalActions.isAutoRemovalEligible(
                danger(DangerSeverity.CRITICAL, uid = 9999),
            ),
        )
    }

    @Test
    fun systemAppCriticalIsEligibleWhenNotProtected() {
        // OEM bloat with a VT-critical verdict: disable-user is reversible.
        assertTrue(
            RemovalActions.isAutoRemovalEligible(
                danger(DangerSeverity.CRITICAL, pkg = "com.oem.bloat", uid = 10200, system = true),
            ),
        )
    }

    @Test
    fun devicePostureDangerNeverEligible() {
        val posture = Danger(
            id = "posture-adb",
            app = null,
            kind = DangerKind.DEVICE_POSTURE,
            severity = DangerSeverity.CRITICAL,
            title = "t",
            reason = "r",
            evidence = "e",
            action = null,
        )
        assertFalse(RemovalActions.isAutoRemovalEligible(posture))
    }
}
