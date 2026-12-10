package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.AppSignalsProvider
import com.appcontrol.pro.v2.data.DevicePostureProvider
import com.appcontrol.pro.v2.data.EmptyFlowStore
import com.appcontrol.pro.v2.data.RustScanResult
import com.appcontrol.pro.v2.data.RustScanner
import com.appcontrol.pro.v2.data.UsageSignals
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.domain.ScanReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * v2.1.8 Problem 3 engine contract (Jit, 22:18 IST): an
 * interrupted full scan resumes from its checkpoint — checked
 * apps are not rescanned, findings from the first segment are
 * kept exactly once, and an app installed during the
 * interruption is appended and scanned in the same run.
 */
class V218EngineResumeTest {

    private val nowMs = 1_800_000_000_000L

    /** Collection death at the checkpoint write (process-kill stand-in). */
    private class SimulatedDeath :
        kotlinx.coroutines.CancellationException("simulated process death")

    private fun app(pkg: String, uid: Int): AppRef =
        AppRef(pkg, pkg.substringAfterLast('.'), uid, false, 1, "com.android.vending", 0, 0, true)

    private fun signals(pkg: String): AppSignals = AppSignals(
        packageName = pkg,
        // app02 carries a sensitive combo (SMS + call log +
        // internet) so its finding survives the two-signal
        // threat policy into the final report.
        grantedPermissions = if (pkg == "com.r.app02") {
            setOf(
                "android.permission.READ_SMS",
                "android.permission.READ_CALL_LOG",
                "android.permission.INTERNET",
            )
        } else {
            setOf("android.permission.INTERNET")
        },
        requestedPermissions = if (pkg == "com.r.app02") {
            setOf(
                "android.permission.READ_SMS",
                "android.permission.READ_CALL_LOG",
                "android.permission.INTERNET",
            )
        } else {
            setOf("android.permission.INTERNET")
        },
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = false,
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

    private class FakeInventory(var apps: List<AppRef>) : AppInventory {
        override suspend fun listApps(): List<AppRef> = apps
    }

    private class FakeUsage : UsageSignals {
        override suspend fun bgDataBytes7d(uid: Int): Long? = null
        override suspend fun lastUsedMs(pkg: String): Long? = null
        override suspend fun notificationsPerDay(pkg: String): Double? = null
        override suspend fun standbyBucket(pkg: String): Int? = 10
    }

    private class FakeExtended(
        val notif: Map<String, Pair<Double?, Double?>> = emptyMap(),
    ) : ExtendedUsageSignals {
        override suspend fun dataBytes7d(uid: Int): Pair<Long?, Long?> = null to null
        override suspend fun lastUsedMs(pkg: String): Long? = null
        override suspend fun notificationRates(pkg: String): Pair<Double?, Double?> =
            notif[pkg] ?: (null to null)
        override suspend fun wakelockMinutesPer24h(uid: Int): Double? = null
        override suspend fun alarmWakeupsPerDay(pkg: String): Double? = null
        override fun isBatteryWhitelisted(pkg: String): Boolean = false
        override fun hasUsageAccess(): Boolean = true
    }

    private class FakeSignals(private val map: Map<String, AppSignals>) : AppSignalsProvider {
        override suspend fun signalsFor(apps: List<AppRef>): Map<String, AppSignals> =
            map.filterKeys { pkg -> apps.any { it.packageName == pkg } }
    }

    private class FakePosture : DevicePostureProvider {
        override suspend fun posture(): DevicePosture =
            DevicePosture(false, "2026-11-05", 32, "release-keys", false, 36)
    }

    private class FakeRust : RustScanner {
        override suspend fun scan(
            apps: List<AppRef>,
            signals: Map<String, AppSignals>,
            posture: DevicePosture,
        ): RustScanResult = RustScanResult(emptyList(), emptyList(), apps.size, null)
    }

    private fun engine(
        inventory: FakeInventory,
        signalMap: Map<String, AppSignals>,
    ): SmartScanEngine = SmartScanEngine(
        SmartScanEngine.Deps(
            inventory = inventory,
            usageSignals = FakeUsage(),
            gateway = null,
            flowStore = EmptyFlowStore,
            signalsProvider = FakeSignals(signalMap),
            postureProvider = FakePosture(),
            rustScanner = FakeRust(),
            extendedUsage = FakeExtended(
                notif = mapOf("com.r.app02" to (150.0 to 400.0)),
            ),
            flaggedCountries = { emptySet() },
            scanStore = null,
            snapshotStore = null,
            clock = { nowMs },
            ioDispatcher = Dispatchers.Unconfined,
            defaultDispatcher = Dispatchers.Unconfined,
        ),
    )

    @Test
    fun interruptedScanResumesWithoutRescanning() = runBlocking {
        val apps = (1..25).map { app("com.r.app%02d".format(it), 10100 + it) }
        val signalMap = apps.associate { it.packageName to signals(it.packageName) }
        val inventory = FakeInventory(apps)
        val eng = engine(inventory, signalMap)

        // Segment 1: "process death" right after the first
        // checkpoint (10 apps checked).
        var checkpoint: FullScanCheckpoint? = null
        kotlinx.coroutines.supervisorScope {
            try {
                eng.scanFlow(
                    onCheckpoint = { snapshot ->
                        checkpoint = snapshot
                        if (snapshot.heuristicChecked.size >= 10) throw SimulatedDeath()
                    },
                ).toList()
                fail("segment 1 should have died at the checkpoint")
            } catch (expected: SimulatedDeath) {
                // Process died; the checkpoint is what survives.
            }
        }
        val saved = checkpoint ?: error("no checkpoint written")
        assertEquals(10, saved.heuristicChecked.size)
        assertTrue(saved.heuristicDangers.any {
            it.kind == DangerKind.SENSITIVE_COMBO &&
                it.app?.packageName == "com.r.app02"
        })

        // During the interruption a new app was installed.
        val newApp = app("com.r.newapp", 10200)
        inventory.apps = apps + newApp

        // Segment 2: resume within 24 h.
        val updates = eng.scanFlow(resume = saved).toList()
        val final: ScanReport = updates.last().report

        // The new app was appended and scanned in this run.
        assertEquals(26, final.appsScanned)

        // Checked apps were not rescanned: heuristic progress
        // starts at the checkpoint count and never reports a
        // fresh 1..9 count.
        val heuristicCounts = updates
            .filter { it.phase == ScanPhase.HEURISTICS && it.totalCount > 0 }
            .map { it.checkedCount }
        assertTrue("resumed emit at 10", heuristicCounts.contains(10))
        assertTrue(
            "no restart-from-zero counts: $heuristicCounts",
            heuristicCounts.none { it in 1..9 },
        )

        // Findings from segment 1 survive exactly once.
        val comboDangers = final.dangers.filter {
            it.kind == DangerKind.SENSITIVE_COMBO &&
                it.app?.packageName == "com.r.app02"
        }
        assertEquals(1, comboDangers.size)
    }
}
