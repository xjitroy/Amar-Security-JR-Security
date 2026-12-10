package com.appcontrol.pro.v2

import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.AppSignalsProvider
import com.appcontrol.pro.v2.data.Clock
import com.appcontrol.pro.v2.data.DevicePostureProvider
import com.appcontrol.pro.v2.data.EmptyFlowStore
import com.appcontrol.pro.v2.data.FlowStore
import com.appcontrol.pro.v2.data.PrivilegedGateway
import com.appcontrol.pro.v2.data.RustFinding
import com.appcontrol.pro.v2.data.RustScanResult
import com.appcontrol.pro.v2.data.RustScanner
import com.appcontrol.pro.v2.data.UsageSignals
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.BatteryMode
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.engine.ExtendedUsageSignals
import com.appcontrol.pro.v2.engine.ScanPhase
import com.appcontrol.pro.v2.engine.SmartScanEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** SmartScanEngine orchestration tests with in-memory fakes. */
class SmartScanEngineTest {

    private val nowMs = 1_800_000_000_000L

    private fun app(
        pkg: String,
        system: Boolean = false,
        installer: String? = "com.android.vending",
        hasLauncher: Boolean = true,
        uid: Int = 10123,
    ): AppRef = AppRef(pkg, pkg.substringAfterLast('.'), uid, system, 1, installer, 0, 0, hasLauncher)

    private fun signals(
        pkg: String,
        granted: Set<String> = emptySet(),
        hasLauncher: Boolean = true,
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = false,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = hasLauncher,
        signingDigest = "digest-$pkg",
        previousSigningDigest = null,
        sourceDir = "/data/app/$pkg/base.apk",
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
    )

    private class FakeInventory(private val apps: List<AppRef>) : AppInventory {
        override suspend fun listApps(): List<AppRef> = apps
    }

    private class FakeUsage(
        var throwOnData: Boolean = false,
    ) : UsageSignals {
        override suspend fun bgDataBytes7d(uid: Int): Long? {
            if (throwOnData) throw IllegalStateException("no usage access")
            return null
        }
        override suspend fun lastUsedMs(pkg: String): Long? = null
        override suspend fun notificationsPerDay(pkg: String): Double? = null
        override suspend fun standbyBucket(pkg: String): Int? = 10
    }

    private class FakeExtended(
        val data: Map<Int, Pair<Long?, Long?>> = emptyMap(),
        val notif: Map<String, Pair<Double?, Double?>> = emptyMap(),
    ) : ExtendedUsageSignals {
        override suspend fun dataBytes7d(uid: Int): Pair<Long?, Long?> = data[uid] ?: (null to null)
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

    private class FakeRust(private val findings: List<RustFinding> = emptyList()) : RustScanner {
        override suspend fun scan(
            apps: List<AppRef>,
            signals: Map<String, AppSignals>,
            posture: DevicePosture,
        ): RustScanResult = RustScanResult(findings, emptyList(), apps.size, null)
    }

    private class FakeGateway : PrivilegedGateway {
        override val status: StateFlow<ShizukuStatus> =
            MutableStateFlow(ShizukuStatus.Connected(2000, 13, true))
        override suspend fun setNotifications(pkg: String, enabled: Boolean): OpResult = OpResult.Success
        override suspend fun readNotificationState(pkg: String): Boolean? = true
        override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult = OpResult.Success
        override suspend fun readBgDataRestrictedUids(): Set<Int>? = emptySet()
        override suspend fun setBatteryMode(pkg: String, mode: BatteryMode): OpResult = OpResult.Success
        override suspend fun readBatteryMode(pkg: String): BatteryMode? = BatteryMode.SMART
        override suspend fun probeBatteryCapability(pkg: String): Boolean = true
        override suspend fun readPrivateDns(): Pair<String?, String?> = null to null
        override suspend fun setPrivateDns(hostname: String?): OpResult = OpResult.Success
        override suspend fun disableApp(pkg: String): OpResult = OpResult.Success
        override suspend fun enableApp(pkg: String): OpResult = OpResult.Success
        override suspend fun uninstallApp(pkg: String): OpResult = OpResult.Success
        override suspend fun forceStop(pkg: String): OpResult = OpResult.Success
        override suspend fun countNotificationsOff(): Int = 0
        override suspend fun countBatteryDisabled(): Int = 0
    }

    private class FakeFlowStore(private val flows: List<FlowRecord>) : FlowStore {
        override suspend fun record(flows: List<FlowRecord>) = Unit
        override suspend fun destinationsByApp(sinceMs: Long): Map<String, List<FlowRecord>> =
            flows.groupBy { it.packageName ?: "uid:${it.uid}" }
        override suspend fun flaggedDestinations(
            countries: Set<String>,
            sinceMs: Long,
        ): List<FlowRecord> = flows.filter { it.country in countries }
    }

    private fun engine(
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
        shizukuChangeable: Boolean = false,
        nonThreatMarks: List<com.appcontrol.pro.v2.engine.NonThreatMark> = emptyList(),
        apkHashes: Map<String, String> = emptyMap(),
        rust: RustScanner? = FakeRust(),
        usage: UsageSignals = FakeUsage(),
        extended: ExtendedUsageSignals? = FakeExtended(),
        flowStore: FlowStore = EmptyFlowStore,
    ): SmartScanEngine = SmartScanEngine(
        SmartScanEngine.Deps(
            inventory = FakeInventory(apps),
            usageSignals = usage,
            gateway = FakeGateway(),
            flowStore = flowStore,
            signalsProvider = FakeSignals(signals),
            postureProvider = FakePosture(),
            rustScanner = rust,
            extendedUsage = extended,
            flaggedCountries = { setOf("CN", "RU", "KP", "IR") },
            nonThreatMarks = { nonThreatMarks },
            apkSha256 = { pkg -> apkHashes[pkg] },
            shizukuChangeable = { shizukuChangeable },
            scanStore = null,
            snapshotStore = null,
            clock = Clock { nowMs },
            ioDispatcher = Dispatchers.Unconfined,
            defaultDispatcher = Dispatchers.Unconfined,
        ),
    )

    // #16: two risky classes (SMS + call log) — a threat
    // needs two corroborating signals.
    private val smsPerms = setOf(
        "android.permission.READ_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.INTERNET",
    )

    @Test
    fun heuristicsOnlyScanScoresAndListsDangersOnly() = runBlocking {
        val risky = app("com.risky.app")
        val hidden = app("com.hidden.app", hasLauncher = false)
        val clean = app("com.clean.app")
        val eng = engine(
            apps = listOf(risky, hidden, clean),
            signals = mapOf(
                "com.risky.app" to signals("com.risky.app", smsPerms),
                "com.hidden.app" to signals("com.hidden.app", hasLauncher = false),
                "com.clean.app" to signals("com.clean.app", setOf("android.permission.INTERNET")),
            ),
        )
        val report = eng.scan {}
        assertEquals(3, report.appsScanned)
        // HIGH combo (−8) = 92. #16: the hidden-only app is a
        // single signal → info note, no deduction. Clean app:
        // no danger.
        assertEquals(92, report.score)
        assertEquals(1, report.dangers.size)
        assertTrue(report.dangers.none { it.app?.packageName == "com.clean.app" })
        assertTrue(report.dangers.none { it.app?.packageName == "com.hidden.app" })
        assertTrue(
            report.infoNotes.any { it.packageName == "com.hidden.app" },
        )
        // Fully offline detection (v2.1.1): no external lookup notes.
        assertTrue(report.notes.none { it.contains("VirusTotal") })
    }

    @Test
    fun singleSignalSmsAppBecomesInfoNoteNotThreat() = runBlocking {
        // #16 (Jit, 9 Dec 2026): SMS access alone (one risky
        // class) never declares a threat.
        val smsOnly = app("com.sms.only")
        val eng = engine(
            apps = listOf(smsOnly),
            signals = mapOf(
                "com.sms.only" to signals(
                    "com.sms.only",
                    setOf(
                        "android.permission.READ_SMS",
                        "android.permission.INTERNET",
                    ),
                ),
            ),
        )
        val report = eng.scan {}
        assertTrue(
            "single-signal app must not be a danger: ${report.dangers}",
            report.dangers.none { it.app?.packageName == "com.sms.only" },
        )
        assertEquals(100, report.score)
    }

    @Test
    fun nonThreatMarkPersistsAcrossRescanAndReflagsOnUpdate() = runBlocking {
        // #10 (Jit, 9 Dec 2026): mark → rescan → still
        // non-threat; simulated update (hash change) → re-flags.
        val risky = app("com.risky.app")
        val mark = com.appcontrol.pro.v2.engine.NonThreatMark(
            packageName = "com.risky.app",
            appName = "risky",
            isSystemApp = false,
            apkSha256 = "hash-v1",
            detectionId = "combo-com.risky.app",
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            title = "t",
            reason = "r",
            evidence = "e",
            destinationHost = null,
            destinationIp = null,
            markedAtMs = nowMs,
            appVersionCode = 1L,
            appLastUpdateMs = 0L,
        )
        val signals = mapOf("com.risky.app" to signals("com.risky.app", smsPerms))
        val marked = engine(
            apps = listOf(risky),
            signals = signals,
            nonThreatMarks = listOf(mark),
            apkHashes = mapOf("com.risky.app" to "hash-v1"),
        ).scan {}
        assertTrue(marked.dangers.none { it.app?.packageName == "com.risky.app" })
        assertEquals(100, marked.score)
        // Hash unreadable at scan time: version identity keeps
        // the mark (the #10 resurrection path).
        val hashUnreadable = engine(
            apps = listOf(risky),
            signals = signals,
            nonThreatMarks = listOf(mark),
            apkHashes = emptyMap(),
        ).scan {}
        assertTrue(
            hashUnreadable.dangers.none { it.app?.packageName == "com.risky.app" },
        )
        // App updated (hash changed): the safeguard re-flags.
        val updated = engine(
            apps = listOf(risky),
            signals = signals,
            nonThreatMarks = listOf(mark),
            apkHashes = mapOf("com.risky.app" to "hash-v2"),
        ).scan {}
        assertTrue(updated.dangers.any { it.app?.packageName == "com.risky.app" })
    }

    @Test
    fun safeListMarkSuppressesComboAcrossRescan() = runBlocking {
        // #11: a Safe List mark hides permission findings on
        // every rescan and restores the score.
        val risky = app("com.risky.app")
        val mark = com.appcontrol.pro.v2.engine.NonThreatLogic.safeListMark(
            risky, "hash-v1", nowMs,
        )
        val report = engine(
            apps = listOf(risky),
            signals = mapOf("com.risky.app" to signals("com.risky.app", smsPerms)),
            nonThreatMarks = listOf(mark),
            apkHashes = mapOf("com.risky.app" to "hash-v1"),
        ).scan {}
        assertTrue(report.dangers.none { it.app?.packageName == "com.risky.app" })
        assertEquals(100, report.score)
    }

    @Test
    fun progressCountsOneAppAtATime() = runBlocking {
        // Jit 23:42: the visible count increments by 1 each app
        // (50, 51, 52…), never jumping by 50.
        val apps = (1..5).map { app("com.example.app$it") }
        val eng = engine(
            apps = apps,
            signals = apps.associate { it.packageName to signals(it.packageName) },
        )
        val counts = eng.scanFlow().toList()
            .filter { it.totalCount == 5 }
            .map { it.checkedCount }
        assertEquals(listOf(1, 2, 3, 4, 5), counts)
    }

    @Test
    fun systemComboNeverForCoreOemNeedsActionability() = runBlocking {
        // v2.1.3 (Jit 07:51): Android core system components are
        // never permission-flagged — Shizuku no longer resurrects
        // their permission findings. OEM preinstalled apps keep the
        // actionability gate: suppressed without a working action,
        // shown when Shizuku can revoke. Score follows the
        // filtered list.
        val coreApp = app("com.system.sms", system = true)
        val coreSig = mapOf(
            "com.system.sms" to signals("com.system.sms", smsPerms),
        )
        for (shizuku in listOf(false, true)) {
            val core = engine(
                apps = listOf(coreApp), signals = coreSig, shizukuChangeable = shizuku,
            ).scan {}
            assertTrue(core.dangers.none { it.app?.packageName == "com.system.sms" })
            assertEquals(100, core.score)
        }

        // OEM apps keep Worker A's actionability ladder: listed
        // when a fix can work (revoke via Settings/Shizuku, bg-data
        // off, disable), suppressed when no rung works. Shizuku is
        // not required for the Settings rungs.
        val oemApp = app("com.vivo.sms", system = true)
        val oemSig = mapOf(
            "com.vivo.sms" to signals("com.vivo.sms", smsPerms).copy(
                signerSubject = "CN=Vivo, O=BBK Electronics, C=CN",
                sourceDir = "/product/app/VivoSms/VivoSms.apk",
            ),
        )
        val shown = engine(
            apps = listOf(oemApp), signals = oemSig, shizukuChangeable = false,
        ).scan {}
        assertTrue(shown.dangers.any { it.app?.packageName == "com.vivo.sms" })
        assertTrue(shown.score < 100)

        // Persistent OEM app whose sensitive permission cannot be
        // removed: no effective action → not listed.
        val stuckSig = mapOf(
            "com.vivo.sms" to signals("com.vivo.sms", smsPerms).copy(
                signerSubject = "CN=Vivo, O=BBK Electronics, C=CN",
                sourceDir = "/product/app/VivoSms/VivoSms.apk",
                isPersistent = true,
                removablePermissions = setOf("android.permission.INTERNET"),
            ),
        )
        val suppressed = engine(
            apps = listOf(oemApp), signals = stuckSig, shizukuChangeable = true,
        ).scan {}
        assertTrue(suppressed.dangers.none { it.app?.packageName == "com.vivo.sms" })
        assertEquals(100, suppressed.score)
    }

    @Test
    fun nonThreatMarkSuppressesUntilHashChanges() = runBlocking {
        val risky = app("com.risky.app")
        val sig = mapOf("com.risky.app" to signals("com.risky.app", smsPerms))
        val baseline = engine(apps = listOf(risky), signals = sig).scan {}
        val combo = baseline.dangers.first {
            it.kind == com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO
        }
        val mark = com.appcontrol.pro.v2.engine.NonThreatLogic
            .markFrom(combo, "hash-v1", 1_000L)!!

        val suppressed = engine(
            apps = listOf(risky), signals = sig,
            nonThreatMarks = listOf(mark),
            apkHashes = mapOf("com.risky.app" to "hash-v1"),
        ).scan {}
        assertTrue(suppressed.dangers.none { it.id == combo.id })

        val reflagged = engine(
            apps = listOf(risky), signals = sig,
            nonThreatMarks = listOf(mark),
            apkHashes = mapOf("com.risky.app" to "hash-v2"),
        ).scan {}
        assertTrue(reflagged.dangers.any { it.id == combo.id })
    }

    @Test
    fun usageFailureProducesPartialReportWithNote() = runBlocking {
        val risky = app("com.risky.app")
        val eng = engine(
            apps = listOf(risky),
            signals = mapOf("com.risky.app" to signals("com.risky.app", smsPerms)),
            usage = FakeUsage(throwOnData = true),
            extended = null,
        )
        val report = eng.scan {}
        // Single HIGH combo warning (−8) → 92.
        assertEquals(92, report.score)
        assertTrue(report.notes.any { it.contains("Background-data detail unavailable") })
    }

    @Test
    fun flaggedPlusComboEscalatesInEngine() = runBlocking {
        val risky = app("com.risky.app")
        val flow = FlowRecord(
            uid = risky.uid, packageName = risky.packageName, host = "evil.example",
            ip = "203.0.113.7", country = "CN", protocol = "TCP",
            txBytes = 10_000, rxBytes = 20_000, firstSeenMs = nowMs - 1000, lastSeenMs = nowMs - 1000,
        )
        val eng = engine(
            apps = listOf(risky),
            signals = mapOf("com.risky.app" to signals("com.risky.app", smsPerms)),
            flowStore = FakeFlowStore(listOf(flow)),
        )
        val report = eng.scan {}
        val flagged = report.dangers.first { it.kind == DangerKind.FLAGGED_COUNTRY }
        // v2.1.3: warning-category findings cap at HIGH — CRITICAL
        // is reserved for DB-matched malware.
        assertEquals(DangerSeverity.HIGH, flagged.severity)
        assertEquals(true, report.trackingUsed)
        // HIGH flagged (−8) + HIGH combo (−8) = 84 (v2.1.2 warning weights).
        assertEquals(84, report.score)
    }

    @Test
    fun excessUsageDangersFromExtendedSignals() = runBlocking {
        val chatty = app("com.chatty.app", uid = 10444)
        val mb = 1024L * 1024
        val eng = engine(
            apps = listOf(chatty),
            signals = mapOf("com.chatty.app" to signals("com.chatty.app", setOf("android.permission.INTERNET"))),
            extended = FakeExtended(
                data = mapOf(10444 to (80 * mb to 100 * mb)),
                notif = mapOf("com.chatty.app" to (150.0 to 400.0)),
            ),
        )
        val report = eng.scan {}
        val kinds = report.dangers.map { it.kind }.toSet()
        assertTrue(DangerKind.EXCESS_BG_DATA in kinds)
        assertTrue(DangerKind.EXCESS_NOTIFICATIONS in kinds)
        // Two MEDIUM warnings (−4 each) → 92.
        assertEquals(92, report.score)
    }

    @Test
    fun rustFindingsDedupeAgainstLocalRules() = runBlocking {
        val risky = app("com.risky.app")
        val rust = FakeRust(
            listOf(
                RustFinding(
                    id = "perm-combo-com.risky.app",
                    packageName = "com.risky.app",
                    category = "Sensitive Permission Exposure",
                    severity = "MEDIUM",
                    evidence = "SMS + INTERNET",
                    remediation = "Review permissions",
                ),
                RustFinding(
                    id = "cert-drift-com.risky.app",
                    packageName = "com.risky.app",
                    category = "Signature Drift",
                    severity = "HIGH",
                    evidence = "cert changed",
                    remediation = "Verify source",
                ),
            ),
        )
        val eng = engine(
            apps = listOf(risky),
            signals = mapOf("com.risky.app" to signals("com.risky.app", smsPerms)),
            rust = rust,
        )
        val report = eng.scan {}
        val combos = report.dangers.filter { it.kind == DangerKind.SENSITIVE_COMBO }
        assertEquals(1, combos.size)
        assertEquals(DangerSeverity.HIGH, combos.first().severity) // local HIGH wins over Rust MEDIUM
        val drift = report.dangers.first { it.id == "certdrift-com.risky.app" }
        assertEquals(DangerSeverity.HIGH, drift.severity)
        // HIGH combo (−8) + HIGH drift (−8) = 84 (v2.1.2 warning weights).
        assertEquals(84, report.score)
    }

    @Test
    fun scanPackageReturnsSingleAppDangers() = runBlocking {
        val risky = app("com.risky.app")
        val clean = app("com.clean.app")
        val eng = engine(
            apps = listOf(risky, clean),
            signals = mapOf(
                "com.risky.app" to signals("com.risky.app", smsPerms),
                "com.clean.app" to signals("com.clean.app"),
            ),
        )
        val dangers = eng.scanPackage("com.risky.app")
        assertEquals(1, dangers.size)
        assertEquals(DangerSeverity.HIGH, dangers.first().severity)
        assertTrue(eng.scanPackage("com.clean.app").isEmpty())
        assertTrue(eng.scanPackage("com.missing.app").isEmpty())
    }

    @Test
    fun detectionsStreamBeforeScanCompletes() = runBlocking {
        val risky = app("com.risky.app")
        val eng = engine(
            apps = listOf(risky),
            signals = mapOf("com.risky.app" to signals("com.risky.app", smsPerms)),
        )
        // Record the event order: detections must fire before DONE
        // (real-time alerting rule).
        val events = mutableListOf<String>()
        eng.scanFlow { dangers ->
            dangers.forEach { events += "detect:${it.kind}" }
        }.collect { update ->
            events += "phase:${update.phase}"
        }
        val doneIndex = events.indexOf("phase:DONE")
        assertTrue("DONE phase missing", doneIndex >= 0)
        val comboIndex = events.indexOf("detect:SENSITIVE_COMBO")
        assertTrue("combo detection must stream", comboIndex >= 0)
        assertTrue("combo detection before DONE", comboIndex < doneIndex)
    }

    @Test
    fun scanPackageStreamsAndCoversAccessibilityAndAdmin() = runBlocking {
        val risky = app("com.risky.app")
        val sig = signals("com.risky.app", smsPerms).copy(
            isAccessibilityEnabled = true,
            isDeviceAdminEnabled = true,
            hasOverlayAccess = true,
        )
        val eng = engine(
            apps = listOf(risky),
            signals = mapOf("com.risky.app" to sig),
        )
        val streamed = mutableListOf<DangerKind>()
        val dangers = eng.scanPackage("com.risky.app") { batch ->
            batch.forEach { streamed += it.kind }
        }
        val kinds = dangers.map { it.kind }.toSet()
        assertTrue(DangerKind.SENSITIVE_COMBO in kinds)
        assertTrue(DangerKind.ACCESSIBILITY_ACTIVE in kinds)
        assertTrue(DangerKind.DEVICE_ADMIN_ACTIVE in kinds)
        // Streaming callback saw the dangers during the check.
        assertTrue(DangerKind.ACCESSIBILITY_ACTIVE in streamed)
        assertTrue(DangerKind.DEVICE_ADMIN_ACTIVE in streamed)
    }

    @Test
    fun ownPackageNeverFlagged() = runBlocking {
        val self = app("com.appcontrol.pro")
        val eng = engine(
            apps = listOf(self),
            signals = mapOf("com.appcontrol.pro" to signals("com.appcontrol.pro", smsPerms)),
        )
        val report = eng.scan {}
        assertTrue(report.dangers.isEmpty())
        assertEquals(100, report.score)
    }
}
