package com.appcontrol.pro.v2.behavior

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BehaviorRulesTest {

    private val nowMs = 1_767_000_000_000L // fixed instant for determinism
    private val mb = 1024L * 1024

    private fun app(
        pkg: String = "com.example.app",
        firstInstallMs: Long = nowMs - 60 * DAY_MS,
        isSystem: Boolean = false,
    ): AppRef = AppRef(
        packageName = pkg,
        label = "Example",
        uid = 10123,
        isSystem = isSystem,
        versionCode = 1,
        installer = "com.android.vending",
        firstInstallMs = firstInstallMs,
        lastUpdateMs = firstInstallMs,
        hasLauncher = true,
    )

    private fun day(
        bgRx: Long = 0,
        bgTx: Long = 0,
        notifNew: Int = 0,
        notifEvents: Int = 0,
        wakeups: Int = 0,
        wakelockMin: Double = 0.0,
        activeMin: Double = 0.0,
        lastUsedMs: Long = 0,
        launches: Int = 0,
        netKnown: Boolean = true,
        usageKnown: Boolean = true,
        notifKnown: Boolean = true,
        wakeupsKnown: Boolean = true,
    ): DayValues = DayValues(
        bgRxBytes = bgRx, bgTxBytes = bgTx,
        notifNew = notifNew, notifEvents = notifEvents,
        wakeups = wakeups, wakelockMinutes = wakelockMin,
        bgActiveMinutesEst = activeMin,
        lastUsedMs = lastUsedMs, launches = launches,
        netKnown = netKnown, usageKnown = usageKnown,
        notifKnown = notifKnown, wakeupsKnown = wakeupsKnown,
    )

    private fun input(
        app: AppRef = app(),
        today: DayValues? = day(),
        baseline: List<DayValues> = emptyList(),
        night: Int = 0,
        grants: List<PermissionGrant> = emptyList(),
    ): AppBehaviorInput = AppBehaviorInput(
        app = app, today = today, baselineDays = baseline,
        nightNotifToday = night, recentGrants = grants, nowMs = nowMs,
    )

    private fun baselineBg(bytesPerDay: Long, days: Int = 7): List<DayValues> =
        List(days) { day(bgRx = bytesPerDay) }

    private fun baselineNotif(perDay: Int, days: Int = 7): List<DayValues> =
        List(days) { day(notifNew = perDay) }

    // -----------------------------------------------------------------------
    // Baseline math
    // -----------------------------------------------------------------------

    @Test
    fun medianMath() {
        assertNull(medianLong(emptyList()))
        assertEquals(2.0, medianLong(listOf(3, 1, 2))!!, 0.0)
        assertEquals(2.5, medianLong(listOf(1, 2, 3, 4))!!, 0.0)
        assertEquals(5.0, medianDouble(listOf(5.0))!!, 0.0)
    }

    @Test
    fun spikeMath() {
        // 4x median + floor both required.
        assertTrue(isSpike(12.0, 2.0, 10.0, 4.0))
        assertFalse(isSpike(9.0, 2.0, 10.0, 4.0)) // below floor
        assertFalse(isSpike(12.0, 4.0, 10.0, 4.0)) // below 4x
        // Zero median needs 2x floor.
        assertFalse(isSpike(15.0, 0.0, 10.0, 4.0))
        assertTrue(isSpike(25.0, 0.0, 10.0, 4.0))
        // No baseline -> no spike.
        assertFalse(isSpike(100.0, null, 10.0, 4.0))
        assertEquals(6.0, spikeMultiple(12.0, 2.0)!!, 0.0)
    }

    @Test
    fun baselineNeedsThreeCoveredDays() {
        assertNull(baselineMedianBgBytes(baselineBg(mb, days = 2)))
        assertEquals(mb.toDouble(), baselineMedianBgBytes(baselineBg(mb, days = 3))!!, 0.0)
        // Uncovered days do not count.
        val mixed = baselineBg(mb, days = 2) + List(5) { day(bgRx = 99 * mb, netKnown = false) }
        assertNull(baselineMedianBgBytes(mixed))
    }

    @Test
    fun sensitivityMultipliers() {
        assertEquals(1.5, Sensitivity.LOW.multiplier, 0.0)
        assertEquals(1.0, Sensitivity.NORMAL.multiplier, 0.0)
        assertEquals(0.6, Sensitivity.HIGH.multiplier, 0.0)
        assertEquals(15 * mb, BehaviorThresholds.scaledBytes(10 * mb, Sensitivity.LOW))
        assertEquals(6 * mb, BehaviorThresholds.scaledBytes(10 * mb, Sensitivity.HIGH))
        assertEquals(150, BehaviorThresholds.scaledCount(100, Sensitivity.LOW))
        assertEquals(60, BehaviorThresholds.scaledCount(100, Sensitivity.HIGH))
    }

    // -----------------------------------------------------------------------
    // a. BG_ACTIVE_UNUSED
    // -----------------------------------------------------------------------

    @Test
    fun bgActiveUnusedFires() {
        val finding = BehaviorRules.bgActiveUnused(
            input(today = day(bgRx = 6 * mb, lastUsedMs = nowMs - 4 * DAY_MS)),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertEquals(DangerSeverity.MEDIUM, finding!!.severity)
        assertTrue(finding.evidence.contains("6.0 MB"))
    }

    @Test
    fun bgActiveUnusedNegatives() {
        // Recently opened.
        assertNull(
            BehaviorRules.bgActiveUnused(
                input(today = day(bgRx = 6 * mb, lastUsedMs = nowMs - DAY_MS)),
                Sensitivity.NORMAL,
            ),
        )
        // Below byte floor at NORMAL; fires at HIGH (floor 3 MB).
        val fourMb = input(today = day(bgRx = 4 * mb, lastUsedMs = nowMs - 4 * DAY_MS))
        assertNull(BehaviorRules.bgActiveUnused(fourMb, Sensitivity.NORMAL))
        assertNotNull(BehaviorRules.bgActiveUnused(fourMb, Sensitivity.HIGH))
        // LOW raises the floor to 7.5 MB.
        assertNull(
            BehaviorRules.bgActiveUnused(
                input(today = day(bgRx = 6 * mb, lastUsedMs = nowMs - 4 * DAY_MS)),
                Sensitivity.LOW,
            ),
        )
        // Unknown network data never fires.
        assertNull(
            BehaviorRules.bgActiveUnused(
                input(today = day(bgRx = 6 * mb, lastUsedMs = nowMs - 4 * DAY_MS, netKnown = false)),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // b. BG_UPLOAD_HEAVY
    // -----------------------------------------------------------------------

    @Test
    fun bgUploadHeavyFires() {
        val finding = BehaviorRules.bgUploadHeavy(
            input(today = day(bgTx = 3 * mb, bgRx = mb / 2)),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertEquals(DangerSeverity.MEDIUM, finding!!.severity)
        assertTrue(finding.evidence.contains("6.0 times"))
    }

    @Test
    fun bgUploadHeavyNegatives() {
        // Ratio too low.
        assertNull(
            BehaviorRules.bgUploadHeavy(
                input(today = day(bgTx = 3 * mb, bgRx = 2 * mb)),
                Sensitivity.NORMAL,
            ),
        )
        // Below upload floor even with no download.
        assertNull(
            BehaviorRules.bgUploadHeavy(
                input(today = day(bgTx = mb, bgRx = 0)),
                Sensitivity.NORMAL,
            ),
        )
        // Zero download + enough upload fires.
        assertNotNull(
            BehaviorRules.bgUploadHeavy(
                input(today = day(bgTx = 2 * mb, bgRx = 0)),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // c. SPIKE_VS_BASELINE
    // -----------------------------------------------------------------------

    @Test
    fun spikeFiresHighAtEightTimes() {
        val finding = BehaviorRules.spikeVsBaseline(
            input(today = day(bgRx = 12 * mb), baseline = baselineBg(mb)),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertEquals(DangerSeverity.HIGH, finding!!.severity) // 12x
    }

    @Test
    fun spikeFiresMediumAtFourTimes() {
        val finding = BehaviorRules.spikeVsBaseline(
            input(today = day(bgRx = 13 * mb), baseline = baselineBg(3 * mb)),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertEquals(DangerSeverity.MEDIUM, finding!!.severity) // 4.3x
    }

    @Test
    fun spikeNotifArm() {
        val finding = BehaviorRules.spikeVsBaseline(
            input(today = day(notifNew = 45), baseline = baselineNotif(10)),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertEquals(DangerSeverity.MEDIUM, finding!!.severity)
    }

    @Test
    fun spikeNegatives() {
        // Above 4x but below the 10 MB floor.
        assertNull(
            BehaviorRules.spikeVsBaseline(
                input(today = day(bgRx = 5 * mb), baseline = baselineBg(mb)),
                Sensitivity.NORMAL,
            ),
        )
        // Insufficient baseline history.
        assertNull(
            BehaviorRules.spikeVsBaseline(
                input(today = day(bgRx = 50 * mb), baseline = baselineBg(mb, days = 2)),
                Sensitivity.NORMAL,
            ),
        )
        // Steady behavior.
        assertNull(
            BehaviorRules.spikeVsBaseline(
                input(today = day(bgRx = 2 * mb), baseline = baselineBg(mb)),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // d. ACTIVE_BEFORE_FIRST_OPEN
    // -----------------------------------------------------------------------

    @Test
    fun activeBeforeFirstOpenFires() {
        val finding = BehaviorRules.activeBeforeFirstOpen(
            input(
                app = app(firstInstallMs = nowMs - 2 * DAY_MS),
                today = day(bgTx = 2 * mb, lastUsedMs = 0, launches = 0),
            ),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertEquals(DangerSeverity.MEDIUM, finding!!.severity)
    }

    @Test
    fun activeBeforeFirstOpenNegatives() {
        // Opened once.
        assertNull(
            BehaviorRules.activeBeforeFirstOpen(
                input(
                    app = app(firstInstallMs = nowMs - 2 * DAY_MS),
                    today = day(bgTx = 2 * mb, launches = 1),
                ),
                Sensitivity.NORMAL,
            ),
        )
        // Old install.
        assertNull(
            BehaviorRules.activeBeforeFirstOpen(
                input(
                    app = app(firstInstallMs = nowMs - 20 * DAY_MS),
                    today = day(bgTx = 2 * mb),
                ),
                Sensitivity.NORMAL,
            ),
        )
        // Below floor.
        assertNull(
            BehaviorRules.activeBeforeFirstOpen(
                input(
                    app = app(firstInstallMs = nowMs - 2 * DAY_MS),
                    today = day(bgTx = mb / 2),
                ),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // e. FREQUENT_WAKEUPS
    // -----------------------------------------------------------------------

    @Test
    fun frequentWakeupsSeverities() {
        val low = BehaviorRules.frequentWakeups(
            input(today = day(wakeups = 250, bgRx = mb)),
            Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.LOW, low!!.severity)
        val medium = BehaviorRules.frequentWakeups(
            input(today = day(wakeups = 600, bgRx = mb)),
            Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.MEDIUM, medium!!.severity)
    }

    @Test
    fun frequentWakeupsNegatives() {
        assertNull(
            BehaviorRules.frequentWakeups(
                input(today = day(wakeups = 250, bgRx = mb, wakeupsKnown = false)),
                Sensitivity.NORMAL,
            ),
        )
        // No background activity.
        assertNull(
            BehaviorRules.frequentWakeups(
                input(today = day(wakeups = 900)),
                Sensitivity.NORMAL,
            ),
        )
        // Below floor.
        assertNull(
            BehaviorRules.frequentWakeups(
                input(today = day(wakeups = 100, bgRx = mb)),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // f. NOTIF_BURST
    // -----------------------------------------------------------------------

    @Test
    fun notifBurstArms() {
        val todayArm = BehaviorRules.notifBurst(
            input(today = day(notifNew = 120)),
            Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.MEDIUM, todayArm!!.severity)

        val nightArm = BehaviorRules.notifBurst(
            input(today = day(notifNew = 40), night = 25),
            Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.MEDIUM, nightArm!!.severity)

        val highArm = BehaviorRules.notifBurst(
            input(today = day(notifNew = 350)),
            Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.HIGH, highArm!!.severity)

        val spikeArm = BehaviorRules.notifBurst(
            input(today = day(notifNew = 90), baseline = baselineNotif(10)),
            Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.HIGH, spikeArm!!.severity) // 9x
    }

    @Test
    fun notifBurstNegatives() {
        assertNull(
            BehaviorRules.notifBurst(
                input(today = day(notifNew = 50), night = 5, baseline = baselineNotif(40)),
                Sensitivity.NORMAL,
            ),
        )
        assertNull(
            BehaviorRules.notifBurst(
                input(today = day(notifNew = 500, notifKnown = false)),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // g. PERMISSION_CHANGE_ACTIVITY
    // -----------------------------------------------------------------------

    @Test
    fun permissionChangeActivityFires() {
        val finding = BehaviorRules.permissionChangeActivity(
            input(
                today = day(bgRx = 6 * mb),
                baseline = baselineBg(mb),
                grants = listOf(
                    PermissionGrant("com.example.app", "android.permission.CAMERA", nowMs - 10 * 3_600_000L),
                ),
            ),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertEquals(DangerSeverity.HIGH, finding!!.severity)
        assertTrue(finding.explanation.contains("use the camera"))
    }

    @Test
    fun permissionChangeActivityNegatives() {
        // Non-dangerous permission.
        assertNull(
            BehaviorRules.permissionChangeActivity(
                input(
                    today = day(bgRx = 6 * mb),
                    baseline = baselineBg(mb),
                    grants = listOf(
                        PermissionGrant("com.example.app", "android.permission.INTERNET", nowMs - 3_600_000L),
                    ),
                ),
                Sensitivity.NORMAL,
            ),
        )
        // Grant outside the 48h window.
        assertNull(
            BehaviorRules.permissionChangeActivity(
                input(
                    today = day(bgRx = 6 * mb),
                    baseline = baselineBg(mb),
                    grants = listOf(
                        PermissionGrant("com.example.app", "android.permission.CAMERA", nowMs - 72 * 3_600_000L),
                    ),
                ),
                Sensitivity.NORMAL,
            ),
        )
        // Grant but no spike (2 MB vs 1 MB median is not 4x).
        assertNull(
            BehaviorRules.permissionChangeActivity(
                input(
                    today = day(bgRx = 2 * mb),
                    baseline = baselineBg(mb),
                    grants = listOf(
                        PermissionGrant("com.example.app", "android.permission.CAMERA", nowMs - 3_600_000L),
                    ),
                ),
                Sensitivity.NORMAL,
            ),
        )
        // No baseline: 12 MB clears the 10 MB no-baseline floor.
        assertNotNull(
            BehaviorRules.permissionChangeActivity(
                input(
                    today = day(bgRx = 12 * mb),
                    grants = listOf(
                        PermissionGrant("com.example.app", "android.permission.RECORD_AUDIO", nowMs - 3_600_000L),
                    ),
                ),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // h. EXCESS_BG_BATTERY_EST
    // -----------------------------------------------------------------------

    @Test
    fun batteryScoreMath() {
        // 90*1.0 + 20*1.5 + 5*2.0 = 130
        assertEquals(130.0, batteryScore(day(bgRx = 5 * mb, activeMin = 90.0, wakelockMin = 20.0)), 0.01)
    }

    @Test
    fun excessBgBatteryFiresAsEstimate() {
        val finding = BehaviorRules.excessBgBatteryEst(
            input(today = day(bgRx = 5 * mb, activeMin = 90.0, wakelockMin = 20.0)),
            Sensitivity.NORMAL,
        )
        assertNotNull(finding)
        assertTrue(finding!!.isEstimate)
        assertTrue(finding.explanation.contains("estimate", ignoreCase = true))
        val danger = finding.toDanger()
        assertEquals(DangerKind.EXCESS_BG_BATTERY, danger.kind)
        assertEquals(DangerAction.DISABLE_BG_BATTERY, danger.action)
    }

    @Test
    fun excessBgBatteryNegatives() {
        // Low score.
        assertNull(
            BehaviorRules.excessBgBatteryEst(
                input(today = day(bgRx = mb, activeMin = 20.0, wakelockMin = 10.0)),
                Sensitivity.NORMAL,
            ),
        )
        // High score from data alone but no sustained activity (min-active gate).
        assertNull(
            BehaviorRules.excessBgBatteryEst(
                input(today = day(bgRx = 100 * mb, activeMin = 0.0, wakelockMin = 0.0)),
                Sensitivity.NORMAL,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // Danger mapping + offenders
    // -----------------------------------------------------------------------

    @Test
    fun dangerMapping() {
        val unused = BehaviorRules.bgActiveUnused(
            input(today = day(bgRx = 6 * mb, lastUsedMs = nowMs - 4 * DAY_MS)),
            Sensitivity.NORMAL,
        )!!.toDanger()
        assertEquals(DangerKind.BEHAVIOR_ANOMALY, unused.kind)
        assertEquals(DangerAction.RESTRICT_BG_DATA, unused.action)
        assertEquals("behavior-bg-active-unused-com.example.app", unused.id)

        val burst = BehaviorRules.notifBurst(
            input(today = day(notifNew = 120)),
            Sensitivity.NORMAL,
        )!!.toDanger()
        assertEquals(DangerAction.DISABLE_NOTIFICATIONS, burst.action)
    }

    @Test
    fun offendersRankingAndTrends() {
        val heavy = input(
            app = app("com.example.heavy"),
            today = day(bgRx = 20 * mb, bgTx = 10 * mb, notifNew = 80, activeMin = 120.0),
            baseline = baselineBg(5 * mb),
        )
        val light = input(
            app = app("com.example.light"),
            today = day(bgRx = 2 * mb, notifNew = 5, activeMin = 10.0),
            baseline = baselineBg(2 * mb),
        )
        val offenders = BehaviorRules.computeOffenders(listOf(light, heavy), ignored = setOf("com.example.light"))
        assertEquals("com.example.heavy", offenders.topBgData.first().app.packageName)
        assertTrue(offenders.topBgData.first().trendLabel.contains("6.0×"))
        assertEquals("com.example.heavy", offenders.topNotifications.first().app.packageName)
        assertTrue(offenders.topBgBattery.first().isEstimate)
        assertTrue(offenders.topBgData.last().ignored)
        assertFalse(offenders.topBgData.first().ignored)
    }

    @Test
    fun trendLabels() {
        assertTrue(BehaviorRules.trendLabel(10.0, null).contains("still learning"))
        assertTrue(BehaviorRules.trendLabel(10.0, 0.0).contains("new activity"))
        assertTrue(BehaviorRules.trendLabel(20.0, 10.0).startsWith("↑"))
        assertTrue(BehaviorRules.trendLabel(5.0, 10.0).startsWith("↓"))
        assertTrue(BehaviorRules.trendLabel(10.0, 10.0).startsWith("→"))
    }

    @Test
    fun evaluateCombinesRules() {
        val findings = BehaviorRules.evaluate(
            input(
                today = day(
                    bgRx = 2 * mb, bgTx = 8 * mb,
                    lastUsedMs = nowMs - 5 * DAY_MS,
                    notifNew = 150,
                ),
            ),
            Sensitivity.NORMAL,
        )
        val rules = findings.map { it.rule }.toSet()
        assertTrue(BehaviorRule.BG_ACTIVE_UNUSED in rules)
        assertTrue(BehaviorRule.BG_UPLOAD_HEAVY in rules)
        assertTrue(BehaviorRule.NOTIF_BURST in rules)
    }
}
