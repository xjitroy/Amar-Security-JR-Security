package com.appcontrol.pro.v2

import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryUsageRank
import com.appcontrol.pro.ui.v2.state.batteryRankScore
import com.appcontrol.pro.ui.v2.state.rankBatteryApps
import com.appcontrol.pro.v2.data.BatteryDaySnapshot
import com.appcontrol.pro.v2.data.BatteryDayUse
import com.appcontrol.pro.v2.data.BatteryLevelSample
import com.appcontrol.pro.v2.data.BatterySnapshotStore
import com.appcontrol.pro.v2.data.WindowUsage
import com.appcontrol.pro.v2.data.averageBatteryPercents
import com.appcontrol.pro.v2.data.batteryWindowDays
import com.appcontrol.pro.v2.data.drainPercentPerDay
import com.appcontrol.pro.v2.data.estimateBatteryPercents
import com.appcontrol.pro.v2.data.formatPercentFigure
import com.appcontrol.pro.v2.data.splitBatteryPercent
import com.appcontrol.pro.v2.platform.DumpsysParsers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale
import kotlin.math.abs

/**
 * v2.1.4 Worker A: battery-% calculation — proportionality
 * (shares sum toward total drain, BG + FG == total per app),
 * 7d/15d window averaging, estimate marking without
 * batterystats, batterystats parsing, background-weighted
 * ranking by battery %.
 */
class V214BatteryPercentTest {

    private fun day(
        epochDay: Long,
        perPackage: Map<String, BatteryDayUse>,
        totalMah: Double? = 1000.0,
        drain: Double? = 50.0,
    ) = BatteryDaySnapshot(epochDay, perPackage, totalMah, drain)

    // -- Proportionality --------------------------------------------------------

    @Test
    fun sharesSumTowardTotalDrain() {
        // 1000 mAh total (incl. 200 mAh device-level), 50% drain:
        // app shares sum to 40% of charge, remainder is device use.
        val snapshot = day(
            1,
            mapOf(
                "com.example.a" to BatteryDayUse(60.0, 30.0, powerMah = 500.0),
                "com.example.b" to BatteryDayUse(10.0, 90.0, powerMah = 300.0),
            ),
        )
        val result = averageBatteryPercents(listOf(snapshot))
        assertEquals(25.0, result.getValue("com.example.a").totalPercent, 0.001)
        assertEquals(15.0, result.getValue("com.example.b").totalPercent, 0.001)
        val sum = result.values.sumOf { it.totalPercent }
        assertEquals(40.0, sum, 0.001)
        assertTrue("shares must not exceed total drain", sum <= 50.0)
    }

    @Test
    fun bgPlusFgEqualsTotalPerApp() {
        val snapshot = day(
            1,
            mapOf(
                "com.example.a" to BatteryDayUse(60.0, 30.0, powerMah = 500.0),
                "com.example.b" to BatteryDayUse(0.0, 0.0, powerMah = 100.0),
            ),
        )
        val result = averageBatteryPercents(listOf(snapshot))
        val a = result.getValue("com.example.a")
        // 25% total split 30:60 bg:fg.
        assertEquals(25.0 * 30.0 / 90.0, a.bgPercent, 0.001)
        assertEquals(25.0 - a.bgPercent, a.fgPercent, 0.001)
        assertEquals(a.totalPercent, a.bgPercent + a.fgPercent, 0.0001)
        // Power with no measured time attributes to background.
        val b = result.getValue("com.example.b")
        assertEquals(5.0, b.bgPercent, 0.001)
        assertEquals(0.0, b.fgPercent, 0.001)
    }

    @Test
    fun splitWeightsAreProportional() {
        val (bgOnly, fgOnly) = splitBatteryPercent(10.0, fgMinutes = 0.0, bgMinutes = 40.0)
        assertEquals(10.0, bgOnly, 0.001)
        assertEquals(0.0, fgOnly, 0.001)
        val (bgFg, fgFg) = splitBatteryPercent(10.0, fgMinutes = 80.0, bgMinutes = 0.0)
        assertEquals(0.0, bgFg, 0.001)
        assertEquals(10.0, fgFg, 0.001)
    }

    // -- Window averaging ---------------------------------------------------------

    @Test
    fun windowRuleUses7Then15Days() {
        assertEquals(0, batteryWindowDays(0))
        assertEquals(3, batteryWindowDays(3))
        assertEquals(7, batteryWindowDays(7))
        assertEquals(7, batteryWindowDays(14))
        assertEquals(15, batteryWindowDays(15))
        assertEquals(15, batteryWindowDays(30))
    }

    @Test
    fun averagingUsesLastWindowDays() {
        // 20 days: app drains 10% daily for the first 5 days,
        // 20% daily after. 15-day window average must be 20.
        val snapshots = (1L..20L).map { d ->
            val mah = if (d <= 5) 100.0 else 200.0
            day(
                d,
                mapOf("com.example.a" to BatteryDayUse(60.0, 0.0, powerMah = mah)),
                totalMah = 1000.0,
                drain = 100.0,
            )
        }
        val result = averageBatteryPercents(snapshots)
        val a = result.getValue("com.example.a")
        assertEquals(15, a.windowDays)
        assertEquals(20.0, a.totalPercent, 0.001)
        assertEquals(false, a.estimated)
    }

    @Test
    fun unusableDaysAreSkippedNotFabricated() {
        val snapshots = listOf(
            day(1, mapOf("com.example.a" to BatteryDayUse(60.0, 0.0, 500.0))),
            day(
                2,
                mapOf("com.example.a" to BatteryDayUse(60.0, 0.0, 500.0)),
                totalMah = null, drain = null,
            ),
            day(3, mapOf("com.example.a" to BatteryDayUse(60.0, 0.0, 500.0))),
        )
        val result = averageBatteryPercents(snapshots)
        val a = result.getValue("com.example.a")
        assertEquals(2, a.windowDays)
        assertEquals(25.0, a.totalPercent, 0.001)
        assertTrue(averageBatteryPercents(listOf(snapshots[1])).isEmpty())
    }

    // -- Estimate path --------------------------------------------------------------

    @Test
    fun estimatesAreMarkedAndProportional() {
        val usage = mapOf(
            "com.example.fg" to WindowUsage(fgMinutes = 100.0, bgMinutes = 0.0),
            "com.example.bg" to WindowUsage(fgMinutes = 0.0, bgMinutes = 100.0),
        )
        val result = estimateBatteryPercents(usage, drainPercentPerDay = 40.0, windowDays = 7)
        assertTrue(result.values.all { it.estimated })
        assertTrue(result.values.all { it.windowDays == 7 })
        // Weights 100 vs 35: shares of 40% drain.
        assertEquals(40.0 * 100.0 / 135.0, result.getValue("com.example.fg").totalPercent, 0.001)
        assertEquals(40.0 * 35.0 / 135.0, result.getValue("com.example.bg").totalPercent, 0.001)
        assertEquals(40.0, result.values.sumOf { it.totalPercent }, 0.001)
        assertEquals(0.0, result.getValue("com.example.fg").bgPercent, 0.001)
        assertEquals(0.0, result.getValue("com.example.bg").fgPercent, 0.001)
        // Unknown drain: no invented figures.
        assertTrue(estimateBatteryPercents(usage, null, 7).isEmpty())
        assertTrue(estimateBatteryPercents(emptyMap(), 40.0, 7).isEmpty())
    }

    @Test
    fun drainPerDayFromLevelSamples() {
        val hour = 60L * 60 * 1000
        val samples = listOf(
            BatteryLevelSample(0L, 100),
            BatteryLevelSample(12 * hour, 76),
            BatteryLevelSample(24 * hour, 52),
            BatteryLevelSample(25 * hour, 90), // charging jump ignored
        )
        // Drops: 24 + 24 over 25 h.
        assertEquals(48.0 / (25.0 / 24.0), drainPercentPerDay(samples)!!, 0.01)
        assertEquals(null, drainPercentPerDay(listOf(BatteryLevelSample(0L, 50))))
        assertEquals(
            null,
            drainPercentPerDay(
                listOf(BatteryLevelSample(0L, 50), BatteryLevelSample(30 * 60_000L, 49)),
            ),
        )
    }

    // -- Batterystats parsing ---------------------------------------------------------

    @Test
    fun parsesPowerUseItemsAndDischarge() {
        val text = """
            9,0,i,bt,1000,86400000,80000000,86400000,80000000,123456
            9,0,i,dc,90,40,0,0,50,10,40
            9,10123,i,wl,SyncWake,3600000,12
            9,10123,i,pwi,cpu,120.5
            9,10123,i,pwi,wakelock,30.0
            9,10456,i,pwi,cpu,49.5
            9,0,i,pwi,screen,800.0
            9,10123,l,pwi,cpu,999.0
        """.trimIndent()
        val parsed = DumpsysParsers.parseBatterystatsCheckin(text)
        assertEquals(150.5, parsed.powerMahByUid[10123]!!, 0.001)
        assertEquals(49.5, parsed.powerMahByUid[10456]!!, 0.001)
        // "i" aggregation wins; partial "l" window never double counts.
        assertEquals(1000.0, parsed.totalPowerMah, 0.001)
        assertEquals(50.0, parsed.dischargePercent!!, 0.001)
        assertEquals(3_600_000L, parsed.wakelockMsByUid[10123])
    }

    @Test
    fun parserFailsSoftOnGarbage() {
        val parsed = DumpsysParsers.parseBatterystatsCheckin("not,a,real\ncheckin,output")
        assertTrue(parsed.powerMahByUid.isEmpty())
        assertEquals(0.0, parsed.totalPowerMah, 0.0)
        assertEquals(null, parsed.dischargePercent)
    }

    // -- Snapshot codec -----------------------------------------------------------------

    @Test
    fun snapshotCodecRoundTrips() {
        val snapshot = BatteryDaySnapshot(
            epochDay = 20_000L,
            perPackage = mapOf(
                "com.example.a" to BatteryDayUse(60.5, 30.25, 123.5),
                "com.example.b" to BatteryDayUse(0.0, 10.0, null),
            ),
            totalPowerMah = 999.5,
            drainPercent = 42.0,
        )
        val decoded = BatterySnapshotStore.decodeSnapshot(
            BatterySnapshotStore.encodeSnapshot(snapshot),
        )
        assertEquals(snapshot, decoded)
        assertEquals(null, BatterySnapshotStore.decodeSnapshot("garbage"))
        val upserted = BatterySnapshotStore.upsert(listOf(snapshot), snapshot.copy(drainPercent = 10.0))
        assertEquals(1, upserted.size)
        assertEquals(10.0, upserted[0].drainPercent!!, 0.001)
    }

    // -- Ranking by battery % -------------------------------------------------------------

    @Test
    fun rankingIsBackgroundWeightedByBatteryPercent() {
        fun item(pkg: String, bg: Double, fg: Double) = BatteryAppItem(
            packageName = pkg,
            appName = pkg,
            usageRank = BatteryUsageRank(
                batteryBgPercent = bg,
                batteryFgPercent = fg,
                batteryWindowDays = 7,
            ),
        )
        // Equal totals: background-heavy ranks first.
        val ranked = rankBatteryApps(
            listOf(
                item("com.example.fgheavy", bg = 1.0, fg = 3.0),
                item("com.example.bgheavy", bg = 3.0, fg = 1.0),
            ),
        )
        assertEquals("com.example.bgheavy", ranked.first().packageName)
        assertEquals(5.5, batteryRankScore(ranked.first().usageRank), 0.001)
        // Battery tier outranks plain foreground minutes.
        val withFgOnly = BatteryAppItem(
            packageName = "com.example.fgonly",
            appName = "FgOnly",
            usageRank = BatteryUsageRank(foregroundMinutes = 600.0),
        )
        assertEquals(
            "com.example.bgheavy",
            rankBatteryApps(listOf(withFgOnly, ranked.first())).first().packageName,
        )
    }

    // -- Badge figures -----------------------------------------------------------------------

    @Test
    fun percentFiguresFormatToOneDecimal() {
        assertEquals("3.2", formatPercentFigure(3.24, Locale.US))
        assertEquals("3.3", formatPercentFigure(3.25, Locale.US))
        assertEquals("0.0", formatPercentFigure(-1.0, Locale.US))
        assertEquals("12.0", formatPercentFigure(12.04, Locale.US))
        // Rounded badge parts stay within 0.1 of the rounded total.
        val bg = 1.14
        val fg = 2.06
        val totalRounded = formatPercentFigure(bg + fg, Locale.US).toDouble()
        val partsRounded = formatPercentFigure(bg, Locale.US).toDouble() +
            formatPercentFigure(fg, Locale.US).toDouble()
        assertTrue(abs(totalRounded - partsRounded) <= 0.11)
    }
}
