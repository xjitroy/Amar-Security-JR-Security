package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.db.NotifDayCount
import com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals
import com.appcontrol.pro.v2.platform.DumpsysParsers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Dumpsys parsers and notification rates. (Smart Run schedule math
 * was removed in v2.1.3 — unified scheduling lives in ScanSchedule;
 * see UnifiedScanScheduleTest.) */
class ParsersAndScheduleTest {

    @Test
    fun batterystatsCheckinParsesWakelocksAndRealtime() {
        val text = """
            9,0,i,bt,1700000000000,86400000,43200000
            9,10123,i,wl,*alarm*,3600000,12,0,0,0
            9,10123,i,wl,AudioMix,1800000,4,0,0,0
            9,10444,i,wl,SyncLoop,600000,3,0,0,0
            9,10123,i,pr,com.example.app,1000,2
            garbage line
        """.trimIndent()
        val parsed = DumpsysParsers.parseBatterystatsCheckin(text)
        assertEquals(5_400_000L, parsed.wakelockMsByUid[10123])
        assertEquals(600_000L, parsed.wakelockMsByUid[10444])
        assertEquals(86_400_000L, parsed.batteryRealtimeMs)
        // 90 min over exactly 24 h realtime → 90 min/day.
        assertEquals(90.0, DumpsysParsers.wakelockMinutesPer24h(5_400_000L, 86_400_000L), 0.01)
        // Half a day of realtime doubles the normalized rate.
        assertEquals(180.0, DumpsysParsers.wakelockMinutesPer24h(5_400_000L, 43_200_000L), 0.01)
        // No anchor → raw minutes.
        assertEquals(90.0, DumpsysParsers.wakelockMinutesPer24h(5_400_000L, null), 0.01)
    }

    @Test
    fun batterystatsParserFailsSoft() {
        assertTrue(DumpsysParsers.parseBatterystatsCheckin(null).wakelockMsByUid.isEmpty())
        assertTrue(DumpsysParsers.parseBatterystatsCheckin("").wakelockMsByUid.isEmpty())
        assertNull(DumpsysParsers.parseBatterystatsCheckin("nonsense").batteryRealtimeMs)
    }

    @Test
    fun alarmWakeupsParse() {
        val text = """
            Alarm stats:
              +1h2m3s4ms 42 wakes 123 alarms: u0a123:com.example.app
              +5m0s 1500 wakeups 2000 alarms: u0a444:com.chatty.app
              some unrelated line with 99 wakes but no package token here
        """.trimIndent()
        val parsed = DumpsysParsers.parseAlarmWakeups(text)
        assertEquals(42L, parsed["com.example.app"])
        assertEquals(1500L, parsed["com.chatty.app"])
        // 1500 wakeups over 3 days uptime → 500/day.
        assertEquals(500.0, DumpsysParsers.wakeupsPerDay(1500, 3L * 86_400_000), 0.01)
        // Under a day of uptime: raw count (already proves excess).
        assertEquals(1500.0, DumpsysParsers.wakeupsPerDay(1500, 3_600_000), 0.01)
    }

    @Test
    fun notificationRatesDivideByCoveredDays() {
        val buckets = listOf(
            NotifDayCount("2026-12-05", newCount = 120, eventCount = 360),
            NotifDayCount("2026-12-06", newCount = 80, eventCount = 240),
            NotifDayCount("2026-12-07", newCount = 100, eventCount = 300),
        )
        val (newPerDay, eventsPerDay) = AndroidExtendedUsageSignals.ratesFromBuckets(buckets)
        assertEquals(100.0, newPerDay!!, 0.01)
        assertEquals(300.0, eventsPerDay!!, 0.01)
        val (noneNew, noneEvents) = AndroidExtendedUsageSignals.ratesFromBuckets(emptyList())
        assertNull(noneNew)
        assertNull(noneEvents)
    }

}
