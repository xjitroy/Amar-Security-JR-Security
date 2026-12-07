package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class FullScanScheduleTest{
    @Test fun defaultAndLegacyMigration(){
        assertEquals("14",SimpleSchedule.normalizeMode(null))
        assertEquals("14",SimpleSchedule.normalizeMode("auto"))
        assertEquals("7",SimpleSchedule.normalizeMode("week"))
        assertEquals("15",SimpleSchedule.normalizeMode("15"))
        assertEquals("off",SimpleSchedule.normalizeMode("off"))
    }
    @Test fun noEarlyFullScan(){
        val day=86400000L;val last=100*day
        assertFalse(SimpleSchedule.due(last+6*3600000L,last,last,14))
        assertFalse(SimpleSchedule.due(last+13*day,last,last,14))
        assertTrue(SimpleSchedule.due(last+14*day,last,last,14))
        assertFalse(SimpleSchedule.due(last-1,last,last,14))
        assertFalse(SimpleSchedule.due(last+14*day,last,last+14*day-1000,14))
        assertTrue(SimpleSchedule.due(last,0,0,14))
    }
}
