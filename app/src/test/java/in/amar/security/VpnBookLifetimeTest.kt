package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class VpnBookLifetimeTest{
    @Test fun conservativeAgeLimit(){
        val start=1000L
        assertEquals(VpnBookLifetime.VALID,VpnBookLifetime.remaining(start,start))
        assertFalse(VpnBookLifetime.renewalDue(start,start+5*VpnBookLifetime.DAY))
        assertTrue(VpnBookLifetime.renewalDue(start,start+6*VpnBookLifetime.DAY))
        assertEquals(0L,VpnBookLifetime.remaining(start,start+7*VpnBookLifetime.DAY))
        assertEquals(0L,VpnBookLifetime.remaining(start,start-1))
    }
}
