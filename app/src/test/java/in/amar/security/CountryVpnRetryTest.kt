package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class CountryVpnRetryTest {
    @Test fun cyclesWithoutImmediateRepeat(){
        val retry=CountryVpnRetry(listOf("CA1","CA2","CA3")){it}
        assertEquals(listOf("CA1","CA2","CA3","CA1","CA2","CA3"),List(6){retry.next()})
    }
    @Test fun avoidsBoundaryRepeat(){
        var n=0
        val retry=CountryVpnRetry(listOf(1,2)){if(n++==0)it else it.reversed()}
        assertEquals(listOf(1,2,1,2),List(4){retry.next()})
    }
    @Test fun backoffBounded(){
        val retry=CountryVpnRetry(listOf(1))
        assertNull(CountryVpnRetry<Int>(emptyList()).next())
        repeat(100){assertTrue(retry.failureDelayMs() in 2000L..30000L)}
        retry.connected();assertEquals(2000L,retry.failureDelayMs())
    }
}
