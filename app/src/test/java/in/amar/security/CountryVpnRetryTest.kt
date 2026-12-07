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
    @Test fun qualityRanksFasterSuccessfulCandidateWithoutStarvation(){
        val retry=CountryVpnRetry(listOf("slow","fast","unknown","last")){it}
        assertEquals(listOf("slow","fast","unknown","last"),List(4){retry.next()})
        retry.recordSuccess("slow",9000)
        retry.recordSuccess("fast",1000)
        retry.recordFailure("last")
        assertEquals(listOf("fast","slow","unknown","last"),List(4){retry.next()})
    }
    @Test fun countryPoolSnapshotNeverChanges(){
        val pool=mutableListOf("CA1","CA2")
        val retry=CountryVpnRetry(pool){it}
        pool.clear();pool.add("US1")
        repeat(10000){assertTrue(retry.next() in listOf("CA1","CA2"))}
    }
    @Test fun failedCandidateStillGetsAnotherRound(){
        val retry=CountryVpnRetry(listOf("CA1","CA2","CA3")){it}
        repeat(100){val round=List(3){retry.next()};assertEquals(setOf("CA1","CA2","CA3"),round.toSet());retry.recordFailure("CA1")}
    }
}
