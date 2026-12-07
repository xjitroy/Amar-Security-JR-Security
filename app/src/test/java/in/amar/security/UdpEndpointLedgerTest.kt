package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test

class UdpEndpointLedgerTest {
    @Test fun aggregatesActualEventsByRemoteEndpoint(){
        val l=UdpEndpointLedger()
        l.record("192.0.2.1",53,10,false)
        l.record("192.0.2.1",53,20,true)
        l.record("192.0.2.1",53,30,false)
        l.record("192.0.2.1",443,40,false)
        l.record("2001:db8::1",53,50,false)
        val rows=l.snapshot()
        assertEquals(3,rows.size)
        assertEquals("2001:db8::1",rows.first().address)
        val dns=rows.first{it.address=="192.0.2.1"&&it.port==53}
        assertEquals(2L,dns.sent);assertEquals(1L,dns.replies)
        assertEquals(10L,dns.firstSeen);assertEquals(30L,dns.lastSeen)
    }
    @Test fun boundedAndCleared(){
        val l=UdpEndpointLedger(2)
        l.record("192.0.2.1",53,1,false)
        l.record("192.0.2.2",53,2,false)
        l.record("192.0.2.3",53,3,false)
        assertTrue(l.overflow);assertEquals(2,l.snapshot().size)
        l.record("192.0.2.1",53,4,true)
        assertEquals(1L,l.snapshot().first().replies)
        l.clear();assertFalse(l.overflow);assertTrue(l.snapshot().isEmpty())
    }
    @Test fun snapshotsDoNotChange(){
        val l=UdpEndpointLedger()
        l.record("192.0.2.1",53,1,false)
        val before=l.snapshot()
        l.record("192.0.2.1",53,2,false)
        assertEquals(1L,before.single().sent)
        assertEquals(2L,l.snapshot().single().sent)
    }
}
