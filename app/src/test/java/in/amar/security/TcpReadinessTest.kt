package `in`.amar.security

import java.nio.channels.SelectionKey
import org.junit.Assert.assertEquals
import org.junit.Test

class TcpReadinessTest {
    @Test fun connectionRequestsOnlyConnectReadiness() {
        assertEquals(SelectionKey.OP_CONNECT, tcpInterestMask(false,false,false,true,true))
    }
    @Test fun idleConnectedSocketDoesNotRequestWrite() {
        assertEquals(0,tcpInterestMask(true,false,false,false,false))
        assertEquals(SelectionKey.OP_READ,tcpInterestMask(true,false,false,true,false))
        assertEquals(SelectionKey.OP_READ or SelectionKey.OP_WRITE,
            tcpInterestMask(true,false,false,true,true))
    }
    @Test fun halfClosedDirectionsStopRequestingEvents() {
        assertEquals(SelectionKey.OP_WRITE,tcpInterestMask(true,true,false,true,true))
        assertEquals(SelectionKey.OP_READ,tcpInterestMask(true,false,true,true,true))
        assertEquals(0,tcpInterestMask(true,true,true,true,true))
    }
    @Test fun earliestDeadlineAndBoundedIdleWait() {
        assertEquals(0L,tcpWaitMillis(100,100,null))
        assertEquals(0L,tcpWaitMillis(100,1000,99))
        assertEquals(15L,tcpWaitMillis(100,1000,115))
        assertEquals(50L,tcpWaitMillis(100,150,null))
        assertEquals(1000L,tcpWaitMillis(100,Long.MAX_VALUE,null))
    }
}
