package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test

class TunPacketPumpTest {
    private class Fake : TunIo {
        var input = ByteArray(40) { 7 }
        var reads = 0
        var writes = 0
        var result = 0
        var last = ByteArray(0)
        override fun read(buffer: ByteArray): Int {
            reads++
            input.copyInto(buffer, endIndex = minOf(input.size, buffer.size))
            return minOf(input.size, buffer.size)
        }
        override fun write(packet: ByteArray, length: Int): Int {
            writes++
            last = packet.copyOf(length)
            return result
        }
    }
    @Test fun retainsIngressWithoutRereadingUntilAccepted() {
        val io = Fake()
        val p = TunPacketPump(io){true}
        assertEquals(TunStep.BACKPRESSURE,p.readStep(true){_,_->false})
        assertFalse(p.canRead)
        assertTrue(p.hasIngress)
        assertEquals(TunStep.PROGRESS,p.readStep(false){b,n->
            assertArrayEquals(io.input,b.copyOf(n)); true
        })
        assertEquals(1,io.reads)
        assertTrue(p.canRead)
        assertFalse(p.hasIngress)
    }
    @Test fun oversizeNeverReachesSink() {
        val io=Fake().apply { input=ByteArray(1501) }
        val p=TunPacketPump(io){true}
        assertEquals(TunStep.DROPPED,p.readStep(true){_,_->error("oversize accepted")})
        assertTrue(p.canRead)
    }
    @Test fun egressRetryPreservesWholePacket() {
        val io=Fake()
        val p=TunPacketPump(io){true}
        val packet=ByteArray(40){9}
        assertTrue(p.queueEgress(packet,40))
        packet.fill(0)
        assertFalse(p.queueEgress(packet,40))
        assertEquals(TunStep.BACKPRESSURE,p.writeStep(true))
        assertTrue(p.wantsWrite)
        io.result=40
        assertEquals(TunStep.PROGRESS,p.writeStep(true))
        assertArrayEquals(ByteArray(40){9},io.last)
        assertFalse(p.wantsWrite)
        assertEquals(2,io.writes)
    }
    @Test fun shortWriteFailsClosed() {
        val io=Fake().apply{result=10}
        val p=TunPacketPump(io){true}
        assertTrue(p.queueEgress(ByteArray(40),40))
        assertEquals(TunStep.FAILED,p.writeStep(true))
        assertEquals(TunStep.FAILED,p.writeStep(true))
        assertEquals(1,io.writes)
        assertFalse(p.wantsWrite)
    }
    @Test fun revocationDiscardsPendingBytesAndStopsIo() {
        val io=Fake()
        var allowed=true
        val p=TunPacketPump(io){allowed}
        assertTrue(p.queueEgress(ByteArray(40),40))
        assertEquals(TunStep.BACKPRESSURE,p.readStep(true){_,_->false})
        allowed=false
        assertEquals(TunStep.FAILED,p.writeStep(true))
        allowed=true
        assertEquals(TunStep.FAILED,p.readStep(true){_,_->error("revoked")})
        assertEquals(0,io.writes)
        assertFalse(p.hasIngress)
        assertFalse(p.wantsWrite)
    }
}
