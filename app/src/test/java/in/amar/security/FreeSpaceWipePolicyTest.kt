package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class FreeSpaceWipePolicyTest {
    @Test fun neverTargetsReservedSpace() {
        val g=FreeSpaceWipePolicy.GIB
        assertEquals(0L,FreeSpaceWipePolicy.budget(128*g,3*g))
        assertEquals(0,FreeSpaceWipePolicy.nextWrite(128*g,0,Long.MAX_VALUE))
        assertTrue(FreeSpaceWipePolicy.budget(128*g,60*g)<54*g)
    }
    @Test fun respectsRemainingAndChangingSpace() {
        val g=FreeSpaceWipePolicy.GIB
        assertEquals(123,FreeSpaceWipePolicy.nextWrite(64*g,30*g,123))
        assertEquals(0,FreeSpaceWipePolicy.nextWrite(64*g,2*g,123))
        assertEquals(0,FreeSpaceWipePolicy.nextWrite(64*g,30*g,-1))
    }
    @Test fun actualProgressOnly() {
        assertEquals(0,FreeSpaceWipePolicy.progress(10,0))
        assertEquals(50,FreeSpaceWipePolicy.progress(50,100))
        assertEquals(99,FreeSpaceWipePolicy.progress(99,100))
    }
}
