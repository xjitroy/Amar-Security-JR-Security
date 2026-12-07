package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class NativeControlTest{
    @Test fun onlyDeclaredRuntimeGrantIsEvidence(){
        assertNull(nativeNotificationGrant(32,true,true))
        assertNull(nativeNotificationGrant(35,false,false))
        assertEquals(true,nativeNotificationGrant(35,true,true))
        assertEquals(false,nativeNotificationGrant(35,true,false))
    }
}
