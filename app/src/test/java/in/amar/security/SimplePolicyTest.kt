package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class SimplePolicyTest{
    @Test fun dataPolicyRejectsAmbiguity(){
        assertEquals("blocked",parseSimpleData("Global Data Saver: On · UID: Denylist reported"))
        assertNull(parseSimpleData("Global Data Saver: On · UID: Both lists reported; ambiguous"))
        assertFalse(validSimpleState(0,"blocked"))
    }
    @Test fun batteryUserExemption(){
        val raw="system,android,1000\nuser,com.test,10001"
        assertEquals(true,readUserBatteryExemption(raw,"com.test",10001))
        assertEquals(false,readUserBatteryExemption(raw,"com.other",10002))
        assertNull(readUserBatteryExemption(raw,"android",10001))
        assertNull(readUserBatteryExemption(raw,"com.test",10002))
        assertNull(readUserBatteryExemption("error","com.test",10001))
    }
    @Test fun singleUserOnly(){
        assertTrue(singlePrimaryUser("Users:\n UserInfo{0:Owner:13} running"))
        assertFalse(singlePrimaryUser("Users:\n UserInfo{0:Owner:13} running\n UserInfo{10:Work:30}"))
        assertFalse(singlePrimaryUser(null))
    }
}
