package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class HibernationStateTest{
    @Test fun onlyExactBooleanOutput(){
        assertEquals(true,parseHibernationState("true\n"))
        assertEquals(false,parseHibernationState("false\r\n"))
        for(raw in listOf(null,"","TRUE","1","false\nError","Unknown command","SecurityException"))assertNull(parseHibernationState(raw))
    }
}
