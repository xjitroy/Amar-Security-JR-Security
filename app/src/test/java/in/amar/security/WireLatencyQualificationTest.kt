package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class WireLatencyQualificationTest{
    @Test fun measuredFirstUnknownLast(){
        assertEquals(listOf("b","a","c"),WireLatencyQualification.rank(listOf("a","b","c"),mapOf("a" to 85L,"b" to 25L)))
        assertEquals(listOf("a","b"),WireLatencyQualification.rank(listOf("a","b"),emptyMap()))
    }
}
