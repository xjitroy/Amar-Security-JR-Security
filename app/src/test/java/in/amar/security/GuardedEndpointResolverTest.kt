package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class GuardedEndpointResolverTest{
    @Test fun cyclesAllResolvedCandidates(){
        val values=listOf("a","b","c")
        assertEquals("a",GuardedEndpointResolver.choose(values,0L))
        assertEquals("b",GuardedEndpointResolver.choose(values,1L))
        assertEquals("c",GuardedEndpointResolver.choose(values,2L))
        assertEquals("a",GuardedEndpointResolver.choose(values,3L))
        assertNull(GuardedEndpointResolver.choose(emptyList<String>(),0L))
        assertEquals("c",GuardedEndpointResolver.choose(values,-1L))
    }
}
