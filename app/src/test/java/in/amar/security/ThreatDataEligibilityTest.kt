package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class ThreatDataEligibilityTest{
    @Test fun onlyConservativeSystemTargets(){
        fun test(core:Boolean=false,persistent:Boolean=false,unique:Boolean=true,current:Boolean=true,complete:Boolean=true,role:Boolean=false,launcher:Boolean=true,identity:Boolean=true)=
            ThreatDataEligibility.systemCandidate(true,core,persistent,unique,current,complete,role,launcher,identity)
        assertTrue(test())
        assertFalse(test(core=true))
        assertFalse(test(persistent=true))
        assertFalse(test(unique=false))
        assertFalse(test(current=false))
        assertFalse(test(complete=false))
        assertFalse(test(role=true))
        assertFalse(test(launcher=false))
        assertFalse(test(identity=false))
    }
}
