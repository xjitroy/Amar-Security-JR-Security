package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class VpnExitCountryTest {
    @Test fun selectedCountryMapping(){
        assertEquals("CA",VpnExitCountry.expected(VpnCountry.CANADA))
        assertEquals("IN",VpnExitCountry.expected(VpnCountry.INDIA))
        assertEquals("US",VpnExitCountry.expected(VpnCountry.USA))
    }
    @Test fun exactCountryNotDataCenter(){
        assertEquals("CA",VpnExitCountry.parse("colo=DEL\nloc=CA\nip=example"))
        assertNull(VpnExitCountry.parse("colo=YYZ\n"))
        assertNull(VpnExitCountry.parse("loc=CA\nloc=US"))
        assertNull(VpnExitCountry.parse("loc=XX"))
        assertNull(VpnExitCountry.parse("loc=ca"))
        assertNull(VpnExitCountry.parse("x".repeat(4097)))
    }
    @Test fun expandedCountryCodesAreUnique(){
        assertEquals(27,VpnCountry.entries.size)
        assertEquals(27,VpnCountry.entries.map{VpnExitCountry.expected(it)}.distinct().size)
        assertEquals(10,VpnCountry.entries.count{it.protonFreeListed})
        assertFalse(VpnCountry.INDIA.protonFreeListed)
    }
}
