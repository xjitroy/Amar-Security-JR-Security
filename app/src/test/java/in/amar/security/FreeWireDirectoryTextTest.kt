package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class FreeWireDirectoryTextTest{
    @Test fun exactOfficialLabels(){
        val rows=FreeWireProvider.parseServerText("US Server 1 us16.vpnbook.com\nCanada Server 2 ca196.vpnbook.com\nUK Server 1 uk205.vpnbook.com")
        assertEquals(setOf("us16.vpnbook.com"),rows["US"])
        assertEquals(setOf("ca196.vpnbook.com"),rows["CA"])
        assertEquals(setOf("uk205.vpnbook.com"),rows["GB"])
    }
    @Test(expected=IllegalStateException::class) fun noUnrecognizedList(){
        FreeWireProvider.parseServerText("US Server 1 evil.example")
    }
    @Test(expected=IllegalStateException::class) fun noAmbiguousCountry(){
        FreeWireProvider.parseServerText("US Server 1 us16.vpnbook.com Canada Server 2 us16.vpnbook.com")
    }
    @Test(expected=IllegalStateException::class) fun noSuffixSpoof(){
        FreeWireProvider.parseServerText("US Server 1 us16.vpnbook.com.evil.example")
    }
}
