package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class FreeRelayDirectoryTest {
    private val header="*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
    @Test fun strictCountryAndQuality(){
        val rows=FreeRelayDirectory.parse((header+
            "ca1,192.0.2.1,10,50,1000,Canada,CA,0\n"+
            "us1,192.0.2.2,999,1,9999,United States,US,0\n"+
            "ca2,192.0.2.3,20,10,1000,Canada,CA,0\n"+
            "ca2,192.0.2.3,20,10,1000,Canada,CA,0\n*\n").reader().buffered())
        assertEquals(listOf("ca2","ca1"),FreeRelayDirectory.ranked(rows,VpnCountry.CANADA).map{it.host})
        assertTrue(FreeRelayDirectory.ranked(rows,VpnCountry.INDIA).isEmpty())
    }
    @Test(expected=IllegalStateException::class) fun truncatedRejected(){
        FreeRelayDirectory.parse(header.reader().buffered())
    }
}
