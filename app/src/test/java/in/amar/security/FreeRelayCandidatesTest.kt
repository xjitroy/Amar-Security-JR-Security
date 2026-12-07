package `in`.amar.security
import java.util.Base64
import org.junit.Assert.*
import org.junit.Test
class FreeRelayCandidatesTest {
    private val header="*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
    private fun row(host:String,ip:String,country:String,ping:Int,role:Boolean=true):String{
        val raw="client\ndev tun\nproto udp\nremote $ip 1194\n"+(if(role)"remote-cert-tls server\n" else "")+"<ca>\nTEST FIXTURE ONLY\n</ca>\n"
        val encoded=Base64.getEncoder().encodeToString(raw.toByteArray())
        return "$host,$ip,100,$ping,1000,Country,$country,0,0,0,0,Log,Operator,Message,$encoded\n"
    }
    @Test fun keepsOnlyTenForSelectedCountryAndRequiresServerRole(){
        val csv=header+(1..12).joinToString(""){row("ca$it","192.0.2.$it","CA",100-it)}+
            row("us","192.0.2.50","US",1)+row("unsafe","192.0.2.51","CA",1,false)+"*\n"
        val result=FreeRelayDirectory.parseCandidates(csv.reader().buffered(),VpnCountry.CANADA)
        try{
            assertEquals(10,result.size)
            assertEquals("ca12",result.first().relay.host)
            assertTrue(result.all{it.relay.country=="CA"&&it.relay.host!="unsafe"})
            assertTrue(result.first().withProfile{it.toString(Charsets.UTF_8).contains("remote-cert-tls server")})
        }finally{result.forEach{it.close()}}
    }
    @Test(expected=IllegalStateException::class) fun truncatedFeedRejected(){
        FreeRelayDirectory.parseCandidates((header+row("ca1","192.0.2.1","CA",10)).reader().buffered(),VpnCountry.CANADA)
    }
}
