package `in`.amar.security

import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.io.BufferedReader

internal data class FreeRelay(val host:String,val country:String,val score:Long,val ping:Int?,val speed:Long)

/** Official VPN Gate CSV metadata only. No configs, credentials or server IPs retained.
 * The directory advertises OpenVPN relays; it is not evidence of a usable WireGuard server. */
internal object FreeRelayDirectory {
    private const val URL_STRING="https://www.vpngate.net/api/iphone/"
    private const val HEADER="#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
    private const val MAX_CHARS=8*1024*1024
    private const val MAX_ROWS=4096
    fun parse(reader:BufferedReader):List<FreeRelay>{
        check(reader.readLine()=="*vpn_servers")
        check(reader.readLine()==HEADER)
        val rows=linkedMapOf<String,FreeRelay>()
        var consumed=0
        var count=0
        var ended=false
        while(true){
            val line=reader.readLine()?:break
            consumed+=line.length
            check(consumed<=MAX_CHARS&&++count<=MAX_ROWS)
            if(line=="*"){ended=true;break}
            if(line.isBlank()||line.startsWith("#"))continue
            // Only prefix fields are interpreted; never import the untrusted OpenVPN directives.
            val fields=line.split(',',limit=8)
            if(fields.size!=8)continue
            val host=fields[0].takeIf{it.matches(Regex("[A-Za-z0-9][A-Za-z0-9.-]{0,127}"))}?:continue
            val score=fields[2].toLongOrNull()?.takeIf{it>=0}?:continue
            val ping=fields[3].toIntOrNull()?.takeIf{it in 0..60_000}
            val speed=fields[4].toLongOrNull()?.takeIf{it>=0}?:continue
            val country=fields[6].takeIf{it.matches(Regex("[A-Z]{2}"))}?:continue
            rows.putIfAbsent("$country:$host",FreeRelay(host,country,score,ping,speed))
        }
        check(ended){"Incomplete directory"}
        return rows.values.toList()
    }
    fun ranked(rows:List<FreeRelay>,country:VpnCountry):List<FreeRelay> =
        rows.filter{it.country==country.code}.sortedWith(compareBy<FreeRelay>{it.ping?:Int.MAX_VALUE}.thenByDescending{it.score}.thenByDescending{it.speed})
    fun fetch():List<FreeRelay>{
        val connection=URL(URL_STRING).openConnection() as HttpsURLConnection
        try {
            connection.connectTimeout=8000
            connection.readTimeout=8000
            connection.instanceFollowRedirects=false
            connection.useCaches=false
            check(connection.responseCode==200)
            // Bound the body before line parsing; the server controls both line length and total size.
            val text=connection.inputStream.bufferedReader(Charsets.UTF_8).use{r->
                val out=StringBuilder()
                val buf=CharArray(8192)
                while(true){
                    val n=r.read(buf);if(n<0)break
                    check(out.length+n<=MAX_CHARS)
                    out.append(buf,0,n)
                }
                out.toString()
            }
            return text.reader().buffered().use(::parse)
        } finally {connection.disconnect()}
    }
}
