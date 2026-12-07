package `in`.amar.security

import com.wireguard.config.Config
import java.net.URI
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** Public, provider-hosted free setup. No invented provisioning API, bypass of
 * provider verification, shared private key, account creation or paid calls. */
internal object FreeWireProvider {
    const val PAGE="https://www.vpnbook.com/freevpn/wireguard-vpn"
    private val domains=setOf("www.vpnbook.com","vpnbook.com","static.vpnbook.com")
    private val hosts=mapOf(
        "US" to setOf("us16.vpnbook.com","us178.vpnbook.com"),
        "CA" to setOf("ca149.vpnbook.com","ca196.vpnbook.com"),
        "GB" to setOf("uk205.vpnbook.com","uk68.vpnbook.com"),
        "DE" to setOf("de20.vpnbook.com","de220.vpnbook.com"),
        "FR" to setOf("fr200.vpnbook.com","fr2311.vpnbook.com")
    )
    fun listed(country:VpnCountry)=hosts[country.code]?.isNotEmpty()==true
    fun providerUrl(raw:String):Boolean=runCatching{
        val u=URI(raw)
        u.scheme=="https"&&u.host?.lowercase(java.util.Locale.ROOT) in domains&&u.userInfo==null&&u.port in listOf(-1,443)
    }.getOrDefault(false)
    fun endpointAllowed(country:VpnCountry,host:String):Boolean =
        hosts[country.code]?.contains(host.lowercase(java.util.Locale.ROOT))==true
    fun validate(country:VpnCountry,bytes:ByteArray):Config{
        val cfg=CountryVpnProfiles.parse(bytes)
        val peer=cfg.peers.single()
        val endpoint=peer.endpoint.orElseThrow()
        check(endpointAllowed(country,endpoint.host)&&endpoint.port in setOf(443,80,123,25018)){"Provider endpoint does not match selected country"}
        return cfg
    }
    /** Only a download explicitly initiated on the official embedded page.
     * No redirects, no cross-origin cookies, no disk writes. */
    fun download(country:VpnCountry,raw:String,cookie:String?,userAgent:String?):Config{
        check(providerUrl(raw))
        val connection=URL(raw).openConnection() as HttpsURLConnection
        val buffer=ByteArray(65537)
        try{
            connection.instanceFollowRedirects=false
            connection.connectTimeout=8000;connection.readTimeout=8000;connection.useCaches=false
            connection.setRequestProperty("Accept","application/octet-stream, text/plain, application/x-wireguard-profile")
            if(!cookie.isNullOrBlank())connection.setRequestProperty("Cookie",cookie)
            if(!userAgent.isNullOrBlank())connection.setRequestProperty("User-Agent",userAgent)
            check(connection.responseCode==200)
            val mime=connection.contentType.orEmpty().substringBefore(';').trim().lowercase(java.util.Locale.ROOT)
            check(mime in setOf("application/octet-stream","text/plain","application/x-wireguard-profile","application/wireguard","application/x-conf")){"Not a configuration response"}
            var count=0
            connection.inputStream.use{input->
                while(count<buffer.size){
                    val n=input.read(buffer,count,buffer.size-count)
                    if(n<0)break
                    count+=n
                }
            }
            check(count in 1..65536)
            return validate(country,buffer.copyOf(count))
        }finally{buffer.fill(0);connection.disconnect()}
    }
}
