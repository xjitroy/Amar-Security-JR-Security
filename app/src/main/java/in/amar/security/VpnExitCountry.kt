package `in`.amar.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Process
import java.net.Proxy
import java.net.URL
import javax.net.ssl.HttpsURLConnection

internal object VpnExitCountry {
    fun expected(country:VpnCountry):String=when(country){
        VpnCountry.CANADA->"CA";VpnCountry.INDIA->"IN";VpnCountry.USA->"US"
    }
    /** Parse only one exact ISO country field; never trust the CDN data-center code. */
    fun parse(text:String):String? {
        if(text.length>4096)return null
        val lines=text.lineSequence().filter{it.startsWith("loc=")}.toList()
        if(lines.size!=1)return null
        return lines.single().removePrefix("loc=").takeIf{it.matches(Regex("[A-Z]{2}"))&&it!="XX"&&it!="T1"}
    }
    /**
     * Explicitly bind HTTPS to the active VPN owned by this UID.
     * No fallback to a physical network, no stored IP, and no credentials sent.
     * An IP geolocation observation is not proof of physical server location.
     */
    fun observe(context:Context):String?=runCatching {
        val cm=context.getSystemService(ConnectivityManager::class.java)?:return null
        val net=cm.activeNetwork?:return null
        val caps=cm.getNetworkCapabilities(net)?:return null
        if(!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||caps.ownerUid!=Process.myUid())return null
        val connection=net.openConnection(URL("https://www.cloudflare.com/cdn-cgi/trace"),Proxy.NO_PROXY) as? HttpsURLConnection ?: return null
        try{
            connection.connectTimeout=5000
            connection.readTimeout=5000
            connection.instanceFollowRedirects=false
            connection.useCaches=false
            connection.setRequestProperty("Accept","text/plain")
            if(connection.responseCode!=200)return null
            val result=connection.inputStream.bufferedReader(Charsets.UTF_8).use{ reader->
                val buffer=CharArray(4097)
                var count=0
                while(count<buffer.size){
                    val n=reader.read(buffer,count,buffer.size-count)
                    if(n<0)break
                    count+=n
                }
                if(count>4096)null else parse(String(buffer,0,count))
            }
            val after=cm.getNetworkCapabilities(net)?:return null
            if(cm.activeNetwork!=net||!after.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||after.ownerUid!=Process.myUid())null else result
        }finally{connection.disconnect()}
    }.getOrNull()
}
