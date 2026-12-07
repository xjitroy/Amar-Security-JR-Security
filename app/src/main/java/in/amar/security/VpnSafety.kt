package `in`.amar.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings

internal data class VpnPolicyEvidence(val configured:String?,val lockdown:Int?,val visibleVpn:Boolean?,val readable:Boolean){
    // A null secure value may mean absent or inaccessible. Never report it as verified OFF.
    val startupBlocked:Boolean get()=!readable||visibleVpn!=false||
        !configured.isNullOrBlank()||lockdown==1
}
internal fun readVpnPolicy(c:Context):VpnPolicyEvidence{
    val cm=c.getSystemService(ConnectivityManager::class.java)
    @Suppress("DEPRECATION")
    val visible=runCatching{
        val manager=cm ?: error("Connectivity unavailable")
        val networks=(manager.allNetworks.toList()+listOfNotNull(manager.activeNetwork)).distinct()
        var unknown=false
        var vpn=false
        for(network in networks){
            val caps=manager.getNetworkCapabilities(network)
            if(caps==null)unknown=true
            else if(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))vpn=true
        }
        if(vpn)true else if(unknown)null else false
    }.getOrNull()
    return try{
        val pkg=Settings.Secure.getString(c.contentResolver,"always_on_vpn_app")
        val raw=Settings.Secure.getString(c.contentResolver,"always_on_vpn_lockdown")
        val flag=raw?.toIntOrNull()?.takeIf{it==0||it==1}
        VpnPolicyEvidence(pkg,flag,visible,raw==null||flag!=null)
    }catch(_:Exception){VpnPolicyEvidence(null,null,visible,false)}
}
