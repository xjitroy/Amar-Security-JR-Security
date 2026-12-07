package `in`.amar.security

import android.content.Context
import android.net.InetAddresses
import com.wireguard.config.Config
import java.net.InetAddress

/** DNS filtering applies only to clients using the configured VPN resolver.
 * No certificate changes, TLS inspection, payment-data capture or bypass. */
internal object VpnBrowsingProtection {
    private const val PREF="vpn_browsing_security"
    fun feedBlocking(c:Context)=c.getSharedPreferences(PREF,Context.MODE_PRIVATE).getBoolean("feed_blocking",true)
    fun setFeedBlocking(c:Context,value:Boolean){c.getSharedPreferences(PREF,Context.MODE_PRIVATE).edit().putBoolean("feed_blocking",value).apply()}
    fun enabled(c:Context):Boolean=c.getSharedPreferences(PREF,Context.MODE_PRIVATE).getBoolean("malware_dns",true)
    fun setEnabled(c:Context,value:Boolean){c.getSharedPreferences(PREF,Context.MODE_PRIVATE).edit().putBoolean("malware_dns",value).apply()}
    fun resolvers(ipv6:Boolean):List<InetAddress> =
        (listOf("1.1.1.2","1.0.0.2")+(if(ipv6)listOf("2606:4700:4700::1112","2606:4700:4700::1002")else emptyList())).map{InetAddresses.parseNumericAddress(it)}
    fun configure(c:Config,enabled:Boolean):Config{
        if(!enabled)return c
        val i=c.getInterface()
        val b=com.wireguard.config.Interface.Builder()
            .setKeyPair(i.keyPair).addAddresses(i.addresses)
            .addDnsServers(resolvers(i.addresses.any{it.address is java.net.Inet6Address}))
            .addDnsSearchDomains(i.dnsSearchDomains)
        i.listenPort.ifPresent{b.setListenPort(it)}
        i.mtu.ifPresent{b.setMtu(it)}
        return Config.Builder().setInterface(b.build()).addPeers(c.peers).build()
    }
    fun status(enabled:Boolean,bn:Boolean):String=if(enabled){
        if(bn)"ম্যালওয়্যার/ফিশিং DNS ফিল্টার কনফিগার করা" else "Malware & phishing DNS configured"
    }else if(bn)"সাধারণ DNS · ফিল্টার বন্ধ" else "Standard DNS · filter off"
}
