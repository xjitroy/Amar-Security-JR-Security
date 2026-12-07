package `in`.amar.security

import android.content.Context
import android.net.InetAddresses
import java.net.InetAddress
import java.util.Locale

internal data class NetworkBlockRules(val ips:Set<InetAddress>,val domains:Set<String>){
    fun blocks(ip:InetAddress?,domain:String?):Boolean =
        (ip!=null&&ip in ips)||(domain!=null&&domain.lowercase(Locale.ROOT).trimEnd('.') in domains)
    fun encoded():String=ips.map{"ip:"+it.hostAddress.orEmpty()}.sorted().plus(domains.sorted().map{"domain:"+it}).joinToString("\n")
    val empty get()=ips.isEmpty()&&domains.isEmpty()
}
internal object NetworkRuleStore {
    private const val LIMIT=64
    private fun prefs(c:Context)=c.getSharedPreferences("network_rules_v1",Context.MODE_PRIVATE)
    internal fun normalizeDomain(input:String):String?{
        val v=input.trim().lowercase(Locale.ROOT).removeSuffix(".")
        return v.takeIf{it.length in 3..253&&it.contains('.')&&it.split('.').all{label->
            label.length in 1..63&&label.first()!='-'&&label.last()!='-'&&label.all{ch->ch in 'a'..'z'||ch in '0'..'9'||ch=='-'}
        }&&it.any{ch->ch in 'a'..'z'}}
    }
    internal fun numeric(input:String):InetAddress?=runCatching{
        val v=input.trim()
        check(v.length in 2..64&&v.none{it=='%'||it=='/'})
        InetAddresses.parseNumericAddress(v).takeUnless{it.isAnyLocalAddress||it.isMulticastAddress||it.isLoopbackAddress||it.isLinkLocalAddress}
    }.getOrNull()
    fun read(c:Context):NetworkBlockRules{
        val p=prefs(c)
        return NetworkBlockRules(p.getStringSet("ips",emptySet()).orEmpty().take(LIMIT).mapNotNull(::numeric).toSet(),
            p.getStringSet("domains",emptySet()).orEmpty().take(LIMIT).mapNotNull(::normalizeDomain).toSet())
    }
    @Synchronized fun save(c:Context,rules:NetworkBlockRules):Boolean{
        require(rules.ips.size<=LIMIT&&rules.domains.size<=LIMIT)
        return prefs(c).edit().putStringSet("ips",rules.ips.map{it.hostAddress.orEmpty()}.toSet()).putStringSet("domains",rules.domains).commit()
    }
    fun limit()=LIMIT
}
