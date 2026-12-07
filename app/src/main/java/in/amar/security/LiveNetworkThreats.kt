package `in`.amar.security

import android.content.Context
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

internal data class LiveThreatStatus(val source:String="",val version:String="",val expires:Long=0,val countries:Map<String,String> = emptyMap(),val matched:Int=0,val omitted:Long=0)

/** One bounded, opt-in, on-device indicator pipeline for both transport modes.
 * No network calls, packet payloads or credentials. A list is session-memory
 * only and requires the independently verified checksum at import. */
internal object LiveNetworkThreats{
    private data class Rules(val raw:String,val source:String,val version:String,val expires:Long,val generation:Long)
    private data class Sample(val c:Context,val uid:Int,val ip:String,val domain:String?,val mode:String,val generation:Long)
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private val channel=Channel<Sample>(128)
    private val mutable=MutableStateFlow(LiveThreatStatus())
    val state=mutable.asStateFlow()
    @Volatile private var rules:Rules?=null
    private var generation=0L
    private val seen=linkedSetOf<String>()
    init{
        scope.launch{
            for(s in channel){
                runCatching{evaluate(s)}
            }
        }
    }
    @Synchronized fun install(raw:String):Boolean{
        if(raw.length>524288)return false
        val now=System.currentTimeMillis()
        val empty=JSONObject().put("signer","0".repeat(64)).put("components",JSONArray()).put("ips",JSONArray()).put("domains",JSONArray()).toString()
        val validated=NativeCore.matchIndicators(raw,empty,now)?:return false
        val parsed=runCatching{JSONObject(validated)}.getOrNull()?:return false
        val expires=runCatching{JSONObject(raw).getLong("expires_ms")}.getOrNull()?:return false
        if(expires<=now)return false
        generation++
        rules=Rules(raw,parsed.getString("source"),parsed.getString("version"),expires,generation)
        seen.clear()
        mutable.value=LiveThreatStatus(parsed.getString("source"),parsed.getString("version"),expires)
        return true
    }
    @Synchronized fun clear(){generation++;rules=null;seen.clear();mutable.value=LiveThreatStatus()}
    @Synchronized fun offer(c:Context,uid:Int,ip:String,domain:String?,mode:String){
        val r=rules?:return
        if(r.expires<=System.currentTimeMillis()){clear();return}
        val key="$uid|$ip|${domain.orEmpty()}|$mode"
        if(key in seen)return
        if(seen.size>=2048){mutable.value=mutable.value.copy(omitted=mutable.value.omitted+1);return}
        if(channel.trySend(Sample(c.applicationContext,uid,ip,domain,mode,r.generation)).isSuccess)seen.add(key)
        else mutable.value=mutable.value.copy(omitted=mutable.value.omitted+1)
    }
    private fun evaluate(s:Sample){
        val r=rules?.takeIf{it.generation==s.generation&&it.expires>System.currentTimeMillis()}?:return
        val evidence=JSONObject().put("signer","0".repeat(64)).put("components",JSONArray())
            .put("ips",JSONArray(listOf(s.ip))).put("domains",JSONArray(listOfNotNull(s.domain))).toString()
        val result=NativeCore.matchIndicators(r.raw,evidence,System.currentTimeMillis())?:return
        val j=JSONObject(result)
        val hits=j.getJSONArray("matches")
        val networkHits=(0 until hits.length()).map{hits.getJSONObject(it)}.filter{it.getString("kind") in setOf("ip_exact","domain_exact")}
        val geo=j.optJSONArray("country_results")
        synchronized(this){
            if(rules?.generation!=s.generation)return
            var countries=mutable.value.countries
            if(geo!=null&&geo.length()>0&&countries.size<1024){
                val g=geo.getJSONObject(0)
                countries=countries+(s.ip to g.getString("country_code"))
            }
            mutable.value=mutable.value.copy(countries=countries,matched=mutable.value.matched+networkHits.size)
        }
        if(networkHits.isNotEmpty())SimpleSchedule.requestUid(s.c,s.uid)
        for(hit in networkHits){
            if(rules?.generation!=s.generation)return
            val kind=hit.getString("kind")
            val target=if(kind=="domain_exact")s.domain.orEmpty() else s.ip
            val key="network:indicator:"+kind+":"+target.take(253)
            SecurityAlerts.report(s.c,SimpleFinding(key,"Network indicator match",
                "Observed outgoing packet in "+s.mode+" mode; "+kind+": "+target+" · "+hit.getString("label")+" · supplied source "+r.source+" ("+r.version+"). Owner UID: "+if(s.uid<0)"unknown. Not proof of infection or a successful connection." else s.uid.toString()+". Not proof of infection or a successful connection.",
                category="Security"))
        }
    }
}
