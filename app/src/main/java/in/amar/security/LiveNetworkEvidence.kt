package `in`.amar.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.os.SystemClock
import java.net.InetSocketAddress
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class LiveEndpoint(val uid:Int,val ip:String,val protocol:String,val port:Int,val domain:String?,val samples:Long,val sampledBytes:Long,val seen:Long)
internal data class LiveNetworkSnapshot(val mode:String="idle",val active:Boolean=false,val endpoints:List<LiveEndpoint> = emptyList(),val unsupported:Long=0,val omitted:Long=0,val evicted:Long=0)
internal object LiveNetworkEvidence{
    private data class Key(val uid:Int,val ip:String,val proto:Int,val port:Int,val domain:String?)
    private val entries=linkedMapOf<Key,LiveEndpoint>()
    private val mutable=MutableStateFlow(LiveNetworkSnapshot())
    val state=mutable.asStateFlow()
    private var mode="idle"
    private var active=false
    private var unsupportedCount=0L
    private var omitted=0L
    private var evicted=0L
    private var lastPublish=0L
    private var dirty=false
    @Synchronized fun begin(modeName:String){
        entries.clear();unsupportedCount=0;omitted=0;evicted=0;lastPublish=0;mode=modeName;active=true;PublicNetworkIntelligence.begin();publish()
    }
    @Synchronized fun end(){active=false;PublicNetworkIntelligence.end();publish()}
    @Synchronized fun flush(){if(active&&dirty&&SystemClock.elapsedRealtime()-lastPublish>=1000)publish()}
    @Synchronized fun clear(){entries.clear();unsupportedCount=0;omitted=0;evicted=0;publish()}
    @Synchronized fun unsupported(){
        if(!active)return
        unsupportedCount=(unsupportedCount+1).coerceAtMost(Long.MAX_VALUE-1)
        maybePublish()
    }
    fun observe(c:Context,proto:Int,src:String,sp:Int,dst:String,dp:Int,bytes:Int,domain:String,securityOnly:Boolean=false){
        if(proto !in listOf(6,17)||sp !in 1..65535||dp !in 1..65535||bytes !in 20..1500)return
        val uid=runCatching{
            val manager=c.getSystemService(ConnectivityManager::class.java)?:return@runCatching -1
            manager.getConnectionOwnerUid(proto,InetSocketAddress(InetAddresses.parseNumericAddress(src),sp),InetSocketAddress(InetAddresses.parseNumericAddress(dst),dp))
        }.getOrDefault(-1).coerceAtLeast(-1)
        val name=domain.takeIf{it.length in 1..253&&it.matches(Regex("[a-z0-9.-]+"))}
        if(securityOnly){PublicNetworkIntelligence.offer(c,uid,dst,name,"normal",securityOnly=true);return}
        record(uid,dst,proto,dp,bytes,name)
        val modeName=state.value.mode
        LiveNetworkThreats.offer(c,uid,dst,name,modeName)
        PublicNetworkIntelligence.offer(c,uid,dst,name,modeName)
    }
    @Synchronized private fun record(uid:Int,dst:String,proto:Int,dp:Int,bytes:Int,domain:String?){
        if(!active)return
        val k=Key(uid,dst,proto,dp,domain)
        val old=entries[k]
        // Keep recent records rather than permanently omitting every new endpoint.
        if(old==null&&entries.size>=512){
            val oldest=entries.minByOrNull{it.value.seen}?.key
            if(oldest!=null){entries.remove(oldest);evicted=(evicted+1).coerceAtMost(Long.MAX_VALUE-1)}
        }
        entries[k]=LiveEndpoint(uid,dst,if(proto==6)"TCP" else "UDP",dp,domain,
            ((old?.samples?:0)+1).coerceAtMost(Long.MAX_VALUE-1),((old?.sampledBytes?:0)+bytes).coerceAtMost(Long.MAX_VALUE-1500),SystemClock.elapsedRealtime())
        maybePublish()
    }
    private fun maybePublish(){dirty=true;if(SystemClock.elapsedRealtime()-lastPublish>=1000)publish()}
    private fun publish(){dirty=false;lastPublish=SystemClock.elapsedRealtime();mutable.value=LiveNetworkSnapshot(mode,active,entries.values.sortedByDescending{it.seen},unsupportedCount,omitted,evicted)}
}
