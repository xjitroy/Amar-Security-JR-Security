package `in`.amar.security

import android.os.SystemClock
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class FreeServerSnapshot(val rows:List<FreeRelay> = emptyList(),val checked:Long=0,val loading:Boolean=false,val failed:Boolean=false,val stale:Boolean=true)
internal object FreeServerRefresh{
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private val mutable=MutableStateFlow(FreeServerSnapshot())
    val state=mutable.asStateFlow()
    private var next=0L
    private var lastSuccess=0L
    @Synchronized fun request(force:Boolean=false){
        val now=SystemClock.elapsedRealtime()
        if(lastSuccess==0L||now-lastSuccess>=60*60000L)mutable.value=mutable.value.copy(stale=true)
        if(mutable.value.loading||(!force&&now<next))return
        // Manual refresh is also rate limited; no continuous relay probing.
        if(force&&next>now&&next-now>14*60000L)return
        mutable.value=mutable.value.copy(loading=true)
        next=now+5*60000L
        scope.launch{
            try{
                val rows=FreeRelayDirectory.fetch()
                synchronized(this@FreeServerRefresh){
                    lastSuccess=SystemClock.elapsedRealtime();next=lastSuccess+15*60000L
                    mutable.value=FreeServerSnapshot(rows,System.currentTimeMillis(),false,false,false)
                }
            }catch(e:CancellationException){throw e}catch(_:Exception){
                synchronized(this@FreeServerRefresh){
                    next=SystemClock.elapsedRealtime()+5*60000L
                    mutable.value=mutable.value.copy(loading=false,failed=true,stale=lastSuccess==0L||SystemClock.elapsedRealtime()-lastSuccess>=60*60000L)
                }
            }
        }
    }
}
