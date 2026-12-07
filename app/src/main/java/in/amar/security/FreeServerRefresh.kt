package `in`.amar.security

import android.os.SystemClock
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class FreeServerSnapshot(val rows:List<FreeRelay> = emptyList(),val checked:Long=0,val loading:Boolean=false,val failed:Boolean=false,val stale:Boolean=true,val wireChecked:Long=0,val wireFailed:Boolean=false,val wireStale:Boolean=true)
internal object FreeServerRefresh{
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private val mutable=MutableStateFlow(FreeServerSnapshot())
    val state=mutable.asStateFlow()
    private var next=0L
    private var lastSuccess=0L
    private var lastWireSuccess=0L
    private var lastRequest=0L
    @Synchronized fun request(force:Boolean=false){
        val now=SystemClock.elapsedRealtime()
        if(lastSuccess==0L||now-lastSuccess>=60*60000L)mutable.value=mutable.value.copy(stale=true)
        if(lastWireSuccess==0L||now-lastWireSuccess>=60*60000L)mutable.value=mutable.value.copy(wireStale=true)
        if(mutable.value.loading||(!force&&now<next)||(lastRequest>0L&&now-lastRequest<60000L))return
        lastRequest=now
        mutable.value=mutable.value.copy(loading=true)
        next=now+5*60000L
        scope.launch{
            val gate=async{runCatching{FreeRelayDirectory.fetch()}}
            val wire=async{runCatching{FreeWireProvider.refreshList()}}
            val a=gate.await();val b=wire.await()
            synchronized(this@FreeServerRefresh){
                val done=SystemClock.elapsedRealtime()
                val wall=System.currentTimeMillis()
                if(a.isSuccess)lastSuccess=done
                if(b.isSuccess)lastWireSuccess=done
                next=done+(if(a.isSuccess&&b.isSuccess)15 else 5)*60000L
                mutable.value=mutable.value.copy(rows=a.getOrNull()?:mutable.value.rows,
                    checked=if(a.isSuccess)wall else mutable.value.checked,loading=false,failed=a.isFailure,
                    stale=lastSuccess==0L||done-lastSuccess>=60*60000L,
                    wireChecked=if(b.isSuccess)wall else mutable.value.wireChecked,wireFailed=b.isFailure,
                    wireStale=lastWireSuccess==0L||done-lastWireSuccess>=60*60000L)
            }
        }
    }
}
