package `in`.amar.security

import android.net.DnsResolver
import android.net.InetAddresses
import android.net.Network
import android.os.CancellationSignal
import android.os.SystemClock
import java.net.InetAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Endpoint-only lookup on the chosen physical network. No app DNS forwarding
 * or remote lookup of monitored destinations. Cancellation/timeout is bounded. */
internal object GuardedEndpointResolver{
    fun resolve(net:Network,host:String,allowed:()->Boolean):List<InetAddress>{
        if(!allowed()||host.length !in 1..253)return emptyList()
        runCatching{InetAddresses.parseNumericAddress(host)}.getOrNull()?.let{return listOf(it)}
        val signal=CancellationSignal()
        val result=CompletableFuture<List<InetAddress>>()
        val deadline=SystemClock.elapsedRealtime()+8000L
        return try{
            DnsResolver.getInstance().query(net,host,DnsResolver.FLAG_EMPTY,Executor{it.run()},signal,object:DnsResolver.Callback<List<InetAddress>>{
                override fun onAnswer(answer:List<InetAddress>,rcode:Int){result.complete(if(rcode==0)answer else emptyList())}
                override fun onError(error:DnsResolver.DnsException){result.complete(emptyList())}
            })
            while(allowed()&&SystemClock.elapsedRealtime()<deadline){
                try{return result.get(200,TimeUnit.MILLISECONDS).distinct().take(16)}
                catch(_:TimeoutException){}
            }
            emptyList()
        }catch(_:Exception){emptyList()}finally{signal.cancel()}
    }
    internal fun <T> choose(values:List<T>,attempt:Long):T? =
        if(values.isEmpty())null else values[Math.floorMod(attempt,values.size.toLong()).toInt()]
}
