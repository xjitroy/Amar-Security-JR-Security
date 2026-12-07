package `in`.amar.security

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.InetAddresses
import android.net.VpnService
import android.os.SystemClock
import android.system.Os
import java.io.FileDescriptor
import java.net.InetSocketAddress
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class UdpReport(val target:String,val destination:String,val flows:Int,val sent:Long,val replies:Long,val dropped:Long,val foregroundAllowed:Boolean?=null,val sentPayloadBytes:Long=0,val replyPayloadBytes:Long=0,val endpointReview:List<UdpEndpointObservation>?=null,val endpointOverflow:Boolean=false,val unsupportedTcp:Long=0)
internal object UdpEvidence{
    private val mutable=MutableStateFlow<UdpReport?>(null)
    val state=mutable.asStateFlow()
    private var generation=0L
    @Synchronized fun begin(target:String,destination:String):Long{generation++;mutable.value=UdpReport(target,destination,0,0,0,0);return generation}
    @Synchronized fun update(token:Long,report:UdpReport){if(token==generation&&mutable.value!=null)mutable.value=report}
    @Synchronized fun clear(){generation++;mutable.value=null}
    @Synchronized fun isCurrent(token:Long)=token==generation&&mutable.value!=null
    // Serialize nonblocking writes with invalidation; no old-session writes after clear returns.
    @Synchronized fun <T> whileCurrent(token:Long,action:()->T):T?=if(token==generation&&mutable.value!=null)action()else null
}

/** Up to eight explicit numeric IPv4/IPv6 hosts, one selected app. No DNS resolution, TCP,
 * payload retention, background restart or forwarding to an intermediary. */
internal class UdpForwarder(private val service:VpnService,private val pkg:String,hosts:List<String>,
    private val network:Network,private val tun:FileDescriptor,private val token:Long,private val foregroundOnly:Boolean,reviewEndpoints:Boolean):AutoCloseable{
    private data class Host(val address:InetAddress,val bytes:ByteArray,val ipv6:Boolean){
        val maxPayload:Int get()=if(ipv6)1452 else 1472
        val ipHeader:Int get()=if(ipv6)40 else 20
        val destinationOffset:Int get()=if(ipv6)24 else 16
        val payloadOffset:Int get()=ipHeader+8
    }
    private val destinations=hosts.map{
        val addr=InetAddresses.parseNumericAddress(it)
        Host(addr,addr.address,addr.address.size==16)
    }.also{require(it.size in 1..8)}
    private val host=hosts.joinToString(", ")
    private data class Key(val hostIndex:Int,val source:Int,val destination:Int)
    private data class Flow(val channel:DatagramChannel,var touched:Long)
    private val flows=linkedMapOf<Key,Flow>()
    private val endpoints=if(reviewEndpoints)UdpEndpointLedger()else null
    private val replyBuffer=ByteBuffer.allocate(1473)
    private var sent=0L
    private var received=0L
    private var dropped=0L
    private var unsupportedTcp=0L
    private var sentPayloadBytes=0L
    private var replyPayloadBytes=0L
    private var nextReport=0L
    private var nextNetworkCheck=0L
    private var nextForegroundCheck=0L
    private var foregroundAllowed=false
    private fun port(data:ByteArray,index:Int)=((data[index].toInt() and 255) shl 8) or (data[index+1].toInt() and 255)
    private fun hostsFallback(index:Int)=destinations[index].address.toString().removePrefix("/")
    private fun drop(){if(dropped<Long.MAX_VALUE)dropped++}
    private fun socket(key:Key):Flow?{
        flows[key]?.let{return it}
        if(flows.size>=16)return null
        if(!UdpEvidence.isCurrent(token))return null
        val channel=runCatching{DatagramChannel.open()}.getOrNull() ?: return null
        try{
            check(service.protect(channel.socket())){"VPN socket protection failed"}
            network.bindSocket(channel.socket())
            channel.configureBlocking(false)
            channel.connect(InetSocketAddress(destinations[key.hostIndex].address,key.destination))
            return Flow(channel,SystemClock.elapsedRealtime()).also{flows[key]=it}
        }catch(_:Exception){runCatching{channel.close()};return null}
    }
    fun submit(data:ByteArray,length:Int){
        if(!UdpEvidence.isCurrent(token))return
        if(foregroundOnly&&!foregroundAllowed){drop();return}
        val dest=NativeCore.udpPort(data,length)
        if(dest<0){if(unsupportedTcp<Long.MAX_VALUE)unsupportedTcp++;drop();return}
        if(dest==0){drop();return}
        val version=(data[0].toInt() and 255) shr 4
        val index=destinations.indexOfFirst{h->length>=h.payloadOffset&&version==(if(h.ipv6)6 else 4)&&h.bytes.indices.all{data[h.destinationOffset+it]==h.bytes[it]}}
        if(index<0){drop();return}
        val h=destinations[index]
        val payloadOffset=h.payloadOffset
        val key=Key(index,port(data,h.ipHeader),dest)
        val f=socket(key) ?: run{drop();return}
        try{
            val payload=ByteBuffer.wrap(data,payloadOffset,length-payloadOffset)
            // Empty datagrams are omitted: zero bytes written is ambiguous on nonblocking sockets.
            if(length==payloadOffset||UdpEvidence.whileCurrent(token){f.channel.write(payload)}!=length-payloadOffset){drop();return}
            f.touched=SystemClock.elapsedRealtime()
            if(sent<Long.MAX_VALUE)sent++
            endpoints?.record(h.address.hostAddress ?: hostsFallback(index),dest,f.touched,false)
            sentPayloadBytes+=minOf((length-payloadOffset).toLong(),Long.MAX_VALUE-sentPayloadBytes)
        }catch(_:Exception){flows.remove(key);runCatching{f.channel.close()};drop()}
    }
    // Incoming TUN traffic wakes poll immediately even during idle periods.
    fun pollTimeoutMs():Int=if(flows.isEmpty())1000 else 50
    fun tick(){
        if(!UdpEvidence.isCurrent(token))return
        val now=SystemClock.elapsedRealtime()
        if(now>=nextNetworkCheck){
            nextNetworkCheck=now+(if(flows.isEmpty())1000L else 250L)
            val manager=service.getSystemService(ConnectivityManager::class.java) ?: error("Network unavailable")
            val caps=manager.getNetworkCapabilities(network) ?: error("Network disconnected")
            check(manager.activeNetwork==network&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){"Network changed"}
        }
        if(foregroundOnly&&now>=nextForegroundCheck){
            nextForegroundCheck=now+1000L
            foregroundAllowed=recentForegroundEvidence(service,pkg)
            if(!foregroundAllowed){flows.values.forEach{runCatching{it.channel.close()}};flows.clear()}
        }
        val iterator=flows.entries.iterator()
        while(iterator.hasNext()){
            val (key,f)=iterator.next()
            val h=destinations[key.hostIndex]
            if(now-f.touched>30000L){runCatching{f.channel.close()};iterator.remove();continue}
            try{
                // At most four replies per flow per iteration, bound work and buffer size.
                for(i in 0 until 4){
                    replyBuffer.clear()
                    if(f.channel.receive(replyBuffer)==null)break
                    try{
                        val size=replyBuffer.position()
                        if(size>h.maxPayload){drop()}else{
                            val packet=NativeCore.udpResponse(h.bytes,key.destination,key.source,replyBuffer.array(),size)
                            if(packet==null){drop()}else{
                                try{if(UdpEvidence.whileCurrent(token){Os.write(tun,packet,0,packet.size)}==packet.size){
                                    if(received<Long.MAX_VALUE)received++
                                    endpoints?.record(h.address.hostAddress ?: hostsFallback(key.hostIndex),key.destination,now,true)
                                    replyPayloadBytes+=minOf(size.toLong(),Long.MAX_VALUE-replyPayloadBytes)
                                    f.touched=now
                                }else drop()}finally{packet.fill(0)}
                            }
                        }
                    }finally{replyBuffer.array().fill(0)}
                }
            }catch(_:Exception){replyBuffer.array().fill(0);runCatching{f.channel.close()};iterator.remove();drop()}
        }
        if(now>=nextReport){
            nextReport=now+1000L
            UdpEvidence.update(token,UdpReport(pkg,host,flows.size,sent,received,dropped,if(foregroundOnly)foregroundAllowed else null,sentPayloadBytes,replyPayloadBytes,endpoints?.snapshot(),endpoints?.overflow==true,unsupportedTcp))
        }
    }
    override fun close(){
        flows.values.forEach{runCatching{it.channel.close()}}
        flows.clear();endpoints?.clear();replyBuffer.array().fill(0)
    }
}
