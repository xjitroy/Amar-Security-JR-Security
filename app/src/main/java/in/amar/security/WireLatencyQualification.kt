package `in`.amar.security
import android.net.Network
import android.os.SystemClock
import com.wireguard.config.Config
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel

/** On the owning worker, using its thread-local Rust WireGuard session.
 * One authorized handshake per candidate, no app data or ICMP scan. */
internal object WireLatencyQualification{
    internal fun <T> rank(candidates:List<T>,measured:Map<T,Long>):List<T> =
        candidates.sortedWith(compareBy<T>{measured[it]?:Long.MAX_VALUE})
    fun measure(country:VpnCountry,configs:List<Config>,network:Network,protect:(DatagramChannel)->Boolean,allowed:()->Boolean,progress:(Int,Int)->Unit):Map<Config,Long>{
        val selected=configs.shuffled().distinctBy{it.peers.single().endpoint.orElseThrow().let{e->e.host+":"+e.port}}.take(10)
        val end=SystemClock.elapsedRealtime()+25000L
        val result=linkedMapOf<Config,Long>()
        val native=GuardedWireNative
        for((i,config) in selected.withIndex()){
            if(!allowed()||SystemClock.elapsedRealtime()>=end)break
            progress(i+1,selected.size)
            val ep=config.peers.single().endpoint.orElseThrow()
            val address=GuardedEndpointResolver.resolve(network,ep.host){allowed()&&SystemClock.elapsedRealtime()<end}.firstOrNull()?:continue
            if(!allowed()||SystemClock.elapsedRealtime()>=end)break
            val secret=config.getInterface().keyPair.privateKey.bytes
            val peer=config.peers.single()
            val pub=peer.publicKey.bytes
            val psk=peer.preSharedKey.map{it.bytes}.orElse(ByteArray(0))
            val generation=try{native.switchPeer(country.code,secret,pub,psk,java.security.SecureRandom().nextInt(0x01000000))}
                finally{secret.fill(0);pub.fill(0);psk.fill(0)}
            if(generation<=0)continue
            val buffer=ByteBuffer.allocate(2049)
            try{
                DatagramChannel.open().use{socket->
                    check(protect(socket));network.bindSocket(socket.socket());socket.configureBlocking(false)
                    socket.connect(InetSocketAddress(address,ep.port))
                    val out=native.operate(0,generation,ByteArray(0),0,"")?:return@use
                    val sent=try{if(out.firstOrNull()!=2.toByte())false else socket.write(ByteBuffer.wrap(out,1,out.size-1))==out.size-1}finally{out.fill(0)}
                    if(!sent)return@use
                    val start=SystemClock.elapsedRealtime()
                    val deadline=minOf(end,start+2200L)
                    while(allowed()&&SystemClock.elapsedRealtime()<deadline){
                        buffer.clear()
                        val n=socket.read(buffer)
                        if(n in 1..2048){
                            val response=native.operate(3,generation,buffer.array(),n,address.hostAddress.orEmpty())
                            response?.fill(0);buffer.array().fill(0)
                            if(native.phase()==2){result[config]=(SystemClock.elapsedRealtime()-start).coerceAtLeast(1);break}
                        }else Thread.sleep(10)
                    }
                }
            }catch(_:Exception){/* no credentials or endpoint logging */}
            finally{buffer.array().fill(0);native.pause()}
        }
        return result
    }
}
