package `in`.amar.security

import android.content.Context
import android.net.ConnectivityManager
import android.system.OsConstants
import java.net.InetAddress
import java.net.InetSocketAddress

/** Transient tuple for the Android owner query. Never stored in a log or ledger. */
internal data class FlowTuple(val protocol:Int,val local:InetSocketAddress,val remote:InetSocketAddress)
internal fun flowTuple(packet:ByteArray,length:Int):FlowTuple?=runCatching{
    if(length !in 28..packet.size)return null
    fun port(i:Int)=((packet[i].toInt() and 255) shl 8) or (packet[i+1].toInt() and 255)
    val version=(packet[0].toInt() and 255) shr 4
    val offset:Int
    val protocol:Int
    val source:ByteArray
    val destination:ByteArray
    when(version){
        4->{offset=(packet[0].toInt() and 15)*4;if(offset<20||offset+4>length)return null
            protocol=packet[9].toInt() and 255;source=packet.copyOfRange(12,16);destination=packet.copyOfRange(16,20)}
        6->{if(length<44)return null;offset=40;protocol=packet[6].toInt() and 255;source=packet.copyOfRange(8,24);destination=packet.copyOfRange(24,40)}
        else->return null
    }
    if(protocol!=OsConstants.IPPROTO_TCP&&protocol!=OsConstants.IPPROTO_UDP)return null
    val sp=port(offset);val dp=port(offset+2)
    if(sp==0||dp==0)return null
    FlowTuple(protocol,InetSocketAddress(InetAddress.getByAddress(source),sp),InetSocketAddress(InetAddress.getByAddress(destination),dp))
}.getOrNull()
internal enum class OwnerEvidence { MATCHED, UNKNOWN, MISMATCH }
internal fun ownerEvidence(c:Context,packet:ByteArray,length:Int,expectedUid:Int):OwnerEvidence{
    // Caller must first validate packet framing in Rust; this helper does no DNS lookup.
    val tuple=flowTuple(packet,length)?:return OwnerEvidence.UNKNOWN
    val uid=runCatching{c.getSystemService(ConnectivityManager::class.java)?.getConnectionOwnerUid(tuple.protocol,tuple.local,tuple.remote)}.getOrNull()
    return when{uid==null||uid<0->OwnerEvidence.UNKNOWN;uid==expectedUid->OwnerEvidence.MATCHED;else->OwnerEvidence.MISMATCH}
}
