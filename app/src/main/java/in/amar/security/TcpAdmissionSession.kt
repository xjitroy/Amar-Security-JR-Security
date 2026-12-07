package `in`.amar.security

import android.os.SystemClock
import android.net.InetAddresses

/**
 * Single worker's metadata-only JNI admission session. Not active VPN integration.
 * A new admission reserves metadata only, never permission to connect without TCP
 * checksum/state verification and the existing VPN consent/identity checks.
 */
internal class TcpAdmissionSession private constructor(
    private val token:Long,
    private val hosts:List<String>,
    private val eligible:()->Boolean
):AutoCloseable {
    private var closed=false
    internal sealed interface Result {
        data object Rejected:Result
        data object Failed:Result
        data class Accepted(val key:ProtectedTcpSockets.Key,val newFlow:Boolean):Result
    }
    companion object {
        fun open(hosts:List<String>,eligible:()->Boolean):TcpAdmissionSession? {
            if(hosts.size !in 1..8 || hosts.any{it.length !in 1..45} ||
                !runCatching{eligible()}.getOrDefault(false))return null
            val canonical=hosts.map { NativeCore.numericHostRoute(it)?.substringBefore('/') ?: return null }
            if(canonical.distinct().size!=canonical.size)return null
            val token=NativeCore.openTcpAdmission(canonical.joinToString(","),SystemClock.elapsedRealtime())
            return if(token>0) TcpAdmissionSession(token,canonical,eligible) else null
        }
    }
    private fun checkSession():Boolean {
        if(closed)return false
        if(!runCatching{eligible()}.getOrDefault(false)){close();return false}
        return true
    }
    private fun decode(a:IntArray,i:Int):ProtectedTcpSockets.Key? {
        val h=a[i];val l=a[i+1];val r=a[i+2]
        return if(h in hosts.indices && l in 1..65535 && r in 1..65535)
            ProtectedTcpSockets.Key(h,l,r) else null
    }
    fun destination(key:ProtectedTcpSockets.Key):ByteArray? =
        if(checkSession() && key.hostIndex in hosts.indices)
            runCatching{InetAddresses.parseNumericAddress(hosts[key.hostIndex]).address}.getOrNull() else null

    fun admit(packet:ByteArray,length:Int):Result {
        if(!checkSession())return Result.Failed
        if(length !in 40..1500 || length>packet.size)return Result.Rejected
        val a=NativeCore.admitTcp(token,packet,length,SystemClock.elapsedRealtime())
        if(a==null || a.size!=4){close();return Result.Failed}
        if(a[0]==0)return Result.Rejected
        val key=decode(a,1)
        if(key==null || a[0] !in 1..2){close();return Result.Failed}
        return Result.Accepted(key,a[0]==2)
    }
    /** Caller must close each corresponding TCP stack socket and protected channel before reuse. */
    fun expire():List<ProtectedTcpSockets.Key>? {
        if(!checkSession())return null
        val a=NativeCore.expireTcp(token,SystemClock.elapsedRealtime())
        if(a==null || a.size>48 || a.size%3!=0){close();return null}
        val result=ArrayList<ProtectedTcpSockets.Key>(a.size/3)
        for(i in a.indices step 3){result.add(decode(a,i)?:run{close();return null})}
        return result
    }
    fun progress(key:ProtectedTcpSockets.Key):Boolean =
        checkSession() && NativeCore.updateTcp(token,key,SystemClock.elapsedRealtime(),false)
    fun remove(key:ProtectedTcpSockets.Key):Boolean =
        checkSession() && NativeCore.updateTcp(token,key,SystemClock.elapsedRealtime(),true)
    override fun close(){
        if(!closed){closed=true;NativeCore.closeTcpAdmission(token)}
    }
}
