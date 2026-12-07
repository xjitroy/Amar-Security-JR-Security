package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import java.io.File
import java.net.URL
import java.security.MessageDigest
import java.time.LocalDate
import java.time.ZoneOffset
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

internal enum class VtState { DETECTED, NO_DETECTIONS, UNKNOWN }
internal data class VtReport(val state:VtState,val malicious:Int=0,val suspicious:Int=0,val date:Long=0)
internal data class VtAppResult(val app:AppEntry,val files:Int,val reviewed:Int,val unknown:Int,val flagged:Int,val malicious:Int,val suspicious:Int,val oldest:Long?)
internal class VtStop(val reason:String):Exception(reason)
internal fun vtState(m:Int,s:Int,u:Int)=when{
    m<0||s<0||u<0->VtState.UNKNOWN
    m>0||s>0->VtState.DETECTED
    u>0->VtState.NO_DETECTIONS
    else->VtState.UNKNOWN
}
internal fun validVtHash(hash:String)=hash.matches(Regex("[0-9a-f]{64}"))
private val vtMutex=Mutex()
private const val MAX_APK_BYTES=536870912L

private suspend fun reserve(c:Context){
    val p=c.getSharedPreferences("vt-local-quota",Context.MODE_PRIVATE)
    val now=System.currentTimeMillis();val last=p.getLong("last",0)
    if(last>now)throw VtStop("Device clock changed; correct the clock before retrying.")
    delay((16000L-(now-last)).coerceAtLeast(0))
    val day=LocalDate.now(ZoneOffset.UTC).toString()
    val count=if(p.getString("day","")==day)p.getInt("count",0)else 0
    if(count>=500)throw VtStop("Local daily request limit reached.")
    check(p.edit().putString("day",day).putInt("count",count+1).putLong("last",System.currentTimeMillis()).commit())
}
@Suppress("DEPRECATION")
internal fun verifiedApkPaths(c:Context,a:AppEntry):List<String>?=try{
    val p=c.packageManager.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
    val info=p.applicationInfo ?: error("Unavailable")
    check(a.signatureSha256!=null&&currentUser(info.uid)&&info.uid==a.uid&&p.lastUpdateTime==a.lastUpdated&&signingDigest(p)==a.signatureSha256)
    (listOf(info.sourceDir)+info.splitSourceDirs.orEmpty()).distinct().also{check(it.size in 1..128)}
}catch(_:Exception){null}
internal suspend fun hashApkFile(path:String):String?=try{
    val f=File(path);val size=f.length();check(size in 1..MAX_APK_BYTES)
    val d=MessageDigest.getInstance("SHA-256")
    f.inputStream().use{input->
        val b=ByteArray(65536);var total=0L
        while(true){
            kotlin.coroutines.coroutineContext.ensureActive()
            val n=input.read(b);if(n<0)break
            total+=n;check(total<=MAX_APK_BYTES);d.update(b,0,n)
        }
        check(total==size&&f.length()==size)
    }
    d.digest().joinToString(""){"%02x".format(it.toInt() and 255)}
}catch(e:CancellationException){throw e}catch(_:Exception){null}

private suspend fun lookup(c:Context,key:String,hash:String):VtReport{
    check(validVtHash(hash));reserve(c)
    val conn=URL("https://www.virustotal.com/api/v3/files/"+hash).openConnection() as HttpsURLConnection
    try{
        conn.instanceFollowRedirects=false
        conn.connectTimeout=10000;conn.readTimeout=15000;conn.requestMethod="GET"
        conn.setRequestProperty("Accept","application/json");conn.setRequestProperty("x-apikey",key)
        when(conn.responseCode){
            404->return VtReport(VtState.UNKNOWN)
            401,403->throw VtStop("API authorization rejected.")
            429->throw VtStop("VirusTotal quota reached.")
            200->{}
            else->throw VtStop("VirusTotal service unavailable.")
        }
        val raw=conn.inputStream.use{input->
            val out=java.io.ByteArrayOutputStream();val b=ByteArray(8192)
            while(true){
                kotlin.coroutines.coroutineContext.ensureActive()
                val n=input.read(b);if(n<0)break
                check(out.size()+n<=4194304);out.write(b,0,n)
            }
            out.toString("UTF-8")
        }
        val data=JSONObject(raw).getJSONObject("data")
        check(data.getString("id")==hash&&data.getString("type")=="file")
        val a=data.getJSONObject("attributes")
        val s=a.optJSONObject("last_analysis_stats")?:return VtReport(VtState.UNKNOWN)
        val m=s.optInt("malicious",-1);val sus=s.optInt("suspicious",-1);val u=s.optInt("undetected",-1)
        val date=a.optLong("last_analysis_date",0)
        if(date<=0||date>System.currentTimeMillis()/1000+300)return VtReport(VtState.UNKNOWN)
        return VtReport(vtState(m,sus,u),m.coerceAtLeast(0),sus.coerceAtLeast(0),date)
    }finally{conn.disconnect()}
}
/** Authorized, explicitly started foreground lookup. Never submits APK files. */
internal suspend fun scanVtReports(c:Context,apps:List<AppEntry>,key:String,onResult:suspend (VtAppResult)->Unit)=withContext(Dispatchers.IO){
    vtMutex.withLock{
        require(key.length in 16..256&&key.all{it.code in 33..126})
        val cache=HashMap<String,VtReport>()
        for(a in apps){
            kotlin.coroutines.coroutineContext.ensureActive()
            val files=verifiedApkPaths(c,a)
            if(files==null){onResult(VtAppResult(a,0,0,1,0,0,0,null));continue}
            var reviewed=0;var unknown=0;var flagged=0;var malicious=0;var suspicious=0;var oldest:Long?=null
            for(path in files){
                val hash=hashApkFile(path)
                if(hash==null||verifiedApkPaths(c,a)!=files){unknown++;continue}
                val r=cache[hash]?:lookup(c,key,hash).also{cache[hash]=it}
                if(r.state==VtState.UNKNOWN)unknown++ else{
                    reviewed++;oldest=minOf(oldest?:r.date,r.date)
                    if(r.state==VtState.DETECTED){flagged++;malicious=maxOf(malicious,r.malicious);suspicious=maxOf(suspicious,r.suspicious)}
                }
            }
            if(verifiedApkPaths(c,a)!=files)onResult(VtAppResult(a,files.size,0,files.size,0,0,0,null))
            else onResult(VtAppResult(a,files.size,reviewed,unknown,flagged,malicious,suspicious,oldest))
        }
    }
}
