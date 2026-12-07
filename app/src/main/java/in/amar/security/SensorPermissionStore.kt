package `in`.amar.security

import android.content.Context
import android.util.AtomicFile
import android.os.SystemClock
import android.provider.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

internal data class SensorRecord(val pkg:String,val uid:Int,val signature:String,val updated:Long,
    val sensor:Int,val before:String,val boot:Int,val deadline:Long,val phase:String){
    val after:String get()="off|"+before.substringAfter('|')
    fun matches(a:AppEntry)=pkg==a.packageName&&uid==a.uid&&signature==a.signatureSha256&&updated==a.lastUpdated
    fun json()=JSONObject().put("schema",1).put("package",pkg).put("uid",uid).put("signature",signature)
        .put("updated",updated).put("sensor",sensor).put("before",before).put("boot",boot)
        .put("deadline",deadline).put("phase",phase)
}
private val sensorMutex=Mutex()
internal class SensorPermissionStore(context:Context){
    private val c=context.applicationContext
    private val dir=File(c.noBackupFilesDir,"sensor-recovery")
    private fun file(pkg:String):AtomicFile{
        require(pkg.length in 1..255&&pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")))
        return AtomicFile(File(dir,pkg+".json"))
    }
    private fun valid(s:String):Boolean{
        val parts=s.split('|')
        if(parts.size!=2||parts[0] !in setOf("on","off"))return false
        val flags=if(parts[1].isEmpty())emptyList()else parts[1].split(',')
        return flags==flags.distinct().sorted()&&flags.all{it in setOf("USER_SET","USER_SENSITIVE_WHEN_GRANTED","USER_SENSITIVE_WHEN_DENIED")}
    }
    private fun load(pkg:String):SensorRecord?{
        val f=file(pkg)
        val raw=try{f.openRead().use{input->
            val b=ByteArray(8193);var n=0
            while(n<b.size){val k=input.read(b,n,b.size-n);if(k<0)break;n+=k}
            check(n<=8192);String(b,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(f.baseFile.exists()||File(f.baseFile.path+".bak").exists()||File(f.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(raw);check(j.getInt("schema")==1)
        val r=SensorRecord(j.getString("package"),j.getInt("uid"),j.getString("signature"),j.getLong("updated"),
            j.getInt("sensor"),j.getString("before"),j.getInt("boot"),j.getLong("deadline"),j.getString("phase"))
        check(r.pkg==pkg&&r.uid in 10000..99999&&r.updated>0&&r.signature.length in 1..4096&&r.sensor in 0..1&&
            r.boot>=0&&r.deadline>0&&valid(r.before)&&r.before.startsWith("on|")&&r.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        return r
    }
    private fun save(r:SensorRecord){
        check(dir.isDirectory||dir.mkdirs())
        val b=r.json().toString().toByteArray(Charsets.UTF_8);check(b.size<=8192)
        val f=file(r.pkg);val stream=f.startWrite()
        try{stream.write(b);f.finishWrite(stream)}catch(e:Exception){f.failWrite(stream);throw e}
    }
    private fun boot():Int?=runCatching{Settings.Global.getInt(c.contentResolver,Settings.Global.BOOT_COUNT)}.getOrNull()?.takeIf{it>=0}
    suspend fun record(a:AppEntry)=sensorMutex.withLock{withContext(Dispatchers.IO){load(a.packageName)}}
    suspend fun current(a:AppEntry,sensor:Int):String?{
        val sig=a.signatureSha256 ?: return null
        if(sensor !in 0..1)return null
        return withBackgroundService(c){it.readSensorGrant(a.packageName,a.uid,sig,a.lastUpdated,sensor)}?.takeIf(::valid)
    }
    suspend fun suspendGrant(a:AppEntry,sensor:Int,expected:String,minutes:Int):String=sensorMutex.withLock{
        val sig=a.signatureSha256 ?: return@withLock "Identity unavailable"
        if(sensor !in 0..1||minutes !in setOf(30,60,120)||!valid(expected)||!expected.startsWith("on|"))return@withLock "Invalid or unsupported state"
        if(withContext(Dispatchers.IO){load(a.packageName)}!=null)return@withLock "Resolve previous sensor recovery first"
        if(FreezeStore(c).record(a)!=null)return@withLock "Resolve existing freeze recovery first"
        if(current(a,sensor)!=expected)return@withLock "Permission evidence changed"
        val boot=boot() ?: return@withLock "Boot identity unavailable"
        val r=SensorRecord(a.packageName,a.uid,sig,a.lastUpdated,sensor,expected,boot,SystemClock.elapsedRealtime()+minutes*60000L,"PENDING")
        withContext(Dispatchers.IO){save(r)}
        if(!withContext(Dispatchers.IO){SensorRecoveryJob.ensureScheduled(c)}){
            withContext(Dispatchers.IO){file(r.pkg).delete()}
            return@withLock "Scheduler unavailable; no permission changed"
        }
        val result=withBackgroundService(c){it.changeSensorGrant(r.pkg,r.uid,r.signature,r.updated,r.sensor,r.before,false)}
        withContext(Dispatchers.IO){
            when(result){
                "VERIFIED"->save(r.copy(phase="VERIFIED"))
                "REJECTED","STALE","UNCHANGED"->file(r.pkg).delete()
                else->save(r.copy(phase="UNCERTAIN"))
            }
        }
        when(result){
            "VERIFIED"->"Permission suspended and read back; recovery recorded"
            "REJECTED","STALE","UNCHANGED"->"No verified change: $result"
            else->"Outcome uncertain; review recovery evidence"
        }
    }
    private suspend fun restore(r:SensorRecord,a:AppEntry):String{
        if(!r.matches(a))return "Identity changed; recovery retained"
        val state=current(a,r.sensor)
        if(state==r.before){withContext(Dispatchers.IO){file(r.pkg).delete()};return "Original grant and flags already reported"}
        if(state!=r.after)return "Grant or flags changed, or evidence unavailable; no overwrite"
        // An uncertain or interrupted write does not authorize an automatic grant.
        if(r.phase!="VERIFIED")return "Original suspension not verified; review native permission settings"
        val result=withBackgroundService(c){it.changeSensorGrant(r.pkg,r.uid,r.signature,r.updated,r.sensor,r.after,true)}
        if(result=="VERIFIED"){withContext(Dispatchers.IO){file(r.pkg).delete()};return "Original grant and flags read back"}
        withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))}
        return "Restore not verified; recovery retained"
    }
    suspend fun undo(a:AppEntry):String=sensorMutex.withLock{
        val r=withContext(Dispatchers.IO){load(a.packageName)} ?: return@withLock "No recovery record"
        restore(r,a)
    }
    data class Listing(val records:List<SensorRecord>,val unreadable:Int)
    private fun listLocked():Listing{
        val files=if(dir.exists())dir.listFiles() ?: error("Recovery folder unavailable")else emptyArray()
        val names=files.mapNotNull{f->listOf(".json.bak",".json.new",".json").firstOrNull{f.name.endsWith(it)}?.let{f.name.removeSuffix(it)}}.distinct()
        check(names.size<=8192)
        var unreadable=0
        return Listing(names.mapNotNull{p->try{load(p).also{if(it==null)unreadable++}}catch(_:Exception){unreadable++;null}},unreadable)
    }
    suspend fun listRecovery()=sensorMutex.withLock{withContext(Dispatchers.IO){listLocked()}}
    suspend fun reconcileExpired():Int=sensorMutex.withLock{
        val listing=withContext(Dispatchers.IO){listLocked()}
        val boot=boot()
        // Unknown boot identity is not evidence that an expiry has passed.
        if(boot==null)return@withLock 0
        val apps=withContext(Dispatchers.IO){inventory(c).associateBy{it.packageName}}
        var resolved=0
        for(r in listing.records){
            if(r.boot==boot&&SystemClock.elapsedRealtime()<r.deadline)continue
            val a=apps[r.pkg]?.takeIf{r.matches(it)} ?: continue
            restore(r,a)
            if(withContext(Dispatchers.IO){load(r.pkg)}==null)resolved++
        }
        val remaining=withContext(Dispatchers.IO){listLocked()}
        if(remaining.records.isEmpty()&&remaining.unreadable==0)withContext(Dispatchers.IO){SensorRecoveryJob.cancel(c)}
        resolved
    }
    suspend fun forget(a:AppEntry)=sensorMutex.withLock{withContext(Dispatchers.IO){file(a.packageName).delete()}}
}
