package `in`.amar.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.util.AtomicFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

internal data class SystemTrialRecord(val pkg:String,val uid:Int,val sig:String,val updated:Long,val build:String,val phase:String){
    fun matches(a:AppEntry)=a.system&&a.packageName==pkg&&a.uid==uid&&a.signatureSha256==sig&&a.lastUpdated==updated&&Build.FINGERPRINT==build
    fun json()=JSONObject().put("schema",1).put("package",pkg).put("uid",uid).put("signature",sig).put("updated",updated).put("build",build).put("phase",phase)
}
internal val systemTrialMutex=Mutex()
internal fun journalExists(c:Context,name:String):Boolean{
    val f=File(c.noBackupFilesDir,name)
    return f.exists()||File(f.path+".bak").exists()||File(f.path+".new").exists()
}
internal class SystemTrialStore(context:Context){
    private val c=context.applicationContext
    private val file=AtomicFile(File(c.noBackupFilesDir,"system-trial.json"))
    fun debugEnabled()=c.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE!=0
    private fun load():SystemTrialRecord?{
        val bytes=try{file.openRead().use{input->
            val b=ByteArray(8193);var n=0
            while(n<b.size){val k=input.read(b,n,b.size-n);if(k<0)break;n+=k}
            check(n<=8192);String(b,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(file.baseFile.exists()||File(file.baseFile.path+".bak").exists()||File(file.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(bytes);check(j.getInt("schema")==1)
        val r=SystemTrialRecord(j.getString("package"),j.getInt("uid"),j.getString("signature"),j.getLong("updated"),j.getString("build"),j.getString("phase"))
        check(r.pkg.length in 1..255&&r.uid in 10000..99999&&r.updated>0&&r.sig.length in 1..4096&&r.build.isNotBlank()&&r.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        return r
    }
    private fun save(r:SystemTrialRecord){
        val bytes=r.json().toString().toByteArray(Charsets.UTF_8);check(bytes.size<=8192)
        val stream=file.startWrite()
        try{stream.write(bytes);file.finishWrite(stream)}catch(e:Exception){file.failWrite(stream);throw e}
    }
    suspend fun record()=systemTrialMutex.withLock{withContext(Dispatchers.IO){load()}}
    suspend fun current(a:AppEntry):String?{
        if(!debugEnabled()||!a.system)return null
        val sig=a.signatureSha256 ?: return null
        return withBackgroundService(c){it.readSystemTrial(a.packageName,a.uid,sig,a.lastUpdated)}
    }
    suspend fun restrict(a:AppEntry):String=systemTrialMutex.withLock{
        if(!debugEnabled()||!a.system)return@withLock "Debug qualification only"
        val sig=a.signatureSha256 ?: return@withLock "Missing identity"
        if(withContext(Dispatchers.IO){load()!=null||journalExists(c,"system-removal-trial.json")})return@withLock "Resolve the existing system trial first"
        val approved=withContext(Dispatchers.IO){
            SystemReviewStore(c).approved(a)&&reviewSystemApp(c,a.packageName,a.uid,sig,a.lastUpdated).candidate
        }
        if(!approved||current(a)!="default_allow")return@withLock "Review or exact default state unavailable"
        val r=SystemTrialRecord(a.packageName,a.uid,sig,a.lastUpdated,Build.FINGERPRINT,"PENDING")
        withContext(Dispatchers.IO){save(r)}
        val result=withBackgroundService(c){it.changeSystemTrial(r.pkg,r.uid,r.sig,r.updated,true)}
        withContext(Dispatchers.IO){
            when(result){
                "VERIFIED"->save(r.copy(phase="VERIFIED"))
                "REJECTED","STALE","UNCHANGED"->file.delete()
                else->save(r.copy(phase="UNCERTAIN"))
            }
        }
        when(result){
            "VERIFIED"->"Restriction read back. Test functionality, then restore the original default."
            "REJECTED","STALE","UNCHANGED"->"No verified change: $result"
            else->"Uncertain result. Recovery retained."
        }
    }
    suspend fun restore(a:AppEntry):String=systemTrialMutex.withLock{
        val r=withContext(Dispatchers.IO){load()} ?: return@withLock "No trial record"
        if(!r.matches(a)||!debugEnabled())return@withLock "Identity or build changed; no overwrite"
        val actual=current(a)
        if(actual=="default_allow"){
            withContext(Dispatchers.IO){file.delete()};return@withLock "Original default reported; trial resolved"
        }
        if(actual!="ignore")return@withLock "Current state ambiguous; record retained"
        val outcome=withBackgroundService(c){it.changeSystemTrial(r.pkg,r.uid,r.sig,r.updated,false)}
        if(outcome=="VERIFIED"){withContext(Dispatchers.IO){file.delete()};"Default state read back"}
        else{withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))};"Restoration not verified; retain record and review native settings"}
    }
}
