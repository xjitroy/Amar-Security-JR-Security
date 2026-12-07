package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.AtomicFile
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class RemovalTrialRecord(val pkg:String,val uid:Int,val sig:String,val updated:Long,val version:Long,val build:String,val phase:String){
    fun json()=JSONObject().put("schema",1).put("package",pkg).put("uid",uid).put("signature",sig).put("updated",updated)
        .put("version",version).put("build",build).put("phase",phase)
}
internal class SystemRemovalTrial(context:Context){
    private val c=context.applicationContext
    private val file=AtomicFile(File(c.noBackupFilesDir,"system-removal-trial.json"))
    private val gate=SystemTrialStore(c)
    private fun load():RemovalTrialRecord?{
        val raw=try{file.openRead().use{input->
            val bytes=ByteArray(8193);var n=0
            while(n<bytes.size){val k=input.read(bytes,n,bytes.size-n);if(k<0)break;n+=k}
            check(n<=8192);String(bytes,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(journalExists(c,"system-removal-trial.json"))throw e
            return null
        }
        val j=JSONObject(raw);check(j.getInt("schema")==1)
        val r=RemovalTrialRecord(j.getString("package"),j.getInt("uid"),j.getString("signature"),j.getLong("updated"),
            j.getLong("version"),j.getString("build"),j.getString("phase"))
        check(r.pkg.length in 1..255&&r.uid in 10000..99999&&r.sig.length in 1..4096&&r.updated>0&&r.version>=0&&r.build.isNotBlank()&&r.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        return r
    }
    private fun save(r:RemovalTrialRecord){
        val bytes=r.json().toString().toByteArray(Charsets.UTF_8);check(bytes.size<=8192)
        val stream=file.startWrite()
        try{stream.write(bytes);file.finishWrite(stream)}catch(e:Exception){file.failWrite(stream);throw e}
    }
    suspend fun record()=systemTrialMutex.withLock{withContext(Dispatchers.IO){load()}}
    @Suppress("DEPRECATION")
    suspend fun remove(a:AppEntry):String=systemTrialMutex.withLock{
        if(!gate.debugEnabled()||!a.system)return@withLock "Debug qualification only"
        if(withContext(Dispatchers.IO){load()!=null||journalExists(c,"system-trial.json")})return@withLock "Resolve existing system trial first"
        val sig=a.signatureSha256 ?: return@withLock "Missing signing evidence"
        val version=withContext(Dispatchers.IO){
            val pm=c.packageManager
            val p=pm.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
            val v=p.longVersionCode
            v.takeIf{SystemReviewStore(c).approved(a)&&canTrialRemove(c,a.packageName,a.uid,sig,a.lastUpdated,v)}
        } ?: return@withLock "Review, identity or eligibility unavailable"
        val state=withBackgroundService(c){it.readSystemTrial(a.packageName,a.uid,sig,a.lastUpdated)}
        if(state!="default_allow")return@withLock "Exact original AppOps default unavailable"
        val r=RemovalTrialRecord(a.packageName,a.uid,sig,a.lastUpdated,version,Build.FINGERPRINT,"PENDING")
        withContext(Dispatchers.IO){save(r)}
        val result=withBackgroundService(c){it.removeSystemTrial(r.pkg,r.uid,r.sig,r.updated,r.version)}
        withContext(Dispatchers.IO){
            when(result){
                "VERIFIED"->save(r.copy(phase="VERIFIED"))
                "REJECTED","STALE","UNCHANGED"->file.delete()
                else->save(r.copy(phase="UNCERTAIN"))
            }
        }
        when(result){
            "VERIFIED"->"Current-user removal read back. Restore through Recovery Center."
            "REJECTED","STALE","UNCHANGED"->"No verified removal: $result"
            else->"Outcome uncertain; recovery retained"
        }
    }
    suspend fun restore():String=systemTrialMutex.withLock{
        val r=withContext(Dispatchers.IO){load()} ?: return@withLock "No removal trial"
        if(!gate.debugEnabled()||Build.FINGERPRINT!=r.build)return@withLock "Build changed; manual review required"
        suspend fun installed()=withContext(Dispatchers.IO){retainedIdentity(c,r.pkg,r.uid,r.sig,r.updated,r.version)}
        val actual=installed()
        if(actual==null)return@withLock "Retained package identity unavailable; no overwrite"
        if(!actual){
            val result=withBackgroundService(c){it.restoreRetained(r.pkg,r.uid,r.sig,r.updated,r.version)}
            if(result!="VERIFIED"||installed()!=true){
                withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))}
                return@withLock "Restore not verified; recovery retained"
            }
        }
        val defaultEnabled=withContext(Dispatchers.IO){
            runCatching{c.packageManager.getApplicationEnabledSetting(r.pkg)==PackageManager.COMPONENT_ENABLED_STATE_DEFAULT}.getOrDefault(false)
        }
        val mode=withBackgroundService(c){it.readSystemTrial(r.pkg,r.uid,r.sig,r.updated)}
        if(installed()!=true||!defaultEnabled||mode!="default_allow"){
            withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))}
            return@withLock "Package installed but original default evidence incomplete; recovery retained"
        }
        withContext(Dispatchers.IO){file.delete()}
        "Installed identity, default enabled setting and AppOps default read back. Private data/configuration restoration not verified."
    }
}
