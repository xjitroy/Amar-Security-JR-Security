package `in`.amar.security

import android.content.Context
import android.util.AtomicFile
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal fun validSimpleState(kind:Int,value:String)=when(kind){
    0->value in setOf("restricted","smart","always")
    1->value in setOf("blocked","default","exempt")
    else->false
}
internal fun parseSimpleData(raw:String?):String?=when(raw?.substringAfter(" · UID: ","")){
    "Allowlist reported"->"exempt"
    "Denylist reported"->"blocked"
    "Neither list reported"->"default"
    else->null
}
internal fun singlePrimaryUser(raw:String?):Boolean {
    val lines=raw?.lineSequence()?.map{it.trim()}?.filter{it.isNotEmpty()}?.toList() ?: return false
    return lines.size==2&&lines[0]=="Users:"&&lines[1].matches(Regex("UserInfo\\{0:[^{}\\r\\n]+:[0-9a-fA-F]+\\}( running)?"))
}
internal fun readUserBatteryExemption(raw:String,pkg:String,uid:Int):Boolean?{
    if(raw.length>65536||uid !in 10000..99999)return null
    var user=false
    val lines=raw.lineSequence().map{it.trim()}.filter{it.isNotEmpty()}.toList()
    if(lines.isEmpty())return null
    for(line in lines){
        val fields=line.split(',')
        if(fields.size!=3||fields[0] !in setOf("system","system-excidle","user")||fields[2].toIntOrNull()==null)return null
        if(fields[1]==pkg){
            if(fields[0]!="user"||fields[2].toIntOrNull()!=uid||user)return null
            user=true
        }
    }
    return user
}
internal data class SimpleRecord(val pkg:String,val uid:Int,val sig:String,val updated:Long,val kind:Int,val original:String,val before:String,val desired:String,val phase:String){
    fun matches(app:AppEntry)=pkg==app.packageName&&uid==app.uid&&sig==app.signatureSha256&&updated==app.lastUpdated
    fun json()=JSONObject().put("pkg",pkg).put("uid",uid).put("sig",sig).put("updated",updated).put("kind",kind).put("original",original).put("before",before).put("desired",desired).put("phase",phase)
}
private val simpleMutex=Mutex()
internal class SimplePolicyStore(context:Context){
    private val c=context.applicationContext
    private val dir=File(c.noBackupFilesDir,"simple-policy-v1")
    private fun file(app:AppEntry,kind:Int):AtomicFile{
        require(kind in 0..1&&app.packageName.length in 1..255&&app.packageName.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")))
        return AtomicFile(File(dir,"${kind}_${app.packageName}.json"))
    }
    private fun load(app:AppEntry,kind:Int):SimpleRecord?{
        val f=file(app,kind)
        val raw=try{f.openRead().use{input->
            val b=ByteArray(8193);var n=0
            while(n<b.size){val count=input.read(b,n,b.size-n);if(count<0)break;n+=count}
            check(n<=8192);String(b,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(f.baseFile.exists()||File(f.baseFile.path+".bak").exists()||File(f.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(raw)
        val r=SimpleRecord(j.getString("pkg"),j.getInt("uid"),j.getString("sig"),j.getLong("updated"),j.getInt("kind"),j.getString("original"),j.getString("before"),j.getString("desired"),j.getString("phase"))
        check(r.matches(app)&&r.kind==kind&&listOf(r.original,r.before,r.desired).all{validSimpleState(kind,it)}&&r.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        return r
    }
    private fun save(app:AppEntry,r:SimpleRecord){
        check(dir.isDirectory||dir.mkdirs())
        val f=file(app,r.kind)
        val bytes=r.json().toString().toByteArray(Charsets.UTF_8);check(bytes.size<=8192)
        val out=f.startWrite()
        try{out.write(bytes);f.finishWrite(out)}catch(e:Exception){f.failWrite(out);throw e}
    }
    suspend fun record(app:AppEntry,kind:Int):SimpleRecord?=simpleMutex.withLock{withContext(Dispatchers.IO){load(app,kind)}}
    suspend fun current(app:AppEntry,kind:Int):String?{
        val sig=app.signatureSha256 ?: return null
        return withBackgroundService(c){it.readSimplePolicy(app.packageName,app.uid,sig,app.lastUpdated,kind)}?.takeIf{validSimpleState(kind,it)}
    }
    suspend fun restore(app:AppEntry,kind:Int,snapshot:String):String=simpleMutex.withLock{
        val r=withContext(Dispatchers.IO){load(app,kind)} ?: return@withLock "NO_RECORD"
        if(r.json().toString()!=snapshot)return@withLock "STALE"
        if(kind==0&&BackgroundChangeStore(c).read(app)!=null)return@withLock "RECOVERY"
        val actual=current(app,kind) ?: return@withLock "UNKNOWN"
        if(actual==r.original){withContext(Dispatchers.IO){file(app,kind).delete()};return@withLock "VERIFIED"}
        val neutral=if(kind==0)"smart" else "default"
        val candidates=if(r.phase=="VERIFIED")setOf(r.desired)else setOf(r.before,r.desired,neutral)
        if(actual !in candidates)return@withLock "STALE"
        val pending=r.copy(before=actual,desired=r.original,phase="PENDING")
        withContext(Dispatchers.IO){save(app,pending)}
        val outcome=withBackgroundService(c){it.changeSimplePolicy(r.pkg,r.uid,r.sig,r.updated,kind,actual,r.original)}
        withContext(Dispatchers.IO){
            if(outcome=="VERIFIED")file(app,kind).delete()else save(app,pending.copy(phase="UNCERTAIN"))
        }
        outcome ?: "UNCERTAIN"
    }
    suspend fun change(app:AppEntry,kind:Int,expected:String,desired:String):String=simpleMutex.withLock{
        val sig=app.signatureSha256 ?: return@withLock "REJECTED"
        if(!validSimpleState(kind,expected)||!validSimpleState(kind,desired)||expected==desired)return@withLock "REJECTED"
        if(kind==0&&BackgroundChangeStore(c).read(app)!=null)return@withLock "RECOVERY"
        val prior=withContext(Dispatchers.IO){load(app,kind)}
        if(prior!=null&&(prior.phase!="VERIFIED"||prior.desired!=expected))return@withLock "RECOVERY"
        if(current(app,kind)!=expected)return@withLock "STALE"
        val r=SimpleRecord(app.packageName,app.uid,sig,app.lastUpdated,kind,prior?.original?:expected,expected,desired,"PENDING")
        withContext(Dispatchers.IO){save(app,r)}
        val result=withBackgroundService(c){it.changeSimplePolicy(r.pkg,r.uid,r.sig,r.updated,kind,expected,desired)}
        withContext(Dispatchers.IO){
            when(result){
                "VERIFIED"->if(desired==r.original)file(app,kind).delete()else save(app,r.copy(phase="VERIFIED"))
                "REJECTED","STALE","UNCHANGED"->if(prior==null)file(app,kind).delete()else save(app,prior)
                else->save(app,r.copy(phase="UNCERTAIN"))
            }
        }
        result ?: "UNCERTAIN"
    }
}
