package `in`.amar.security

import android.content.Context
import android.util.AtomicFile
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class StandbyRecord(val pkg:String,val uid:Int,val signature:String,val updated:Long,val before:Int,val phase:String){
    fun matches(app:AppEntry)=pkg==app.packageName&&uid==app.uid&&signature==app.signatureSha256&&updated==app.lastUpdated
    fun json()=JSONObject().put("schema",1).put("package",pkg).put("uid",uid).put("signature",signature)
        .put("updated",updated).put("before",before).put("phase",phase)
}
private val standbyMutex=Mutex()
internal class StandbyStore(context:Context){
    private val c=context.applicationContext
    private val dir=File(c.noBackupFilesDir,"standby-undo")
    private fun file(pkg:String):AtomicFile{
        require(pkg.length in 1..255&&pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")))
        return AtomicFile(File(dir,pkg+".json"))
    }
    private fun load(pkg:String):StandbyRecord?{
        val f=file(pkg)
        val raw=try{f.openRead().use{input->
            val bytes=ByteArray(8193);var n=0
            while(n<bytes.size){val k=input.read(bytes,n,bytes.size-n);if(k<0)break;n+=k}
            check(n<=8192);String(bytes,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(f.baseFile.exists()||File(f.baseFile.path+".bak").exists()||File(f.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(raw);check(j.getInt("schema")==1)
        val r=StandbyRecord(j.getString("package"),j.getInt("uid"),j.getString("signature"),j.getLong("updated"),j.getInt("before"),j.getString("phase"))
        check(r.pkg==pkg&&r.uid in 10000..99999&&r.signature.length in 1..4096&&r.updated>0&&r.before in setOf(30,40)&&r.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        return r
    }
    private fun save(r:StandbyRecord){
        check(dir.isDirectory||dir.mkdirs())
        val b=r.json().toString().toByteArray(Charsets.UTF_8);check(b.size<=8192)
        val f=file(r.pkg);val stream=f.startWrite()
        try{stream.write(b);f.finishWrite(stream)}catch(e:Exception){f.failWrite(stream);throw e}
    }
    suspend fun record(app:AppEntry)=standbyMutex.withLock{withContext(Dispatchers.IO){load(app.packageName)}}
    suspend fun current(app:AppEntry):Int?{
        val sig=app.signatureSha256 ?: return null
        return withBackgroundService(c){it.readStandby(app.packageName,app.uid,sig,app.lastUpdated)}?.takeIf{it in setOf(10,20,30,40,45)}
    }
    suspend fun restrict(app:AppEntry,expected:Int):String=standbyMutex.withLock{
        val sig=app.signatureSha256 ?: return@withLock "Identity unavailable"
        if(expected !in setOf(30,40)||current(app)!=expected)return@withLock "Bucket changed or not eligible"
        if(withContext(Dispatchers.IO){load(app.packageName)}!=null)return@withLock "Resolve existing recovery evidence first"
        if(BackgroundChangeStore(c).read(app)!=null||FreezeStore(c).record(app)!=null)return@withLock "Resolve existing background or freeze changes first"
        val r=StandbyRecord(app.packageName,app.uid,sig,app.lastUpdated,expected,"PENDING")
        withContext(Dispatchers.IO){save(r)}
        val outcome=withBackgroundService(c){it.changeStandby(r.pkg,r.uid,r.signature,r.updated,r.before,45)}
        withContext(Dispatchers.IO){
            when(outcome){
                "VERIFIED"->save(r.copy(phase="VERIFIED"))
                "REJECTED","STALE","UNCHANGED"->file(r.pkg).delete()
                else->save(r.copy(phase="UNCERTAIN"))
            }
        }
        when(outcome){
            "VERIFIED"->"Restricted bucket reported; previous numeric bucket saved"
            "REJECTED"->"Protected or unsupported target"
            "STALE"->"Bucket changed; read again"
            "UNCHANGED"->"Original bucket still reported"
            else->"Outcome uncertain; recovery evidence retained"
        }
    }
    suspend fun undo(app:AppEntry):String=standbyMutex.withLock{
        val r=withContext(Dispatchers.IO){load(app.packageName)} ?: return@withLock "No recovery record"
        if(!r.matches(app))return@withLock "Installed identity changed; no overwrite"
        val current=current(app)
        if(current==r.before){withContext(Dispatchers.IO){file(r.pkg).delete()};return@withLock "Original numeric bucket already reported"}
        if(current!=45)return@withLock "Bucket changed externally or unavailable; no overwrite"
        val outcome=withBackgroundService(c){it.changeStandby(r.pkg,r.uid,r.signature,r.updated,45,r.before)}
        if(outcome=="VERIFIED"){withContext(Dispatchers.IO){file(r.pkg).delete()};"Previous numeric bucket restored and read back"}
        else{withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))};"Restore not verified; record retained"}
    }
    data class Listing(val records:List<StandbyRecord>,val unreadable:Int)
    suspend fun listRecovery():Listing=standbyMutex.withLock{withContext(Dispatchers.IO){
        val files=if(dir.exists())dir.listFiles() ?: error("Recovery folder unavailable")else emptyArray()
        val names=files.mapNotNull{f->listOf(".json.bak",".json.new",".json").firstOrNull{f.name.endsWith(it)}?.let{f.name.removeSuffix(it)}}.distinct()
        check(names.size<=8192)
        var unreadable=0
        val records=names.mapNotNull{pkg->try{load(pkg).also{if(it==null)unreadable++}}catch(_:Exception){unreadable++;null}}
        Listing(records,unreadable)
    }}
    suspend fun forget(app:AppEntry)=standbyMutex.withLock{withContext(Dispatchers.IO){file(app.packageName).delete()}}
}
