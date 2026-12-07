package `in`.amar.security

import android.content.Context
import android.util.AtomicFile
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class FreezeRecord(val pkg:String,val uid:Int,val signature:String,val updated:Long,val original:Int,val phase:String,val expiresElapsed:Long?=null,val boot:Int?=null,val created:Long=0L){
    fun matches(app:AppEntry)=pkg==app.packageName&&uid==app.uid&&signature==app.signatureSha256&&updated==app.lastUpdated
    fun json()=JSONObject().put("schema",1).put("package",pkg).put("uid",uid).put("signature",signature)
        .put("updated",updated).put("original",original).put("phase",phase)
        .put("expires_elapsed",expiresElapsed ?: JSONObject.NULL).put("boot",boot ?: JSONObject.NULL).put("created",created)
}
internal enum class FreezeStatus { VERIFIED, ALREADY, REJECTED, STALE, RECOVERY, UNCHANGED, UNCERTAIN;
    val canContinue:Boolean get()=this==VERIFIED||this==ALREADY
}
internal data class FreezeOutcome(val status:FreezeStatus,val message:String)
private val freezeMutex=Mutex()
internal class FreezeStore(context:Context){
    private val c=context.applicationContext
    private val dir=File(c.noBackupFilesDir,"freeze-undo")
    private fun file(pkg:String):AtomicFile{
        require(pkg.length in 1..255&&pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")))
        return AtomicFile(File(dir,pkg+".json"))
    }
    private fun load(pkg:String):FreezeRecord?{
        val f=file(pkg)
        val raw=try{f.openRead().use{input->
            val b=ByteArray(8193);var n=0
            while(n<b.size){val count=input.read(b,n,b.size-n);if(count<0)break;n+=count}
            check(n<=8192);String(b,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(f.baseFile.exists()||File(f.baseFile.path+".bak").exists()||File(f.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(raw)
        check(j.getInt("schema")==1)
        val r=FreezeRecord(j.getString("package"),j.getInt("uid"),j.getString("signature"),j.getLong("updated"),
            j.getInt("original"),j.getString("phase"),
            if(j.isNull("expires_elapsed"))null else j.getLong("expires_elapsed"),if(j.isNull("boot"))null else j.getInt("boot"),j.optLong("created",0L))
        check(r.pkg==pkg&&r.uid in 10000..99999&&r.signature.length in 1..4096&&r.original in setOf(0,1)&&
            r.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        check((r.expiresElapsed==null)==(r.boot==null))
        check(r.expiresElapsed==null||r.expiresElapsed>0&&r.boot!!>=0)
        return r
    }
    private fun save(r:FreezeRecord){
        check(dir.isDirectory||dir.mkdirs())
        val bytes=r.json().toString().toByteArray(Charsets.UTF_8);check(bytes.size<=8192)
        val f=file(r.pkg);val stream=f.startWrite()
        try{stream.write(bytes);f.finishWrite(stream)}catch(e:Exception){f.failWrite(stream);throw e}
    }
    suspend fun record(app:AppEntry):FreezeRecord?=freezeMutex.withLock{withContext(Dispatchers.IO){load(app.packageName)}}
    suspend fun current(app:AppEntry):LifecycleState?{
        val signature=app.signatureSha256 ?: return null
        val raw=withBackgroundService(c){it.readLifecycle(app.packageName,app.uid,signature,app.lastUpdated)} ?: return null
        val parts=raw.split('|')
        if(parts.size!=2)return null
        val state=parts[0].toIntOrNull()?.takeIf{it in setOf(0,1,3)} ?: return null
        val stopped=parts[1].toBooleanStrictOrNull() ?: return null
        return LifecycleState(state,stopped)
    }
    suspend fun forceStopOutcome(app:AppEntry):StopOutcome=freezeMutex.withLock{
        val signature=app.signatureSha256 ?: return@withLock StopOutcome.REJECTED
        if(withContext(Dispatchers.IO){load(app.packageName)}!=null)return@withLock StopOutcome.RECOVERY
        StopOutcome.fromService(withBackgroundService(c){it.forceStop(app.packageName,app.uid,signature,app.lastUpdated)})
    }
    suspend fun forceStop(app:AppEntry):String=when(forceStopOutcome(app)){
        StopOutcome.VERIFIED->"Android stopped flag confirmed; not a process-count guarantee"
        StopOutcome.ALREADY->"Already marked stopped by Android"
        StopOutcome.REJECTED->"Protected or unsupported target"
        StopOutcome.RECOVERY->"Resolve existing freeze recovery first"
        StopOutcome.UNCERTAIN->"Force-stop result unavailable or uncertain; refresh evidence"
    }
    suspend fun freeze(app:AppEntry,expected:Int,minutes:Int?=null):String=freezeOutcome(app,expected,minutes).message
    suspend fun freezeOutcome(app:AppEntry,expected:Int,minutes:Int?=null):FreezeOutcome=freezeMutex.withLock{
        val signature=app.signatureSha256 ?: return@withLock FreezeOutcome(FreezeStatus.REJECTED,"Identity unavailable")
        if(expected !in setOf(0,1)||current(app)?.enabledSetting!=expected)return@withLock FreezeOutcome(FreezeStatus.STALE,"State changed or unsupported")
        if(withContext(Dispatchers.IO){load(app.packageName)}!=null)return@withLock FreezeOutcome(FreezeStatus.RECOVERY,"Resolve existing recovery first")
        if(minutes!=null&&minutes !in setOf(30,60,120))return@withLock FreezeOutcome(FreezeStatus.REJECTED,"Invalid duration")
        val boot=if(minutes!=null)readBoot() ?: return@withLock FreezeOutcome(FreezeStatus.REJECTED,"Boot identity unavailable") else null
        val deadline=minutes?.let{android.os.SystemClock.elapsedRealtime()+it*60000L}
        val r=FreezeRecord(app.packageName,app.uid,signature,app.lastUpdated,expected,"PENDING",deadline,boot,System.currentTimeMillis())
        withContext(Dispatchers.IO){save(r)}
        if(minutes!=null&&!withContext(Dispatchers.IO){FreezeRecoveryJob.ensureScheduled(c)}){
            withContext(Dispatchers.IO){file(r.pkg).delete()}
            return@withLock FreezeOutcome(FreezeStatus.REJECTED,"Restore scheduler unavailable; app not changed")
        }
        val result=withBackgroundService(c){it.changeEnabled(r.pkg,r.uid,r.signature,r.updated,r.original,3)}
        withContext(Dispatchers.IO){
            when(result){
                "VERIFIED"->save(r.copy(phase="VERIFIED"))
                "REJECTED","STALE","UNCHANGED"->file(r.pkg).delete()
                else->save(r.copy(phase="UNCERTAIN"))
            }
        }
        when(result){
            "VERIFIED"->FreezeOutcome(FreezeStatus.VERIFIED,"Disabled-user state verified; original enabled setting saved")
            "REJECTED"->FreezeOutcome(FreezeStatus.REJECTED,"Protected or unsupported target")
            "STALE"->FreezeOutcome(FreezeStatus.STALE,"State changed before write")
            "UNCHANGED"->FreezeOutcome(FreezeStatus.UNCHANGED,"Original state still reported")
            else->FreezeOutcome(FreezeStatus.UNCERTAIN,"Outcome uncertain; recovery record retained")
        }
    }
    suspend fun undo(app:AppEntry,expectedRecord:String?=null):String=undoOutcome(app,expectedRecord).message
    suspend fun undoOutcome(app:AppEntry,expectedRecord:String?=null):FreezeOutcome=freezeMutex.withLock{
        val r=withContext(Dispatchers.IO){load(app.packageName)} ?: return@withLock FreezeOutcome(FreezeStatus.RECOVERY,"No saved freeze record")
        if(expectedRecord!=null&&r.json().toString()!=expectedRecord)return@withLock FreezeOutcome(FreezeStatus.STALE,"Recovery record changed; preview again")
        if(!r.matches(app))return@withLock FreezeOutcome(FreezeStatus.STALE,"Identity changed; automatic restore refused")
        val actual=current(app)?.enabledSetting
        if(actual==r.original){withContext(Dispatchers.IO){file(r.pkg).delete()};return@withLock FreezeOutcome(FreezeStatus.ALREADY,"Original enabled setting already reported")}
        if(actual!=3)return@withLock FreezeOutcome(FreezeStatus.STALE,"Current state changed or unavailable; record retained")
        val result=withBackgroundService(c){it.changeEnabled(r.pkg,r.uid,r.signature,r.updated,3,r.original)}
        if(result=="VERIFIED"){
            withContext(Dispatchers.IO){file(r.pkg).delete()}
            FreezeOutcome(FreezeStatus.VERIFIED,"Original enabled setting verified")
        }else{
            withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))}
            FreezeOutcome(FreezeStatus.UNCERTAIN,"Undo uncertain; record retained")
        }
    }
    private fun readBoot():Int?=runCatching{
        android.provider.Settings.Global.getInt(c.contentResolver,android.provider.Settings.Global.BOOT_COUNT)
    }.getOrNull()?.takeIf{it>=0}
    data class Listing(val records:List<FreezeRecord>,val unreadable:Int)
    private fun listLocked():Listing{
        val files=if(dir.exists())dir.listFiles() ?: error("Recovery folder unavailable")else emptyArray()
        val names=files.mapNotNull{f->listOf(".json.bak",".json.new",".json").firstOrNull{f.name.endsWith(it)}?.let{f.name.removeSuffix(it)}}.distinct()
        check(names.size<=8192)
        var unreadable=0
        val records=names.mapNotNull{pkg->
            try{load(pkg).also{if(it==null)unreadable++}}
            catch(_:Exception){unreadable++;null}
        }
        return Listing(records,unreadable)
    }
    suspend fun listRecovery():Listing=freezeMutex.withLock{withContext(Dispatchers.IO){listLocked()}}
    suspend fun reconcileExpired():Int=freezeMutex.withLock{
        val listing=withContext(Dispatchers.IO){listLocked()}
        val records=listing.records
        var restored=0
        val boot=readBoot()
        for(r in records){
            val expires=r.expiresElapsed ?: continue
            if(boot==r.boot&&android.os.SystemClock.elapsedRealtime()<expires)continue
            val raw=withBackgroundService(c){it.readLifecycle(r.pkg,r.uid,r.signature,r.updated)} ?: continue
            val current=raw.substringBefore('|').toIntOrNull()
            if(current==r.original){
                withContext(Dispatchers.IO){file(r.pkg).delete()};restored++;continue
            }
            if(current!=3)continue
            val outcome=withBackgroundService(c){it.changeEnabled(r.pkg,r.uid,r.signature,r.updated,3,r.original)}
            if(outcome=="VERIFIED"){withContext(Dispatchers.IO){file(r.pkg).delete()};restored++}
            else withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))}
        }
        val outstanding=withContext(Dispatchers.IO){records.any{r->r.expiresElapsed!=null&&load(r.pkg)!=null}}
        if(!outstanding&&listing.unreadable==0)withContext(Dispatchers.IO){FreezeRecoveryJob.cancel(c)}
        restored
    }
    suspend fun discard(app:AppEntry)=freezeMutex.withLock{withContext(Dispatchers.IO){file(app.packageName).delete()}}
}
