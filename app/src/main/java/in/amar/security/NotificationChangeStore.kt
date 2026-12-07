package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.AtomicFile
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class NotificationRecord(val pkg:String,val uid:Int,val signature:String,val updated:Long,
    val before:String,val after:String,val phase:String,val created:Long,val expiresElapsed:Long?=null,val boot:Int?=null){
    fun matches(app:AppEntry)=pkg==app.packageName&&uid==app.uid&&signature==app.signatureSha256&&updated==app.lastUpdated
    fun json()=JSONObject().put("schema",1).put("package",pkg).put("uid",uid).put("signature",signature)
        .put("updated",updated).put("before",before).put("after",after).put("phase",phase).put("created",created)
        .put("expires_elapsed",expiresElapsed ?: JSONObject.NULL).put("boot",boot ?: JSONObject.NULL)
}
internal enum class NotificationOutcome(val message:String){
    VERIFIED("Notification grant and flags verified; undo record saved"),
    REJECTED("Unsupported, protected or ineligible app"),
    RECOVERY_REQUIRED("Resolve the existing recovery record first"),
    STALE("Permission or flags changed; read again"),
    UNCHANGED("Original permission state still reported"),
    UNCERTAIN("Outcome uncertain; original permission evidence retained")
}
private val notificationMutex=Mutex()
internal class NotificationChangeStore(context:Context){
    private val appContext=context.applicationContext
    private val dir=File(appContext.noBackupFilesDir,"notification-undo")
    private fun file(pkg:String):AtomicFile{
        require(pkg.length in 1..255&&pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")))
        return AtomicFile(File(dir,pkg+".json"))
    }
    private fun validState(state:String):Boolean{
        val parts=state.split('|')
        if(parts.size!=2||parts[0] !in setOf("on","off"))return false
        val flags=if(parts[1].isEmpty())emptyList() else parts[1].split(',')
        return flags==flags.distinct().sorted()&&flags.all{it in setOf("USER_SET","USER_SENSITIVE_WHEN_GRANTED","USER_SENSITIVE_WHEN_DENIED")}
    }
    private fun load(pkg:String):NotificationRecord?{
        val f=file(pkg)
        val raw=try{f.openRead().use{input->
            val bytes=ByteArray(8193);var n=0
            while(n<bytes.size){val count=input.read(bytes,n,bytes.size-n);if(count<0)break;n+=count}
            check(n<=8192);String(bytes,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(f.baseFile.exists()||File(f.baseFile.path+".bak").exists()||File(f.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(raw);check(j.getInt("schema")==1)
        val r=NotificationRecord(j.getString("package"),j.getInt("uid"),j.getString("signature"),j.getLong("updated"),
            j.getString("before"),j.getString("after"),j.getString("phase"),j.getLong("created"),
            if(j.isNull("expires_elapsed"))null else j.getLong("expires_elapsed"),if(j.isNull("boot"))null else j.getInt("boot"))
        check(r.pkg==pkg&&r.uid in 10000..99999&&r.signature.length in 1..4096&&
            validState(r.before)&&validState(r.after)&&r.before.substringBefore('|')!=r.after.substringBefore('|')&&
            r.before.substringAfter('|')==r.after.substringAfter('|')&&r.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        check((r.expiresElapsed==null)==(r.boot==null))
        check(r.expiresElapsed==null||r.expiresElapsed>0&&r.boot!!>=0)
        return r
    }
    private fun save(r:NotificationRecord){
        check(dir.isDirectory||dir.mkdirs())
        val bytes=r.json().toString().toByteArray(Charsets.UTF_8);check(bytes.size<=8192)
        val f=file(r.pkg);val output=f.startWrite()
        try{output.write(bytes);f.finishWrite(output)}catch(e:Exception){f.failWrite(output);throw e}
    }
    @Suppress("DEPRECATION")
    private fun eligible(app:AppEntry):Boolean=runCatching{
        if(Build.VERSION.SDK_INT<33||!firewallEligible(appContext,app))return@runCatching false
        val p=appContext.packageManager.getPackageInfo(app.packageName,PackageManager.GET_PERMISSIONS)
        val info=p.applicationInfo ?: return@runCatching false
        info.uid==app.uid&&p.lastUpdateTime==app.lastUpdated&&info.targetSdkVersion>=33&&
            "android.permission.POST_NOTIFICATIONS" in p.requestedPermissions.orEmpty()
    }.getOrDefault(false)
    suspend fun read(app:AppEntry):NotificationRecord?=notificationMutex.withLock{withContext(Dispatchers.IO){load(app.packageName)}}
    suspend fun canChange(app:AppEntry):Boolean=withContext(Dispatchers.IO){eligible(app)}
    suspend fun current(app:AppEntry):String?{
        if(!canChange(app))return null
        return withBackgroundService(appContext){service->service.readNotifications(app.packageName)?.takeIf(::validState)}
    }
    suspend fun change(app:AppEntry,expected:String,enable:Boolean,minutes:Int?=null):NotificationOutcome=notificationMutex.withLock{
        if(!validState(expected)||app.signatureSha256==null||!canChange(app))return@withLock NotificationOutcome.REJECTED
        if(withContext(Dispatchers.IO){load(app.packageName)}!=null)return@withLock NotificationOutcome.RECOVERY_REQUIRED
        if(current(app)!=expected)return@withLock NotificationOutcome.STALE
        val after=(if(enable)"on" else "off")+"|"+expected.substringAfter('|')
        if(after==expected)return@withLock NotificationOutcome.UNCHANGED
        if(minutes!=null&&(enable||minutes !in setOf(30,60,120)))return@withLock NotificationOutcome.REJECTED
        val boot=if(minutes!=null)bootCount() ?: return@withLock NotificationOutcome.REJECTED else null
        val deadline=minutes?.let{android.os.SystemClock.elapsedRealtime()+it*60000L}
        val r=NotificationRecord(app.packageName,app.uid,app.signatureSha256,app.lastUpdated,expected,after,"PENDING",System.currentTimeMillis(),deadline,boot)
        withContext(Dispatchers.IO){save(r)}
        if(minutes!=null&&!withContext(Dispatchers.IO){NotificationRecoveryJob.ensureScheduled(appContext)}){
            withContext(Dispatchers.IO){file(r.pkg).delete()}
            return@withLock NotificationOutcome.REJECTED
        }
        val result=withBackgroundService(appContext){s->s.changeNotifications(r.pkg,r.uid,r.signature,r.updated,r.before,enable)}
        withContext(Dispatchers.IO){
            when(result){
                "VERIFIED"->save(r.copy(phase="VERIFIED"))
                "REJECTED","STALE","UNCHANGED"->file(r.pkg).delete()
                else->save(r.copy(phase="UNCERTAIN"))
            }
        }
        when(result){
            "VERIFIED"->NotificationOutcome.VERIFIED
            "REJECTED"->NotificationOutcome.REJECTED
            "STALE"->NotificationOutcome.STALE
            "UNCHANGED"->NotificationOutcome.UNCHANGED
            else->NotificationOutcome.UNCERTAIN
        }
    }
    suspend fun undo(app:AppEntry,expectedRecord:String?=null):String=notificationMutex.withLock{
        val r=withContext(Dispatchers.IO){load(app.packageName)} ?: return@withLock "No notification recovery record"
        if(expectedRecord!=null&&r.json().toString()!=expectedRecord)return@withLock "Recovery record changed; preview again"
        if(!r.matches(app))return@withLock "Installed identity changed; no automatic restore"
        val actual=current(app)
        if(actual==r.before){withContext(Dispatchers.IO){file(r.pkg).delete()};return@withLock "Original grant and flags already reported"}
        if(actual!=r.after)return@withLock "Permission flags or grant changed externally, or evidence unavailable. Use native settings; record retained."
        val result=withBackgroundService(appContext){s->s.changeNotifications(r.pkg,r.uid,r.signature,r.updated,r.after,r.before.startsWith("on|"))}
        if(result=="VERIFIED"){withContext(Dispatchers.IO){file(r.pkg).delete()};"Original grant and flags verified"}
        else{withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))};"Undo not verified; record retained"}
    }
    private fun bootCount():Int?=runCatching{
        android.provider.Settings.Global.getInt(appContext.contentResolver,android.provider.Settings.Global.BOOT_COUNT)
    }.getOrNull()?.takeIf{it>=0}
    data class Listing(val records:List<NotificationRecord>,val unreadable:Int)
    private fun listLocked():Listing{
        val files=if(dir.exists())dir.listFiles() ?: error("Recovery folder unavailable") else emptyArray()
        val names=files.mapNotNull{f->listOf(".json.bak",".json.new",".json").firstOrNull{f.name.endsWith(it)}?.let{f.name.removeSuffix(it)}}.distinct()
        check(names.size<=8192)
        var unreadable=0
        val records=names.mapNotNull{pkg->try{load(pkg).also{if(it==null)unreadable++}}catch(_:Exception){unreadable++;null}}
        return Listing(records,unreadable)
    }
    suspend fun listRecovery():Listing=notificationMutex.withLock{withContext(Dispatchers.IO){listLocked()}}
    suspend fun reconcileExpired():Int=notificationMutex.withLock{
        val listing=withContext(Dispatchers.IO){listLocked()}
        val boot=bootCount()
        var resolved=0
        val apps=withContext(Dispatchers.IO){inventory(appContext).associateBy{it.packageName}}
        for(r in listing.records){
            val deadline=r.expiresElapsed ?: continue
            if(boot==r.boot&&android.os.SystemClock.elapsedRealtime()<deadline)continue
            val app=apps[r.pkg]?.takeIf{r.matches(it)} ?: continue
            val actual=current(app)
            if(actual==r.before){withContext(Dispatchers.IO){file(r.pkg).delete()};resolved++;continue}
            if(actual!=r.after)continue
            val outcome=withBackgroundService(appContext){it.changeNotifications(r.pkg,r.uid,r.signature,r.updated,r.after,r.before.startsWith("on|"))}
            if(outcome=="VERIFIED"){withContext(Dispatchers.IO){file(r.pkg).delete()};resolved++}
            else withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))}
        }
        val outstanding=withContext(Dispatchers.IO){listLocked()}
        if(outstanding.unreadable==0&&outstanding.records.none{it.expiresElapsed!=null})withContext(Dispatchers.IO){NotificationRecoveryJob.cancel(appContext)}
        resolved
    }
    suspend fun forget(app:AppEntry)=notificationMutex.withLock{withContext(Dispatchers.IO){file(app.packageName).delete()}}
}
