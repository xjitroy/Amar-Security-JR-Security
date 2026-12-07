package `in`.amar.security

import android.content.Context
import android.util.AtomicFile
import java.io.File
import org.json.JSONObject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

internal data class BackgroundRecord(
    val pkg:String,val uid:Int,val signature:String,val updated:Long,
    val before:String,val after:String,val phase:String,val created:Long
) {
    fun matches(app:AppEntry)=pkg==app.packageName && uid==app.uid &&
        signature==app.signatureSha256 && updated==app.lastUpdated
    fun json()=JSONObject().put("schema",1).put("package",pkg).put("uid",uid)
        .put("signature",signature).put("updated",updated).put("before",before)
        .put("after",after).put("phase",phase).put("created",created)
}

internal enum class BackgroundOutcome(val message:String){
    VERIFIED("AOSP AppOps mode changed and read back; undo record saved"),
    INVALID("No eligible mode change"),
    PROTECTED("Target is protected or not eligible"),
    RECOVERY_REQUIRED("Resolve the previous undo record first"),
    STALE("Mode changed since preview; read it again"),
    REJECTED("Rejected by target safety checks"),
    UNCHANGED("Original mode still reported"),
    UNCERTAIN("Outcome uncertain; original mode retained for recovery")
}

internal data class RecoveryListing(val records:List<BackgroundRecord>,val unreadable:Int)

private val transactionMutex=Mutex()
internal class BackgroundChangeStore(context:Context) {
    private val appContext=context.applicationContext
    private val dir=File(appContext.noBackupFilesDir,"background-undo")
    private fun file(pkg:String):AtomicFile {
        require(pkg.length in 1..255 && pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")))
        return AtomicFile(File(dir,pkg+".json"))
    }
    private fun load(pkg:String):BackgroundRecord? {
        val file=file(pkg)
        val raw=try{file.openRead().use{input->
            val buffer=ByteArray(8193)
            var n=0
            while(n<buffer.size){
                val count=input.read(buffer,n,buffer.size-n)
                if(count<0)break
                n+=count
            }
            check(n<=8192)
            String(buffer,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(file.baseFile.exists() || File(file.baseFile.path+".bak").exists() || File(file.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(raw)
        check(j.getInt("schema")==1)
        val record=BackgroundRecord(j.getString("package"),j.getInt("uid"),j.getString("signature"),
            j.getLong("updated"),j.getString("before"),j.getString("after"),j.getString("phase"),j.getLong("created"))
        check(record.pkg==pkg && record.uid in 10000..99999 && record.signature.length in 1..4096 &&
            record.before in setOf("allow","ignore") && record.after in setOf("allow","ignore") &&
            record.before!=record.after && record.phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        return record
    }
    private fun save(record:BackgroundRecord){
        check(dir.isDirectory || dir.mkdirs())
        val bytes=record.json().toString().toByteArray(Charsets.UTF_8)
        check(bytes.size<=8192)
        val f=file(record.pkg)
        val output=f.startWrite()
        try{output.write(bytes);f.finishWrite(output)}
        catch(e:Exception){f.failWrite(output);throw e}
    }
    suspend fun read(app:AppEntry):BackgroundRecord? = transactionMutex.withLock {
        withContext(Dispatchers.IO){load(app.packageName)}
    }
    suspend fun listRecovery():RecoveryListing=transactionMutex.withLock {
        withContext(Dispatchers.IO){
            val files=if(dir.exists())dir.listFiles() ?: error("Recovery directory unreadable") else emptyArray()
            val names=files.mapNotNull{file->
                val suffix=listOf(".json.bak",".json.new",".json").firstOrNull{file.name.endsWith(it)}
                suffix?.let{file.name.removeSuffix(it)}
            }.distinct().sorted()
            check(names.size<=8192)
            val records=mutableListOf<BackgroundRecord>()
            var unreadable=0
            for(pkg in names){
                try{val r=load(pkg);if(r==null)unreadable++ else records.add(r)}
                catch(_:Exception){unreadable++}
            }
            RecoveryListing(records.sortedByDescending{it.created},unreadable)
        }
    }
    @Suppress("DEPRECATION")
    private fun identityMatches(app:AppEntry):Boolean=runCatching{
        val p=appContext.packageManager.getPackageInfo(app.packageName,android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
        currentUser(app.uid)&&app.signatureSha256!=null&&p.applicationInfo?.uid==app.uid&&
            p.lastUpdateTime==app.lastUpdated&&signingDigest(p)==app.signatureSha256
    }.getOrDefault(false)
    suspend fun currentMode(app:AppEntry):String? {
        if(!withContext(Dispatchers.IO){identityMatches(app)})return null
        return withBackgroundService(appContext){service->
            service.readBackground(app.packageName)?.let(NativeCore::writableBackgroundMode)
        }
    }
    suspend fun change(app:AppEntry,expected:String,desired:String):BackgroundOutcome = transactionMutex.withLock {
        if(expected !in setOf("allow","ignore") || desired !in setOf("allow","ignore") || expected==desired)
            return@withLock BackgroundOutcome.INVALID
        val eligible=withContext(Dispatchers.IO){firewallEligible(appContext,app)}
        if(!eligible || app.signatureSha256==null)return@withLock BackgroundOutcome.PROTECTED
        if(withContext(Dispatchers.IO){load(app.packageName)}!=null)return@withLock BackgroundOutcome.RECOVERY_REQUIRED
        if(currentMode(app)!=expected)return@withLock BackgroundOutcome.STALE
        val record=BackgroundRecord(app.packageName,app.uid,app.signatureSha256,app.lastUpdated,expected,desired,"PENDING",System.currentTimeMillis())
        withContext(Dispatchers.IO){save(record)}
        val result=withBackgroundService(appContext){service->
            service.changeBackground(record.pkg,record.uid,record.signature,record.updated,record.before,record.after)
        }
        withContext(Dispatchers.IO){
            if(result=="VERIFIED")save(record.copy(phase="VERIFIED"))
            else if(result=="REJECTED" || result=="STALE" || result=="UNCHANGED")file(record.pkg).delete()
            else save(record.copy(phase="UNCERTAIN"))
        }
        when(result){
            "VERIFIED"->BackgroundOutcome.VERIFIED
            "REJECTED"->BackgroundOutcome.REJECTED
            "STALE"->BackgroundOutcome.STALE
            "UNCHANGED"->BackgroundOutcome.UNCHANGED
            else->BackgroundOutcome.UNCERTAIN
        }
    }
    suspend fun undo(app:AppEntry):String = transactionMutex.withLock {
        val r=withContext(Dispatchers.IO){load(app.packageName)} ?: return@withLock "No undo record"
        if(!r.matches(app))return@withLock "App identity changed; automatic undo refused"
        val current=currentMode(app)
        if(current==r.before){
            withContext(Dispatchers.IO){file(r.pkg).delete()}
            return@withLock "Original mode already reported; record resolved"
        }
        if(current!=r.after)return@withLock "Current mode unknown or changed externally; no overwrite"
        val result=withBackgroundService(appContext){service->
            service.changeBackground(r.pkg,r.uid,r.signature,r.updated,r.after,r.before)
        }
        if(result=="VERIFIED"){
            withContext(Dispatchers.IO){file(r.pkg).delete()}
            "Original AOSP mode restored and verified"
        }else{
            withContext(Dispatchers.IO){save(r.copy(phase="UNCERTAIN"))}
            "Undo not verified; record retained"
        }
    }
    suspend fun forget(app:AppEntry)=transactionMutex.withLock {
        withContext(Dispatchers.IO){file(app.packageName).delete()}
    }
}
