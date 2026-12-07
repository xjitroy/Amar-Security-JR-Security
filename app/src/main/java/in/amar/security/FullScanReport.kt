package `in`.amar.security

import android.content.Context
import android.util.AtomicFile
import java.io.File
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

internal data class SavedScanFinding(val key:String,val label:String,val detail:String,val category:String,val weight:Double,
    val pkg:String?,val uid:Int,val signer:String?,val updated:Long){
    fun restore(apps:List<AppEntry>):SimpleFinding{
        val app=apps.firstOrNull{pkg!=null&&it.packageName==pkg&&it.uid==uid&&signer!=null&&it.signatureSha256==signer&&it.lastUpdated==updated}
        return SimpleFinding(key,label,if(pkg!=null&&app==null)detail+" · Historical finding; current installed identity not verified." else detail,app,category,weight)
    }
}
internal data class SavedFullScan(val time:Long,val score:Int?,val checked:Int,val findings:List<SavedScanFinding>,val limits:List<String>,val hashComplete:Int=0,val patternComplete:Int=0,val total:Int=0){
    fun result(apps:List<AppEntry>)=SimpleScanResult(score,checked,findings.map{it.restore(apps)},limits,hashComplete,patternComplete,total)
}
internal object FullScanReport{
    private const val MAX=2*1024*1024
    private val mutable=MutableStateFlow<SavedFullScan?>(null)
    val state=mutable.asStateFlow()
    private fun file(c:Context)=AtomicFile(File(c.noBackupFilesDir,"last-full-scan-v2.json"))
    @Synchronized fun load(c:Context){
        if(mutable.value!=null)return
        mutable.value=runCatching{
            val raw=file(c).openRead().use{input->
                val out=java.io.ByteArrayOutputStream();val buf=ByteArray(8192)
                while(true){val n=input.read(buf);if(n<0)break;check(out.size()+n<=MAX);out.write(buf,0,n)}
                out.toString("UTF-8")
            }
            val j=JSONObject(raw);check(j.getInt("version")==2)
            val rows=j.getJSONArray("findings");val limits=j.getJSONArray("limits")
            check(rows.length()<=250&&limits.length()<=64)
            SavedFullScan(j.getLong("time"),if(j.isNull("score"))null else j.getInt("score"),j.getInt("checked"),
                (0 until rows.length()).map{i->val r=rows.getJSONObject(i)
                    SavedScanFinding(r.getString("key"),r.getString("label"),r.getString("detail"),r.getString("category"),
                        r.optDouble("weight",0.0),r.optString("pkg").takeIf{it.isNotEmpty()},r.optInt("uid",-1),
                        r.optString("signer").takeIf{it.isNotEmpty()},r.optLong("updated",0L))},
                (0 until limits.length()).map{limits.getString(it)},j.optInt("hashComplete",0),j.optInt("patternComplete",0),j.optInt("total",0))
        }.getOrNull()
    }
    @Synchronized fun save(c:Context,r:SimpleScanResult,time:Long):Boolean=runCatching{
        val rows=r.findings.take(250).map{f->SavedScanFinding(f.key.take(512),f.label.take(160),f.detail.take(1600),f.category.take(100),
            f.weight.takeIf{it.isFinite()}?:0.0,f.app?.packageName,f.app?.uid?:-1,f.app?.signatureSha256,f.app?.lastUpdated?:0)}
        val limits=r.limits.take(64).map{it.take(1000)}
        val json=JSONObject().put("version",2).put("time",time).put("score",r.score?:JSONObject.NULL).put("checked",r.checked).put("hashComplete",r.hashComplete).put("patternComplete",r.patternComplete).put("total",r.total)
            .put("findings",JSONArray(rows.map{f->JSONObject().put("key",f.key).put("label",f.label).put("detail",f.detail)
                .put("category",f.category).put("weight",f.weight).put("pkg",f.pkg.orEmpty()).put("uid",f.uid)
                .put("signer",f.signer.orEmpty()).put("updated",f.updated)})).put("limits",JSONArray(limits))
        val bytes=json.toString().toByteArray(Charsets.UTF_8);check(bytes.size<=MAX)
        val f=file(c);val out=f.startWrite()
        try{out.write(bytes);f.finishWrite(out)}catch(e:Exception){f.failWrite(out);throw e}
        mutable.value=SavedFullScan(time,r.score,r.checked,rows,limits,r.hashComplete,r.patternComplete,r.total)
        true
    }.getOrDefault(false)
}
/** Prevent overlapping manual and scheduled full scans without blocking targeted work queues. */
internal object FullScanGate{
    private var owner:String?=null
    @Synchronized fun acquire(kind:String):Boolean{if(owner!=null)return false;owner=kind;return true}
    @Synchronized fun release(kind:String){if(owner==kind)owner=null}
}
