package `in`.amar.security

import android.content.Context
import android.util.AtomicFile
import java.io.File
import java.net.URL
import java.security.MessageDigest
import java.time.Instant
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

internal data class IocSource(val id:String,val repo:String,val base:String,val baseDate:String,val licensePath:String,val licenseBlob:String,val paths:List<String>)
private val sources=listOf(
    IocSource("eset","eset/malware-ioc","1889c1d8eecdf4cf2b4e936a380d5d8ceceda281","2026-12-01T15:16:59Z","LICENSE","c37ba14fb7cc54dd842fabdfcf27fca5ea5125aa",listOf("aridspy","callphantom","evilvideo","gravityrat","gref","kamran","ngate").map{"$it/samples.sha256"}),
    IocSource("amnesty","AmnestyTech/investigations","3d8f248a0d015f183724ae7d096a5c46a8bb5fc7","2024-12-16T11:26:46Z","README.md","49f90ea52eb57c752c5b0e205b9f2dc8af4d4e8d",listOf("2024-12-16_serbia_novispy/sha256.txt")),
    IocSource("echap","AssoEchap/stalkerware-indicators","426156175adc84af7fbdd41486c046f9ecb40436","2026-10-20T19:19:33Z","README.md","8fcd299326d475830f7862cc07fd4728fbe3971a",listOf("samples.csv"))
)
private const val CAP=2*1024*1024
private val sha256=Regex("[a-f0-9]{64}")
private val revision=Regex("[a-f0-9]{40}")
internal fun parseIocHashes(raw:String,csv:Boolean=false):Set<String>{
    val lines=raw.lineSequence().filter{it.isNotBlank()}.iterator()
    if(csv)require(lines.hasNext()&&lines.next().trimEnd('\r')=="SHA256,Package Name,Certificate,Version,App")
    val out=HashSet<String>()
    var n=0
    while(lines.hasNext()){
        require(++n<=20000)
        val line=lines.next()
        val h=(if(csv)line.substringBefore(',') else line).trim().lowercase(java.util.Locale.ROOT)
        require(sha256.matches(h));out.add(h)
    }
    require(out.isNotEmpty())
    return out
}
private fun hex(bytes:ByteArray)=bytes.joinToString(""){"%02x".format(it.toInt() and 255)}
private fun digest(raw:ByteArray)=hex(MessageDigest.getInstance("SHA-256").digest(raw))
private fun gitBlob(raw:ByteArray):String{
    val md=MessageDigest.getInstance("SHA-1")
    md.update(("blob "+raw.size+"\u0000").toByteArray(Charsets.UTF_8))
    return hex(md.digest(raw))
}
private data class SourceData(val rev:String,val date:Long,val values:Set<String>)
internal data class IocSnapshot(val version:String,val hashes:Map<String,Int>)
internal data class IocUpdateStatus(val running:Boolean=false,val checked:Long=0,val updated:Int=0,val unavailable:Int=0,val version:String="",val count:Int=0,val dailyRegistered:Boolean?=null)
internal object OfflineIocDatabase{
    private val network=Mutex()
    private val fileLock=Any()
    private val mutable=MutableStateFlow(IocUpdateStatus())
    private fun prefs(c:Context)=c.getSharedPreferences("offline-ioc-status-v1",Context.MODE_PRIVATE)
    fun recordSchedule(c:Context,registered:Boolean){
        synchronized(fileLock){mutable.value=mutable.value.copy(dailyRegistered=registered);prefs(c).edit().putBoolean("scheduled",registered).apply()}
    }
    val status=mutable.asStateFlow()
    private fun store(c:Context,s:IocSource):AtomicFile{
        val dir=File(c.filesDir,"offline-ioc-v1")
        check(dir.isDirectory||dir.mkdirs())
        return AtomicFile(File(dir,s.id+".txt"))
    }
    private fun bundled(c:Context,s:IocSource)=SourceData(s.base,Instant.parse(s.baseDate).toEpochMilli(),c.assets.open("offline-ioc/${s.id}.sha256").bufferedReader().use{parseIocHashes(it.readText())})
    private fun read(c:Context,s:IocSource):SourceData=synchronized(fileLock){
        val baseline=bundled(c,s)
        try{
            val file=store(c,s)
            val raw=file.openRead().use{input->
                val out=java.io.ByteArrayOutputStream()
                val b=ByteArray(8192)
                while(true){
                    val n=input.read(b);if(n<0)break
                    require(out.size()+n<=CAP);out.write(b,0,n)
                }
                out.toByteArray()
            }
            require(raw.size<=CAP)
            val lines=raw.toString(Charsets.UTF_8).split('\n',limit=4)
            require(lines.size==4&&revision.matches(lines[0]))
            val date=lines[1].toLong()
            require(date>=baseline.date&&date<=System.currentTimeMillis()+300000L)
            require(digest(lines[3].toByteArray(Charsets.UTF_8))==lines[2])
            val hashes=parseIocHashes(lines[3])
            require(hashes.size>=baseline.values.size/2)
            SourceData(lines[0],date,hashes)
        }catch(_:Exception){baseline}
    }
    fun snapshot(c:Context):IocSnapshot=synchronized(fileLock){
        val all=sources.map{read(c,it)}
        val hashes=HashMap<String,Int>()
        for((i,data) in all.withIndex())for(h in data.values)hashes[h]=(hashes[h]?:0) or (1 shl i)
        IocSnapshot(all.joinToString(":"){it.rev},hashes)
    }
    private suspend fun fetch(url:String,limit:Int=CAP):ByteArray{
        require(url.startsWith("https://api.github.com/repos/")||url.startsWith("https://raw.githubusercontent.com/"))
        val conn=URL(url).openConnection() as HttpsURLConnection
        try{
            conn.instanceFollowRedirects=false
            conn.connectTimeout=7000;conn.readTimeout=10000
            conn.requestMethod="GET"
            conn.setRequestProperty("Accept-Encoding","identity")
            conn.setRequestProperty("User-Agent","AmarSecurity-Database/1")
            check(conn.responseCode==200)
            val out=java.io.ByteArrayOutputStream()
            conn.inputStream.use{input->
                val b=ByteArray(8192)
                while(true){
                    kotlin.coroutines.coroutineContext.ensureActive()
                    val n=input.read(b);if(n<0)break
                    check(out.size()+n<=limit);out.write(b,0,n)
                }
            }
            return out.toByteArray()
        }finally{conn.disconnect()}
    }
    private fun save(c:Context,s:IocSource,next:SourceData)=synchronized(fileLock){
        val body=next.values.sorted().joinToString("\n",postfix="\n")
        val bytes=("${next.rev}\n${next.date}\n${digest(body.toByteArray(Charsets.UTF_8))}\n"+body).toByteArray(Charsets.UTF_8)
        require(bytes.size<=CAP)
        val f=store(c,s);val stream=f.startWrite()
        try{stream.write(bytes);f.finishWrite(stream)}catch(e:Exception){f.failWrite(stream);throw e}
    }
    private suspend fun updateSource(c:Context,s:IocSource):Boolean{
        val current=read(c,s)
        val metadata=JSONObject(fetch("https://api.github.com/repos/${s.repo}/commits/master",262144).toString(Charsets.UTF_8))
        val rev=metadata.getString("sha");require(revision.matches(rev))
        if(rev==current.rev)return false
        val date=Instant.parse(metadata.getJSONObject("commit").getJSONObject("committer").getString("date")).toEpochMilli()
        require(date>current.date&&date<=System.currentTimeMillis()+300000L)
        // Refuse history rewrites and rollback. Verify data against the same commit's tree.
        val comparison=JSONObject(fetch("https://api.github.com/repos/${s.repo}/compare/${current.rev}...$rev",CAP).toString(Charsets.UTF_8))
        require(comparison.getString("status")=="ahead")
        require(comparison.getJSONObject("merge_base_commit").getString("sha")==current.rev)
        val treeId=metadata.getJSONObject("commit").getJSONObject("tree").getString("sha")
        require(revision.matches(treeId))
        val listing=JSONObject(fetch("https://api.github.com/repos/${s.repo}/git/trees/$treeId?recursive=1",4*CAP).toString(Charsets.UTF_8))
        require(!listing.optBoolean("truncated",true)&&listing.getString("sha")==treeId)
        val entries=listing.getJSONArray("tree")
        val needed=(s.paths+s.licensePath).toSet()
        val expected=HashMap<String,String>()
        for(i in 0 until entries.length()){
            val entry=entries.getJSONObject(i)
            val path=entry.getString("path")
            if(path in needed){
                require(entry.getString("type")=="blob"&&entry.getString("mode")=="100644")
                val blob=entry.getString("sha");require(revision.matches(blob))
                expected[path]=blob
            }
        }
        require(expected.keys==needed)
        val prefix="https://raw.githubusercontent.com/${s.repo}/$rev/"
        // Freeze the reviewed licensing text. Any change needs manual review before updates resume.
        require(gitBlob(fetch(prefix+s.licensePath,131072))==s.licenseBlob)
        val merged=HashSet<String>()
        for(path in s.paths){
            val raw=fetch(prefix+path)
            require(gitBlob(raw)==expected[path])
            merged.addAll(parseIocHashes(raw.toString(Charsets.UTF_8),s.id=="echap"))
        }
        require(merged.size in maxOf(1,current.values.size/2)..20000)
        save(c,s,SourceData(rev,date,merged))
        return true
    }
    /** Only public research revisions and datasets requested. No APK hash or inventory sent. */
    suspend fun refresh(c:Context):Boolean=withContext(Dispatchers.IO){
        network.withLock{
            val before=snapshot(c)
            synchronized(fileLock){
                val p=prefs(c)
                val last=p.getLong("checked",0).takeIf{it in 1..System.currentTimeMillis()}?:0L
                mutable.value=mutable.value.copy(running=true,checked=last,updated=p.getInt("updated",0),unavailable=p.getInt("unavailable",0),version=before.version,count=before.hashes.size)
            }
            var updated=0;var failed=0
            try{
                // Independent requests; one failed source does not discard other successful sources.
                val outcomes=supervisorScope{
                    sources.map{s->async{
                        try{withTimeoutOrNull(35000){updateSource(c,s)}}
                        catch(e:CancellationException){throw e}catch(_:Exception){null}
                    }}.awaitAll()
                }
                updated=outcomes.count{it==true};failed=outcomes.count{it==null}
                val after=snapshot(c)
                synchronized(fileLock){
                    val checked=System.currentTimeMillis()
                    prefs(c).edit().putLong("checked",checked).putInt("updated",updated).putInt("unavailable",failed).apply()
                    mutable.value=mutable.value.copy(running=false,checked=checked,updated=updated,unavailable=failed,version=after.version,count=after.hashes.size)
                }
                updated>0
            }finally{if(mutable.value.running)mutable.value=mutable.value.copy(running=false)}
        }
    }
}
