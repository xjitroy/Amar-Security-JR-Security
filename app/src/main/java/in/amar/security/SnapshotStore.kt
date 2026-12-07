package `in`.amar.security

import android.content.Context
import android.net.Uri
import android.util.AtomicFile
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

internal class SnapshotStore(context: Context) {
    private val appContext=context.applicationContext
    private val file=AtomicFile(File(appContext.noBackupFilesDir,"configuration-v1.json"))
    private val maxBytes=8*1024*1024
    fun capture(): String {
        val rows=JSONArray()
        val apps=inventory(appContext)
        check(apps.isNotEmpty()) { "Inventory unavailable" }
        for(a in apps) {
            rows.put(JSONObject().put("package",a.packageName).put("uid",a.uid)
                .put("signature",a.signatureSha256 ?: JSONObject.NULL)
                .put("enabled",a.enabled).put("system",a.system)
                .put("version",a.version).put("updated",a.lastUpdated)
                .put("declared",JSONArray(a.declared.distinct().sorted()))
                .put("granted",JSONArray(a.granted.sorted())))
        }
        return JSONObject().put("schema",1).put("captured",System.currentTimeMillis())
            .put("apps",rows).toString().also { check(NativeCore.validSnapshot(it)) { "Snapshot validation unavailable" } }
    }
    @Synchronized fun read(): String? {
        if(!file.baseFile.exists()&&!File(file.baseFile.path+".bak").exists()&&!File(file.baseFile.path+".new").exists()) return null
        val raw=file.openRead().use { input ->
            val out=java.io.ByteArrayOutputStream()
            val b=ByteArray(8192)
            while(true) {
                val n=input.read(b)
                if(n<0) break
                check(out.size()+n<=maxBytes) { "Snapshot too large" }
                out.write(b,0,n)
            }
            out.toString(Charsets.UTF_8.name())
        }
        check(NativeCore.validSnapshot(raw)) { "Snapshot invalid or native validation unavailable" }
        return raw
    }
    @Synchronized fun save(raw:String) {
        check(NativeCore.validSnapshot(raw))
        val bytes=raw.toByteArray(Charsets.UTF_8)
        check(bytes.size<=maxBytes)
        val stream=file.startWrite()
        try {
            stream.write(bytes)
            file.finishWrite(stream)
        } catch(e:Exception) {
            file.failWrite(stream)
            throw e
        }
    }
    @Synchronized fun delete() { file.delete() }
    fun export(uri:Uri) {
        val data=read() ?: error("No saved snapshot")
        check(uri.scheme=="content")
        val stream=appContext.contentResolver.openOutputStream(uri,"wt") ?: error("Destination unavailable")
        stream.use { it.write(data.toByteArray(Charsets.UTF_8)) }
    }
}
