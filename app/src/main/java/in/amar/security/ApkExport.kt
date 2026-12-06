package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Process
import java.io.File
import java.security.MessageDigest
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONArray
import org.json.JSONObject

internal data class ExportResult(val files:Int,val bytes:Long)

@Suppress("DEPRECATION")
internal suspend fun exportInstalledApks(context:Context, target:AppEntry, destination:Uri):ExportResult {
    require(destination.scheme=="content")
    require(currentUser(target.uid) && target.signatureSha256!=null)
    val pm=context.packageManager
    fun info()=pm.getPackageInfo(target.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
    fun checkIdentity(p:android.content.pm.PackageInfo) {
        check(p.packageName==target.packageName && p.applicationInfo?.uid==target.uid &&
            signingDigest(p)==target.signatureSha256 && p.lastUpdateTime==target.lastUpdated)
    }
    val start=info()
    checkIdentity(start)
    val app=start.applicationInfo ?: error("Package unavailable")
    val source=(listOf(app.sourceDir)+app.splitSourceDirs.orEmpty()).map(::File)
    check(source.isNotEmpty() && source.size<=1024 && source.distinctBy { it.absolutePath }.size==source.size)
    check(source.all { it.isFile && it.canRead() && it.length()>0 && it.extension.equals("apk",true) })
    val names=source.mapIndexed { i,f ->
        if(i==0) "base.apk" else {
            check(f.name.matches(Regex("[A-Za-z0-9_.-]{1,200}")))
            "split_${i}_${f.name}"
        }
    }
    val sizes=source.map { it.length() }
    val entries=JSONArray()
    var total=0L
    val output=context.contentResolver.openOutputStream(destination,"wt") ?: error("Export destination unavailable")
    ZipOutputStream(output.buffered(64*1024)).use { zip ->
        zip.setLevel(Deflater.NO_COMPRESSION)
        for(i in source.indices) {
            currentCoroutineContext().ensureActive()
            zip.putNextEntry(ZipEntry(names[i]))
            val digest=MessageDigest.getInstance("SHA-256")
            var written=0L
            source[i].inputStream().buffered(64*1024).use { input ->
                val buffer=ByteArray(64*1024)
                while(true) {
                    currentCoroutineContext().ensureActive()
                    val n=input.read(buffer)
                    if(n<0) break
                    written=Math.addExact(written,n.toLong())
                    check(written<=sizes[i]) { "APK changed during export" }
                    digest.update(buffer,0,n)
                    zip.write(buffer,0,n)
                }
            }
            check(written==sizes[i]) { "APK changed during export" }
            zip.closeEntry()
            total=Math.addExact(total,written)
            entries.put(JSONObject().put("name",names[i]).put("size",written)
                .put("sha256",digest.digest().joinToString(""){"%02x".format(it.toInt() and 255)}))
        }
        checkIdentity(info())
        val manifest=JSONObject().put("schema",1).put("package",target.packageName)
            .put("version",target.version).put("signature",target.signatureSha256)
            .put("entries",entries).put("note","Installed APK files only; no private data or install guarantee.")
        zip.putNextEntry(ZipEntry("manifest.json"))
        zip.write(manifest.toString().toByteArray(Charsets.UTF_8))
        zip.closeEntry()
    }
    return ExportResult(source.size,total)
}
