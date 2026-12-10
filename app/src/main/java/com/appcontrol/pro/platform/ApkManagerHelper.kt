package com.appcontrol.pro.platform

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import com.appcontrol.pro.jni.NativeBridge
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

data class ApkSplitMetadata(
    val path: String,
    val sizeBytes: Long,
    val sha256: String,
    val hasManifest: Boolean,
    val dangerousEntries: List<String>,
)

/**
 * Base + split APK enumeration, native Rust SHA-256 + archive safety verification,
 * and SAF bundle export (F097, T11).
 */
class ApkManagerHelper(private val context: Context) {

    fun collectApkPaths(packageName: String): List<String> {
        val pm = context.packageManager
        val ai = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packageName, 0)
        }
        val paths = mutableListOf(ai.sourceDir)
        ai.splitSourceDirs?.forEach { paths.add(it) }
        return paths
    }

    fun inspectAppApks(packageName: String): List<ApkSplitMetadata> {
        val paths = collectApkPaths(packageName)
        val raw = NativeBridge.nativeInspectApkFiles(JSONArray(paths).toString())
        val env = JSONObject(raw)
        if (!env.optBoolean("ok", false)) return emptyList()
        val arr = env.getJSONArray("data")
        return List(arr.length()) { i ->
            val o = arr.getJSONObject(i)
            val dArr = o.optJSONArray("dangerous_archive_entries") ?: JSONArray()
            ApkSplitMetadata(
                path = o.getString("path"),
                sizeBytes = o.getLong("size_bytes"),
                sha256 = o.getString("sha256"),
                hasManifest = o.getBoolean("has_manifest"),
                dangerousEntries = List(dArr.length()) { dArr.getString(it) },
            )
        }
    }

    fun exportApkBundleToSaf(packageName: String, destUri: Uri): Result<Int> = runCatching {
        val paths = collectApkPaths(packageName)
        context.contentResolver.openOutputStream(destUri)?.use { out ->
            ZipOutputStream(out).use { zos ->
                paths.forEachIndexed { idx, p ->
                    val f = File(p)
                    val entryName = if (idx == 0) "base.apk" else "split_${idx}_${f.name}"
                    zos.putNextEntry(ZipEntry(entryName))
                    FileInputStream(f).use { it.copyTo(zos) }
                    zos.closeEntry()
                }
            }
        } ?: error("Cannot open destination SAF URI")
        paths.size
    }
}
