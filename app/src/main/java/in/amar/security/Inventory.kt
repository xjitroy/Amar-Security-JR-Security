package `in`.amar.security
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings

data class AppEntry(val packageName: String, val label: String, val uid: Int, val system: Boolean, val enabled: Boolean, val targetSdk: Int, val version: String, val declared: List<String>, val granted: Set<String>, val installer: String?, val findings: String?)
@Suppress("DEPRECATION")
fun inventory(context: Context): List<AppEntry> {
    val pm=context.packageManager
    return pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).mapNotNull { p ->
        val a=p.applicationInfo ?: return@mapNotNull null
        val declared=p.requestedPermissions?.toList().orEmpty()
        val flags=p.requestedPermissionsFlags
        val granted=declared.filterIndexed { i,_ -> (flags?.getOrNull(i) ?: 0) and PackageManager.REQUESTED_PERMISSION_GRANTED != 0 }.toSet()
        AppEntry(p.packageName,runCatching { a.loadLabel(pm).toString() }.getOrDefault(p.packageName),a.uid,
            a.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0,
            a.enabled,a.targetSdkVersion,p.versionName.orEmpty(),declared,granted,
            runCatching { pm.getInstallSourceInfo(p.packageName).installingPackageName }.getOrNull(),
            NativeCore.findings(a.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,a.targetSdkVersion,declared))
    }.sortedBy { it.label.lowercase() }
}
fun openAppSettings(context: Context, app: AppEntry, notification: Boolean): Boolean = runCatching {
    val i=if(notification) Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE,app.packageName)
    else Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",app.packageName,null))
    context.startActivity(i); true
}.getOrDefault(false)
