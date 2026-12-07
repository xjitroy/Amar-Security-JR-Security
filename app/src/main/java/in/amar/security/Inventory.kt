package `in`.amar.security
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings

data class AppEntry(val packageName: String, val label: String, val uid: Int, val system: Boolean, val enabled: Boolean, val targetSdk: Int, val version: String, val declared: List<String>, val granted: Set<String>, val installer: String?, val findings: String?, val signatureSha256: String?, val uniqueUid: Boolean, val protectionStatus: String?, val firstInstalled: Long, val lastUpdated: Long, val launcherDeclared:Boolean?=null)
@Suppress("DEPRECATION")
fun inventory(context: Context, checkCanceled:()->Unit = {}): List<AppEntry> = inventoryInternal(context,null,checkCanceled)
internal fun inventorySelected(context:Context,packages:Set<String>,checkCanceled:()->Unit={}):List<AppEntry> = inventoryInternal(context,packages,checkCanceled)
@Suppress("DEPRECATION")
private fun inventoryInternal(context:Context,selected:Set<String>?,checkCanceled:()->Unit):List<AppEntry>{
    checkCanceled()
    val pm=context.packageManager
    val roles=readProtectedRoles(context)
    val launcherPackages=runCatching{pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),PackageManager.MATCH_DISABLED_COMPONENTS).map{it.activityInfo.packageName}.toSet()}.getOrNull()
    val flags=PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
    val packages=if(selected==null)pm.getInstalledPackages(flags) else selected.take(16).mapNotNull{pkg->runCatching{pm.getPackageInfo(pkg,flags)}.getOrNull()}
    val uidPackages=mutableMapOf<Int,Set<String>?>()
    checkCanceled()
    return packages.mapNotNull { p ->
        checkCanceled()
        val a=p.applicationInfo ?: return@mapNotNull null
        val declared=p.requestedPermissions?.toList().orEmpty()
        val flags=p.requestedPermissionsFlags
        val granted=declared.filterIndexed { i,_ -> (flags?.getOrNull(i) ?: 0) and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }.toSet()
        val system=a.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val signing=signingDigest(p)
        val visibleUidPackages=if(uidPackages.containsKey(a.uid))uidPackages[a.uid] else
            runCatching{pm.getPackagesForUid(a.uid)?.toSet()}.getOrNull().also{uidPackages[a.uid]=it}
        val uniqueUid=visibleUidPackages==setOf(p.packageName)
        // Full dependency/role discovery is not yet verified; do not classify unknown apps as safe.
        val protection=NativeCore.protection(system,p.packageName in roles.protectedPackages,a.uid % 100000 < 10000,currentUser(a.uid),uniqueUid,signing!=null,false)
        AppEntry(p.packageName,runCatching { a.loadLabel(pm).toString() }.getOrDefault(p.packageName),a.uid,
            system,
            a.enabled,a.targetSdkVersion,p.versionName.orEmpty(),declared,granted,
            runCatching { pm.getInstallSourceInfo(p.packageName).installingPackageName }.getOrNull(),
            NativeCore.findings(a.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,a.targetSdkVersion,declared),signing,uniqueUid,protection,p.firstInstallTime,p.lastUpdateTime,launcherPackages?.contains(p.packageName))
    }.also{checkCanceled()}.sortedBy { it.label.lowercase() }
}
fun openAppSettings(context: Context, app: AppEntry, notification: Boolean): Boolean = runCatching {
    val i=if(notification) Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE,app.packageName)
    else Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",app.packageName,null))
    context.startActivity(i); true
}.getOrDefault(false)
