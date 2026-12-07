package `in`.amar.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Process
import android.os.UserManager

internal data class RetainedPackage(val pkg:String,val label:String,val uid:Int,val signature:String?,val updated:Long,val version:Long)
private val RESTORE_FLAGS=PackageManager.MATCH_UNINSTALLED_PACKAGES or PackageManager.GET_SIGNING_CERTIFICATES
@Suppress("DEPRECATION")
internal fun retainedPackages(c:Context):List<RetainedPackage>{
    check(Process.myUid()/100000==0)
    val pm=c.packageManager
    return pm.getInstalledPackages(RESTORE_FLAGS).mapNotNull{p->
        val a=p.applicationInfo ?: return@mapNotNull null
        if(a.flags and ApplicationInfo.FLAG_SYSTEM==0||a.flags and ApplicationInfo.FLAG_INSTALLED!=0)return@mapNotNull null
        RetainedPackage(p.packageName,runCatching{a.loadLabel(pm).toString()}.getOrDefault(p.packageName),a.uid,signingDigest(p),p.lastUpdateTime,p.longVersionCode)
    }.sortedBy{it.pkg}
}
@Suppress("DEPRECATION")
internal fun retainedIdentity(c:Context,pkg:String,uid:Int,sig:String,updated:Long,version:Long):Boolean?=runCatching{
    if(Process.myUid()/100000!=0||uid !in 10000..99999||updated<=0||sig.isBlank())return@runCatching null
    val pm=c.packageManager
    val p=pm.getPackageInfo(pkg,RESTORE_FLAGS)
    val a=p.applicationInfo ?: return@runCatching null
    if(a.uid!=uid||p.lastUpdateTime!=updated||p.longVersionCode!=version||signingDigest(p)!=sig||
        a.flags and ApplicationInfo.FLAG_SYSTEM==0||a.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP!=0||
        a.sourceDir?.let{it.startsWith("/system/app/")||it.startsWith("/product/app/")}!=true)return@runCatching null
    a.flags and ApplicationInfo.FLAG_INSTALLED!=0
}.getOrNull()

@Suppress("DEPRECATION")
internal fun canRestoreRetained(c:Context,pkg:String,uid:Int,sig:String,updated:Long,version:Long):Boolean=runCatching{
    if(retainedIdentity(c,pkg,uid,sig,updated,version)!=false)return@runCatching false
    val users=c.getSystemService(UserManager::class.java) ?: return@runCatching false
    if(users.hasUserRestriction(UserManager.DISALLOW_INSTALL_APPS))return@runCatching false
    val pm=c.packageManager
    val p=pm.getPackageInfo(pkg,RESTORE_FLAGS or PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or
        PackageManager.GET_PROVIDERS or PackageManager.GET_RECEIVERS or PackageManager.GET_SHARED_LIBRARY_FILES)
    val a=p.applicationInfo ?: return@runCatching false
    if(a.flags and (ApplicationInfo.FLAG_PERSISTENT or ApplicationInfo.FLAG_FACTORY_TEST)!=0||p.sharedUserId!=null||
        p.services.orEmpty().isNotEmpty()||p.providers.orEmpty().isNotEmpty()||p.receivers.orEmpty().isNotEmpty()||
        p.permissions.orEmpty().isNotEmpty()||a.sharedLibraryFiles.orEmpty().isNotEmpty()||
        pm.checkSignatures("android",pkg)!=PackageManager.SIGNATURE_NO_MATCH)return@runCatching false
    val roles=readProtectedRoles(c)
    if(!roles.complete||pkg in roles.protectedPackages)return@runCatching false
    if(pm.getInstalledPackages(RESTORE_FLAGS).any{it.packageName!=pkg&&it.applicationInfo?.uid==uid})return@runCatching false
    for(permission in p.requestedPermissions.orEmpty()){
        val m=pm.getPermissionInfo(permission,0)
        if(m.protection !in setOf(PermissionInfo.PROTECTION_NORMAL,PermissionInfo.PROTECTION_DANGEROUS)||m.protectionFlags!=0)return@runCatching false
    }
    retainedIdentity(c,pkg,uid,sig,updated,version)==false
}.getOrDefault(false)

/** Qualification only: a reviewed, unchanged non-privileged system package
 * that is installed in its default enabled state for the primary user. */
@Suppress("DEPRECATION")
internal fun canTrialRemove(c:Context,pkg:String,uid:Int,sig:String,updated:Long,version:Long):Boolean=runCatching{
    if(c.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE==0)return@runCatching false
    if(retainedIdentity(c,pkg,uid,sig,updated,version)!=true)return@runCatching false
    if(!reviewSystemApp(c,pkg,uid,sig,updated).candidate)return@runCatching false
    val users=c.getSystemService(UserManager::class.java) ?: return@runCatching false
    if(users.hasUserRestriction(UserManager.DISALLOW_UNINSTALL_APPS)||users.hasUserRestriction(UserManager.DISALLOW_INSTALL_APPS)||
        users.hasUserRestriction(UserManager.DISALLOW_APPS_CONTROL))return@runCatching false
    if(c.packageManager.getApplicationEnabledSetting(pkg)!=PackageManager.COMPONENT_ENABLED_STATE_DEFAULT)return@runCatching false
    retainedIdentity(c,pkg,uid,sig,updated,version)==true
}.getOrDefault(false)
