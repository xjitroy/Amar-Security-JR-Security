package `in`.amar.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.PowerManager
import android.os.Process

internal data class SystemReview(val candidate:Boolean,val reasons:List<String>)

/**
 * Deliberately narrow adapter for non-privileged, non-updated, standalone
 * preinstalled launchable apps. Unknown OEM dependencies remain a blocker.
 * Never used for notification/firewall/uninstall/force-stop permissions.
 */
@Suppress("DEPRECATION")
internal fun reviewSystemApp(context:Context,pkg:String,uid:Int,signature:String?,updated:Long):SystemReview {
    return try{
        val pm=context.packageManager
        val p=pm.getPackageInfo(pkg,PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or PackageManager.GET_SHARED_LIBRARY_FILES or PackageManager.MATCH_DISABLED_COMPONENTS)
        val a=p.applicationInfo ?: return SystemReview(false,listOf("Application evidence unavailable"))
        val blockers=mutableListOf<String>()
        if(a.flags and ApplicationInfo.FLAG_SYSTEM==0)blockers.add("Not a preinstalled system package")
        if(a.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP!=0)blockers.add("Updated system package: original partition/dependency evidence unavailable")
        if(a.flags and (ApplicationInfo.FLAG_PERSISTENT or ApplicationInfo.FLAG_FACTORY_TEST)!=0)blockers.add("Persistent or factory component")
        if(!a.enabled)blockers.add("Disabled package")
        if(a.sourceDir?.let{it.startsWith("/product/app/")||it.startsWith("/system/app/")}!=true)
            blockers.add("Not on an approved non-privileged preinstall path")
        if(Process.myUid()/100000!=0||!currentUser(a.uid)||a.uid%100000<10000)blockers.add("Non-primary user or core UID")
        if(uid!=a.uid||updated!=p.lastUpdateTime||signature==null||signingDigest(p)!=signature)
            blockers.add("Installed identity changed or unknown")
        if(p.sharedUserId!=null||!singlePackageUid(pm,a.uid,pkg))blockers.add("Shared UID or scope unverified")
        if(pm.checkSignatures("android",pkg)!=PackageManager.SIGNATURE_NO_MATCH)
            blockers.add("Platform signature matches or comparison unavailable")
        val roles=readProtectedRoles(context)
        if(!roles.complete||pkg in roles.protectedPackages)blockers.add("Protected role or role discovery incomplete")
        val power=context.getSystemService(PowerManager::class.java)
        if(power?.isIgnoringBatteryOptimizations(pkg)!=false)blockers.add("Fixed/user power exemption or exemption evidence unavailable")
        if(pm.getLaunchIntentForPackage(pkg)==null)blockers.add("No visible launch activity")
        if(p.services.orEmpty().isNotEmpty()||p.providers.orEmpty().isNotEmpty()||p.receivers.orEmpty().isNotEmpty())
            blockers.add("Declared service, provider or receiver: dependency review required")
        if(p.permissions.orEmpty().isNotEmpty()||a.sharedLibraryFiles.orEmpty().isNotEmpty())
            blockers.add("Declared permissions or shared libraries: dependency review required")
        if(pm.getSharedLibraries(0).any{it.declaringPackage.packageName==pkg||it.dependentPackages.any{d->d.packageName==pkg}})
            blockers.add("Shared-library dependency detected")
        for(permission in p.requestedPermissions.orEmpty()){
            val metadata=runCatching{pm.getPermissionInfo(permission,0)}.getOrNull()
            if(metadata==null||metadata.protection !in setOf(PermissionInfo.PROTECTION_NORMAL,PermissionInfo.PROTECTION_DANGEROUS)||
                metadata.protectionFlags!=0){
                blockers.add("Privileged, restricted or unknown permission: $permission")
                break
            }
        }
        // A visible shared OEM signer can indicate a broader dependency family.
        val peers=pm.getInstalledPackages(PackageManager.GET_SIGNING_CERTIFICATES)
        if(peers.none{it.packageName==pkg})blockers.add("Incomplete package inventory")
        for(peer in peers){
            if(peer.packageName==pkg)continue
            val pa=peer.applicationInfo ?: continue
            if(pa.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)==0)continue
            val other=signingDigest(peer)
            if(other==null){blockers.add("System peer signing evidence incomplete");break}
            if(other==signature){blockers.add("System signing peer detected");break}
        }
        SystemReview(blockers.isEmpty(),blockers.ifEmpty{listOf("Standalone preinstall checks passed; OEM/runtime dependency coverage still requires device qualification")})
    }catch(_:Exception){SystemReview(false,listOf("System dependency evidence unavailable"))}
}

/** An approval is only an intent to include this identity in a future review.
 * Does not itself enable privileged writes or certify OEM compatibility. */
internal class SystemReviewStore(context:Context){
    private val prefs=context.applicationContext.getSharedPreferences("system-review",Context.MODE_PRIVATE)
    private fun identity(app:AppEntry):String?=app.signatureSha256?.let{"${app.uid}:${app.lastUpdated}:$it"}
    fun approved(app:AppEntry):Boolean=app.system&&identity(app)?.let{prefs.getString(app.packageName,null)==it}==true
    fun set(app:AppEntry,enabled:Boolean):Boolean{
        val id=identity(app)
        if(enabled&&(!app.system||id==null))return false
        return if(enabled)prefs.edit().putString(app.packageName,id).commit()
        else prefs.edit().remove(app.packageName).commit()
    }
}
