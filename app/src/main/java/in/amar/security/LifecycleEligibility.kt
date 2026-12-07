package `in`.amar.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Process
import android.accessibilityservice.AccessibilityServiceInfo
import android.view.accessibility.AccessibilityManager

internal data class LifecycleState(val enabledSetting:Int,val stopped:Boolean)
@Suppress("DEPRECATION")
internal fun lifecycleState(context:Context,pkg:String,uid:Int,signature:String?,updated:Long):LifecycleState?=runCatching{
    val pm=context.packageManager
    val p=pm.getPackageInfo(pkg,PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.MATCH_DISABLED_COMPONENTS)
    val a=p.applicationInfo ?: return@runCatching null
    val roles=readProtectedRoles(context)
    val accessibility=context.getSystemService(AccessibilityManager::class.java) ?: return@runCatching null
    val enabledAccessibility=accessibility.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        .map{it.resolveInfo.serviceInfo.packageName}
    if(!NativeCore.firewallEligible(
        a.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP or ApplicationInfo.FLAG_PERSISTENT)!=0,
        pkg in roles.protectedPackages || pkg in enabledAccessibility || a.uid%100000<10000,
        roles.complete,currentUser(a.uid)&&Process.myUid()/100000==0,singlePackageUid(pm,a.uid,pkg),
        signature!=null&&signingDigest(p)==signature&&uid==a.uid&&updated==p.lastUpdateTime))return@runCatching null
    val state=pm.getApplicationEnabledSetting(pkg)
    if(state !in setOf(0,1,3)||a.enabled!=(state!=3))return@runCatching null
    LifecycleState(state,a.flags and ApplicationInfo.FLAG_STOPPED!=0)
}.getOrNull()
