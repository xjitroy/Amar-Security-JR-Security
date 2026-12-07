package `in`.amar.security

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Process

/** Narrow data-policy exception only. Never used to authorize uninstall,
 * permission mutation, lifecycle commands or battery writes. */
internal object ThreatDataEligibility{
    internal fun systemCandidate(system:Boolean,core:Boolean,persistent:Boolean,unique:Boolean,
        current:Boolean,rolesComplete:Boolean,protectedRole:Boolean,launcher:Boolean,identity:Boolean):Boolean =
        system&&!core&&!persistent&&unique&&current&&rolesComplete&&!protectedRole&&launcher&&identity

    fun allowed(c:Context,pkg:String,uid:Int,sig:String?,updated:Long):Boolean=runCatching{
        if(firewallEligible(c,pkg,uid,sig,updated))return true
        val pm=c.packageManager
        val p=pm.getPackageInfo(pkg,PackageManager.GET_SIGNING_CERTIFICATES)
        val a=p.applicationInfo?:return false
        val system=a.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)!=0
        val core=a.uid%100000<10000||pm.checkSignatures("android",pkg)==PackageManager.SIGNATURE_MATCH
        val persistent=a.flags and ApplicationInfo.FLAG_PERSISTENT!=0
        val roles=readProtectedRoles(c)
        val launcher=pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(pkg),0)
            .any{it.activityInfo.packageName==pkg}
        val manager=c.getSystemService(android.view.accessibility.AccessibilityManager::class.java)?:return false
        val accessibility=manager.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .any{it.resolveInfo.serviceInfo.packageName==pkg}
        val admins=c.getSystemService(android.app.admin.DevicePolicyManager::class.java)?:return false
        val managed=admins.activeAdmins.orEmpty().any{it.packageName==pkg}||admins.isDeviceOwnerApp(pkg)||admins.isProfileOwnerApp(pkg)
        systemCandidate(system,core,persistent,singlePackageUid(pm,uid,pkg),
            currentUser(uid)&&uid in 10000..99999&&(Process.myUid()==2000||Process.myUid()/100000==0),
            roles.complete,pkg in roles.protectedPackages||accessibility||managed,launcher,
            a.enabled&&sig!=null&&a.uid==uid&&p.lastUpdateTime==updated&&signingDigest(p)==sig)
    }.getOrDefault(false)
    fun allowed(c:Context,a:AppEntry)=allowed(c,a.packageName,a.uid,a.signatureSha256,a.lastUpdated)
    fun relevant(f:SimpleFinding)=SystemThreatPolicy.malwareKey(f.key)||f.key.endsWith(":privacy")||
        f.key.endsWith(":device-admin")||f.key.startsWith("network:indicator:")
}
