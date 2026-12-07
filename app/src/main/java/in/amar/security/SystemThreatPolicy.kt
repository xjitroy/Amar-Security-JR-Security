package `in`.amar.security

import android.content.Context
import android.content.ComponentName
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

/** Distinguish OS-integrated roles from user-installed applications. Neither
 * system status nor a familiar label establishes absence of malware. */
internal object SystemThreatPolicy {
    const val SYSTEM_MATCH="System app threat evidence"
    const val ADMIN_REVIEW="Device admin review"
    private val googlePackages=setOf("com.google.android.gms","com.google.android.apps.adm")
    private const val FIND_RECEIVER="com.google.android.gms.mdm.receivers.MdmDeviceAdminReceiver"
    internal fun nativeCore(system:Boolean,updated:Boolean,platformSigned:Boolean,coreUid:Boolean)=
        system&&!updated&&(platformSigned||coreUid)
    internal fun knownGoogleRole(pkg:String,verifiedGoogleAnchor:Boolean,components:Set<String>):Boolean=
        verifiedGoogleAnchor&&pkg in googlePackages&&components.isNotEmpty()&&
            (pkg!="com.google.android.gms"||components.all{it==FIND_RECEIVER})
    fun core(c:Context,a:AppEntry):Boolean=runCatching{
        val pm=c.packageManager
        val p=pm.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
        val info=p.applicationInfo?:return false
        if(info.uid!=a.uid||p.lastUpdateTime!=a.lastUpdated||a.signatureSha256==null||signingDigest(p)!=a.signatureSha256)return false
        nativeCore(info.flags and ApplicationInfo.FLAG_SYSTEM!=0,info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP!=0,
            pm.checkSignatures("android",a.packageName)==PackageManager.SIGNATURE_MATCH,info.uid%100000<10000)
    }.getOrDefault(false)
    fun expectedAdmin(c:Context,a:AppEntry,components:List<ComponentName>):Boolean=runCatching{
        if(a.packageName !in googlePackages)return false
        val pm=c.packageManager
        val gms=pm.getApplicationInfo("com.google.android.gms",0)
        // Trust anchor is the OEM-preinstalled Play services package, not a name
        // or an arbitrary app with admin access. Non-GMS phones fail conservatively.
        val anchor=gms.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)!=0
        val same=pm.checkSignatures("com.google.android.gms",a.packageName)==PackageManager.SIGNATURE_MATCH
        val current=pm.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
        if(current.applicationInfo?.uid!=a.uid||current.lastUpdateTime!=a.lastUpdated||a.signatureSha256==null||signingDigest(current)!=a.signatureSha256)return false
        knownGoogleRole(a.packageName,anchor&&same,components.filter{it.packageName==a.packageName}.map{it.className}.toSet())
    }.getOrDefault(false)
    fun reviewGrants(grants:List<String>,expectedAdmin:Boolean):List<String> =
        if(expectedAdmin)grants.filterNot{it=="android.permission.ACCESS_BACKGROUND_LOCATION"} else grants
    fun malwareKey(key:String)=key.endsWith(":offline-ioc")||key.endsWith(":yara-ioc")
    fun malwareCategory(a:AppEntry)=if(a.system)SYSTEM_MATCH else "Security"
    fun canAcknowledge(f:SimpleFinding)=!(f.app?.system==true&&malwareKey(f.key))
}
