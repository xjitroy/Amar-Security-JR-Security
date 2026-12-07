package `in`.amar.security

/** Community-reported navigation candidates, NOT an OEM read/write API.
 * Never launch an unresolved, disabled, non-system or permission-denied activity.
 */
internal data class AutostartRoute(val pkg:String,val activity:String)
internal fun autostartRoutes(manufacturer:String,brand:String):List<AutostartRoute>{
    val names=setOf(manufacturer.trim().lowercase(java.util.Locale.ROOT),brand.trim().lowercase(java.util.Locale.ROOT))
    return when {
        names.any{it in setOf("vivo","iqoo")} -> listOf(
            AutostartRoute("com.vivo.permissionmanager","com.vivo.permissionmanager.activity.BgStartUpManagerActivity"),
            AutostartRoute("com.iqoo.secure","com.iqoo.secure.ui.phoneoptimize.BgStartUpManager"))
        names.any{it in setOf("xiaomi","redmi","poco")} -> listOf(
            AutostartRoute("com.miui.securitycenter","com.miui.permcenter.autostart.AutoStartManagementActivity"))
        names.any{it in setOf("oppo","realme","oneplus")} -> listOf(
            AutostartRoute("com.coloros.safecenter","com.coloros.safecenter.startupapp.StartupAppListActivity"),
            AutostartRoute("com.coloros.safecenter","com.coloros.safecenter.permission.startup.StartupAppListActivity"),
            AutostartRoute("com.oppo.safe","com.oppo.safe.permission.startup.StartupAppListActivity"))
        else -> emptyList()
    }
}

/** Advisory only. Never deny a native-settings review based on importance.
 * Known packages/roles are indicators; actual dependency on autostart is unknown.
 */
internal fun autostartWarning(pkg:String,protection:String?,system:Boolean,roles:Set<String> = emptySet()):Boolean =
    system || pkg in roles || protection?.startsWith("Protected",ignoreCase=true)==true ||
        pkg in setOf("com.whatsapp","com.whatsapp.w4b","org.telegram.messenger",
            "org.thoughtcrime.securesms","com.facebook.orca","com.google.android.apps.messaging",
            "com.android.mms","com.microsoft.teams","jp.naver.line.android","com.tencent.mm",
            "com.viber.voip","com.google.android.gm","com.microsoft.office.outlook")
