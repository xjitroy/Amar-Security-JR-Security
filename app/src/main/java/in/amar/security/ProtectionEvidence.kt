package `in`.amar.security

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Process
import android.os.UserHandle
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import java.security.MessageDigest

internal data class RoleEvidence(val protectedPackages: Set<String>, val complete: Boolean)

/** Conservative read-only evidence. System app review and privileged writes are not enabled here. */
internal fun readProtectedRoles(context: Context): RoleEvidence {
    val result=mutableSetOf(context.packageName, "moe.shizuku.privileged.api",
        "com.google.android.gms", "com.android.systemui", "android",
        "com.whatsapp", "com.whatsapp.w4b", "org.thoughtcrime.securesms", "com.google.android.apps.messaging")
    var complete=true
    fun read(block: () -> Unit) {
        runCatching(block).onFailure { complete=false }
    }
    read {
        val intent=Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val home=context.packageManager.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
            ?.activityInfo?.packageName
        if(home==null) complete=false else result.add(home)
    }
    read {
        val dialer=context.getSystemService(TelecomManager::class.java)?.defaultDialerPackage
        if(dialer!=null) result.add(dialer)
    }
    read { Telephony.Sms.getDefaultSmsPackage(context)?.let { result.add(it) } }
    read {
        val ime=Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)
        if(ime.isNullOrBlank() || !ime.contains('/')) complete=false
        else result.add(ime.substringBefore('/'))
    }
    read {
        context.getSystemService(DevicePolicyManager::class.java)?.activeAdmins
            ?.forEach { result.add(it.packageName) }
    }
    read {
        for(key in listOf("enabled_notification_listeners","enabled_accessibility_services")) {
            Settings.Secure.getString(context.contentResolver,key)?.split(':')
                ?.filter { it.isNotBlank() }?.forEach { flattened ->
                    val component=android.content.ComponentName.unflattenFromString(flattened)
                    if(component==null)complete=false else result.add(component.packageName)
                }
        }
    }
    read {
        Settings.Secure.getString(context.contentResolver,"always_on_vpn_app")
            ?.takeIf { it.isNotBlank() }?.let { result.add(it) }
    }
    read {
        // Conservatively protect all installed VPN-service packages, not only the always-on one.
        context.packageManager.queryIntentServices(Intent("android.net.VpnService"),
            PackageManager.MATCH_DISABLED_COMPONENTS).forEach { info ->
            if(info.serviceInfo.permission=="android.permission.BIND_VPN_SERVICE")
                result.add(info.serviceInfo.packageName)
        }
    }
    read {
        val pm=context.packageManager
        val intents=listOf(
            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),
            Intent(Intent.ACTION_DIAL,android.net.Uri.parse("tel:112")),
            Intent(Intent.ACTION_VIEW).setDataAndType(android.net.Uri.parse("content://in.amar.security/review.apk"),"application/vnd.android.package-archive"),
            Intent("android.intent.action.MANAGE_PERMISSIONS"),
            Intent("android.intent.action.MANAGE_APP_PERMISSIONS")
        )
        for(intent in intents)pm.queryIntentActivities(intent,PackageManager.MATCH_DISABLED_COMPONENTS)
            .forEach{result.add(it.activityInfo.packageName)}
        for(action in listOf("android.view.InputMethod","android.service.voice.VoiceInteractionService",
            "android.service.notification.NotificationListenerService")){
            pm.queryIntentServices(Intent(action),PackageManager.MATCH_DISABLED_COMPONENTS)
                .forEach{result.add(it.serviceInfo.packageName)}
        }
    }
    return RoleEvidence(result,complete)
}

internal fun signingDigest(info: android.content.pm.PackageInfo): String? = runCatching {
    val signers=info.signingInfo?.apkContentsSigners ?: return@runCatching null
    if(signers.isEmpty()) return@runCatching null
    signers.map { sig ->
        MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
            .joinToString("") { "%02x".format(it.toInt() and 255) }
    }.sorted().joinToString(":")
}.getOrNull()

internal fun currentUser(uid: Int): Boolean =
    runCatching { UserHandle.getUserHandleForUid(uid)==Process.myUserHandle() }.getOrDefault(false)

internal fun singlePackageUid(pm: PackageManager, uid: Int, packageName: String): Boolean =
    runCatching { pm.getPackagesForUid(uid)?.toSet()==setOf(packageName) }.getOrDefault(false)
