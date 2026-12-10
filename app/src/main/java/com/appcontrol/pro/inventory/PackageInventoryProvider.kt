package com.appcontrol.pro.inventory

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.provider.Telephony
import android.telecom.TelecomManager
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager
import androidx.core.app.NotificationManagerCompat
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Reads local PackageManager inventory for the current user and programmatically detects
 * system roles, active IME, default launcher/dialer/SMS, push transport, VPN, and signing digests.
 */
class PackageInventoryProvider(private val context: Context) {

    fun collectInventoryJson(userId: Int = currentUserId()): JSONArray {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or
            PackageManager.GET_CONFIGURATIONS or
            PackageManager.GET_SIGNING_CERTIFICATES

        val packages: List<PackageInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(flags)
        }

        val defaultLauncher = resolveDefaultLauncher(pm)
        val defaultDialer = setOfNotNull(
            runCatching { context.getSystemService(TelecomManager::class.java)?.defaultDialerPackage }.getOrNull(),
        )
        val defaultSms = setOfNotNull(
            runCatching { Telephony.Sms.getDefaultSmsPackage(context) }.getOrNull(),
        )
        val emergencyHolders = resolveEmergencyCallHandlers(pm)
        val activeImes = resolveActiveImes()
        val activeAdmins = resolveActiveAdmins()
        val activeAccessibility = resolveAccessibilityPackages()
        // v2.1.3 context-aware verification: RoleManager holders
        // (browser / assistant / call screening / emergency / home).
        val roleHolders = resolveRoleManagerHolders()
        val activeVpnActive = hasActiveVpnTransport()
        val powerManager = context.getSystemService(PowerManager::class.java)
        val launcherApps = resolveLauncherPackages(pm)

        val arr = JSONArray()
        for (pi in packages) {
            val ai = pi.applicationInfo ?: continue
            val pkg = pi.packageName
            val label = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(pkg)
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystem = (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val systemOrigin = when {
                isUpdatedSystem -> "UPDATED_SYSTEM"
                isSystem -> "SYSTEM"
                else -> "USER"
            }

            val requested = pi.requestedPermissions?.toList().orEmpty()
            val reqFlags = pi.requestedPermissionsFlags
            val granted = mutableListOf<String>()
            var postNotifDeclared = false
            var postNotifGranted: Boolean? = null

            requested.forEachIndexed { idx, perm ->
                val isGranted = reqFlags != null && idx < reqFlags.size &&
                    (reqFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                if (isGranted) granted.add(perm)
                if (perm == Manifest.permission.POST_NOTIFICATIONS) {
                    postNotifDeclared = true
                    postNotifGranted = isGranted
                }
            }

            val installSource = runCatching {
                pm.getInstallSourceInfo(pkg).installingPackageName
            }.getOrNull()

            val signingDigest = computeSigningDigest(pi)
            val hasVpnPermission = requested.contains("android.permission.BIND_VPN_SERVICE")
            val isPush = pkg == "com.google.android.gms" || pkg == "com.google.android.gsf" ||
                requested.contains("com.google.android.c2dm.permission.RECEIVE") && isSystem

            val roles = JSONObject().apply {
                put("is_own_app", pkg == context.packageName)
                put("is_shizuku", pkg == "moe.shizuku.privileged.api")
                put("is_active_vpn", activeVpnActive && hasVpnPermission)
                put("is_active_ime", pkg in activeImes)
                put("is_default_launcher", pkg == defaultLauncher)
                put("is_telephony_or_emergency", pkg in defaultDialer || pkg in emergencyHolders || pkg == "com.android.phone" || pkg == "com.android.server.telecom")
                put("is_default_sms", pkg in defaultSms)
                put("is_system_ui", pkg == "com.android.systemui")
                put("is_android_framework", pkg == "android")
                put("is_package_installer", pkg.contains("packageinstaller"))
                put("is_permission_controller", pkg.contains("permissioncontroller"))
                put("is_push_transport", isPush)
                put("is_active_device_admin", pkg in activeAdmins)
                put("is_accessibility_service", pkg in activeAccessibility)
                put("is_notification_listener", pkg in NotificationManagerCompat.getEnabledListenerPackages(context))
                put("has_fixed_power_exemption", isSystem && (powerManager?.isIgnoringBatteryOptimizations(pkg) == true))
                put("is_default_browser", pkg in roleHolders.browser)
                put("is_assistant_role", pkg in roleHolders.assistant)
                put("is_call_screening_role", pkg in roleHolders.callScreening)
                put("is_emergency_role", pkg in roleHolders.emergency)
                put(
                    "is_contacts_provider",
                    pi.providers?.any { it.authority == "com.android.contacts" } == true,
                )
            }

            val compCounts = JSONObject().apply {
                put("activities", pi.activities?.size ?: 0)
                put("services", pi.services?.size ?: 0)
                put("receivers", pi.receivers?.size ?: 0)
                put("providers", pi.providers?.size ?: 0)
            }

            val pkgObj = JSONObject().apply {
                put(
                    "key",
                    JSONObject().apply {
                        put("user_id", userId)
                        put("package_name", pkg)
                        put("signing_digest", signingDigest)
                    },
                )
                put("uid", ai.uid)
                if (pi.sharedUserId != null) put("shared_user_id", pi.sharedUserId)
                put("label", label)
                put("version_name", pi.versionName ?: "")
                put("version_code", pi.longVersionCode)
                put("target_sdk", ai.targetSdkVersion)
                put("min_sdk", ai.minSdkVersion)
                put("system_origin", systemOrigin)
                put("is_enabled", ai.enabled)
                put("has_launcher_activity", pkg in launcherApps)
                put("is_debuggable", (ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0)
                if (installSource != null) put("install_source", installSource)
                put("first_install_time_ms", pi.firstInstallTime)
                put("last_update_time_ms", pi.lastUpdateTime)
                put("roles", roles)
                // v2.1.3: declared Android category + hardware
                // features feed the purpose classifier.
                put("app_category", ai.category)
                put(
                    "declared_features",
                    JSONArray(pi.reqFeatures?.mapNotNull { it.name }.orEmpty()),
                )
                put("declared_permissions", JSONArray(requested))
                put("granted_permissions", JSONArray(granted))
                put("post_notifications_declared", postNotifDeclared)
                if (postNotifGranted != null) put("post_notifications_granted", postNotifGranted)
                put("component_counts", compCounts)
            }
            arr.put(pkgObj)
        }
        return arr
    }

    private fun resolveDefaultLauncher(pm: PackageManager): String? {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        return pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.packageName
    }

    private fun resolveLauncherPackages(pm: PackageManager): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return pm.queryIntentActivities(intent, 0).mapNotNull { it.activityInfo?.packageName }.toSet()
    }

    private fun resolveEmergencyCallHandlers(pm: PackageManager): Set<String> {
        val intent = Intent("android.intent.action.CALL_EMERGENCY")
        return pm.queryIntentActivities(intent, 0).mapNotNull { it.activityInfo?.packageName }.toSet()
    }

    private fun resolveActiveImes(): Set<String> {
        val imm = context.getSystemService(InputMethodManager::class.java) ?: return emptySet()
        return runCatching { imm.enabledInputMethodList.map { it.packageName }.toSet() }.getOrDefault(emptySet())
    }

    private fun resolveActiveAdmins(): Set<String> {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return emptySet()
        return runCatching { dpm.activeAdmins?.map { it.packageName }?.toSet().orEmpty() }.getOrDefault(emptySet())
    }

    private data class RoleHolders(
        val browser: Set<String>,
        val assistant: Set<String>,
        val callScreening: Set<String>,
        val emergency: Set<String>,
    )

    /**
     * Role holders via public APIs only (RoleManager.getRoleHolders
     * is a system API): browser/emergency from default-activity
     * resolution, assistant from Settings.Secure, call screening
     * from the single-candidate CallScreeningService.
     */
    private fun resolveRoleManagerHolders(): RoleHolders {
        val pm = context.packageManager
        fun defaultActivity(intent: Intent): Set<String> = runCatching {
            setOfNotNull(
                pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
                    ?.activityInfo?.packageName,
            )
        }.getOrDefault(emptySet())
        val browser = defaultActivity(
            Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com"))
                .addCategory(Intent.CATEGORY_BROWSABLE),
        )
        val emergency = defaultActivity(Intent("android.intent.action.CALL_EMERGENCY"))
        val assistant = runCatching {
            val flat = android.provider.Settings.Secure.getString(
                context.contentResolver,
                "assistant",
            ) ?: android.provider.Settings.Secure.getString(
                context.contentResolver,
                "voice_interaction_service",
            )
            setOfNotNull(flat?.substringBefore('/')?.takeIf { it.isNotBlank() })
        }.getOrDefault(emptySet())
        val callScreening = runCatching {
            val candidates = pm.queryIntentServices(
                Intent("android.telecom.CallScreeningService"), 0,
            ).mapNotNull { it.serviceInfo?.packageName }.distinct()
            if (candidates.size == 1) setOf(candidates.single()) else emptySet()
        }.getOrDefault(emptySet())
        return RoleHolders(
            browser = browser,
            assistant = assistant,
            callScreening = callScreening,
            emergency = emergency,
        )
    }

    private fun resolveAccessibilityPackages(): Set<String> {
        val am = context.getSystemService(AccessibilityManager::class.java) ?: return emptySet()
        return runCatching {
            am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                .toSet()
        }.getOrDefault(emptySet())
    }

    private fun hasActiveVpnTransport(): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val active = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(active) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    private fun computeSigningDigest(pi: PackageInfo): String {
        val info = pi.signingInfo ?: return "unsigned"
        val certs = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
        val first = certs?.firstOrNull() ?: return "unsigned"
        val digest = MessageDigest.getInstance("SHA-256").digest(first.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }

    companion object {
        fun currentUserId(): Int = Process.myUserHandle().hashCode()
    }
}
