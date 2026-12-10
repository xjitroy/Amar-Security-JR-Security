package com.appcontrol.pro.v2.platform

import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build
import android.provider.Telephony
import android.telecom.TelecomManager
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager
import androidx.core.app.NotificationManagerCompat
import com.appcontrol.pro.v2.data.SettingsDeepLinks
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.engine.ActionAvailabilityResolver
import com.appcontrol.pro.v2.engine.AppActionAvailability
import com.appcontrol.pro.v2.engine.DeviceCapabilities
import com.appcontrol.pro.v2.engine.SystemAppClassifier
import java.security.MessageDigest

/**
 * Android adapter for the action-availability rules (v2.1.4,
 * Worker E): builds one app's [AppActionAvailability] from live
 * device signals so threat cards, Threat Details, OEM warnings
 * and the Background controls all render only actions that can
 * actually be taken for that app, best action first.
 *
 * Signals are read per package (PackageManager/AppOps/roles) —
 * no inventory rescan. Results are cached per package; the
 * ViewModel invalidates on resume, on return from Settings, on
 * Shizuku state change, and after actions, so rendered actions
 * always reflect reality.
 */
class AndroidActionAvailabilityProvider(
    context: Context,
    private val shizukuConnected: () -> Boolean,
    private val vpnProtectionRunning: () -> Boolean,
    private val bgRestrictedUids: () -> Set<Int> = { emptySet() },
    private val hasRecordedDestination: (String) -> Boolean = { false },
) {
    private val appContext = context.applicationContext
    private val cache = mutableMapOf<String, AppActionAvailability>()
    private var deviceCache: DeviceCapabilities? = null

    fun deviceCapabilities(): DeviceCapabilities {
        val caps = SettingsDeepLinks.deviceCapabilities(
            appContext,
            shizukuConnected = runCatching { shizukuConnected() }.getOrDefault(false),
            vpnProtectionRunning = runCatching { vpnProtectionRunning() }.getOrDefault(false),
        )
        deviceCache = caps
        return caps
    }

    /** Availability for [app]; null when signals cannot be read. */
    fun availabilityFor(app: AppRef): AppActionAvailability? {
        cache[app.packageName]?.let { return it }
        val signals = runCatching { collectSignals(app) }.getOrNull() ?: return null
        val availability = resolve(app, signals)
        cache[app.packageName] = availability
        return availability
    }

    /** Availability from already-collected signals (scan path). */
    fun resolve(app: AppRef, signals: AppSignals): AppActionAvailability =
        ActionAvailabilityResolver.resolve(
            app = app,
            signals = signals,
            systemClass = SystemAppClassifier.classOf(app, signals),
            device = deviceCache ?: deviceCapabilities(),
            bgDataAlreadyRestricted = app.uid in
                runCatching { bgRestrictedUids() }.getOrDefault(emptySet()),
            hasRecordedDestination = runCatching {
                hasRecordedDestination(app.packageName)
            }.getOrDefault(false),
        )

    /**
     * Full changeability enumeration for one app (v2.1.4,
     * Worker H Danger Mode): every surface with its real
     * state and changeability. Null when signals unreadable.
     */
    fun enumerateSurfaces(
        app: AppRef,
    ): List<com.appcontrol.pro.v2.engine.SurfaceChangeability>? {
        val signals = runCatching { collectSignals(app) }.getOrNull() ?: return null
        return com.appcontrol.pro.v2.engine.ChangeabilityEnumerator.enumerate(
            app = app,
            signals = signals,
            device = deviceCache ?: deviceCapabilities(),
            sdkInt = Build.VERSION.SDK_INT,
        )
    }

    fun invalidate() {
        cache.clear()
        deviceCache = null
    }

    fun invalidate(packageName: String) {
        cache.remove(packageName)
    }

    /** Lightweight single-app signal read for availability. */
    private fun collectSignals(app: AppRef): AppSignals? {
        val pm = appContext.packageManager
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SIGNING_CERTIFICATES
        val pi = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    app.packageName,
                    PackageManager.PackageInfoFlags.of(flags.toLong()),
                )
            } else {
                @Suppress("DEPRECATION") pm.getPackageInfo(app.packageName, flags)
            }
        }.getOrNull() ?: return null
        val ai = pi.applicationInfo ?: return null
        val requested = pi.requestedPermissions?.toList().orEmpty()
        val reqFlags = pi.requestedPermissionsFlags
        val granted = mutableSetOf<String>()
        requested.forEachIndexed { idx, perm ->
            if (reqFlags != null && idx < reqFlags.size &&
                (reqFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            ) {
                granted += perm
            }
        }
        val removable = requested.filter { perm ->
            perm in granted && runCatching {
                val info = pm.getPermissionInfo(perm, 0)
                @Suppress("DEPRECATION")
                (info.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE) ==
                    PermissionInfo.PROTECTION_DANGEROUS
            }.getOrDefault(false)
        }.toSet()

        // System/policy-fixed grants (Jit, 9 Dec 2026): a
        // privileged default grant (e.g. Companion Device
        // Manager location) carries SYSTEM_FIXED (16) /
        // POLICY_FIXED (32) — its toggle is disabled and
        // `pm revoke` cannot remove it, so it must never
        // count as removable. getPermissionFlags is hidden
        // from this SDK stub; read it reflectively (public
        // API at runtime).
        val fixed = granted.filter { perm ->
            runCatching {
                val flags = pm.javaClass.getMethod(
                    "getPermissionFlags",
                    String::class.java,
                    String::class.java,
                    android.os.UserHandle::class.java,
                ).invoke(
                    pm, perm, app.packageName,
                    android.os.Process.myUserHandle(),
                ) as Int
                (flags and (16 or 32)) != 0
            }.getOrDefault(false)
        }.toSet()

        val appOps = appContext.getSystemService(AppOpsManager::class.java)
        fun opAllowed(op: String): Boolean = runCatching {
            @Suppress("DEPRECATION")
            appOps?.unsafeCheckOpNoThrow(op, ai.uid, app.packageName) ==
                AppOpsManager.MODE_ALLOWED
        }.getOrDefault(false)
        val accessibility = runCatching {
            appContext.getSystemService(AccessibilityManager::class.java)
                ?.getEnabledAccessibilityServiceList(
                    android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK,
                )?.any { it.resolveInfo?.serviceInfo?.packageName == app.packageName }
                ?: false
        }.getOrDefault(false)
        val admin = runCatching {
            appContext.getSystemService(DevicePolicyManager::class.java)
                ?.activeAdmins?.any { it.packageName == app.packageName } ?: false
        }.getOrDefault(false)
        val listener = runCatching {
            app.packageName in NotificationManagerCompat
                .getEnabledListenerPackages(appContext)
        }.getOrDefault(false)
        val defaultLauncher = runCatching {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
            pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
                ?.activityInfo?.packageName
        }.getOrNull()
        val signerDigest = runCatching {
            val cert = pi.signingInfo?.apkContentsSigners?.firstOrNull()
            cert?.let {
                MessageDigest.getInstance("SHA-256").digest(it.toByteArray())
                    .joinToString("") { byte -> "%02x".format(byte) }
            }
        }.getOrNull()
        return AppSignals(
            packageName = app.packageName,
            grantedPermissions = granted,
            requestedPermissions = requested.toSet(),
            isAccessibilityEnabled = accessibility,
            isDeviceAdminEnabled = admin,
            isNotificationListenerEnabled = listener,
            hasOverlayAccess = opAllowed("android:system_alert_window"),
            isDebuggable = (ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            targetSdk = ai.targetSdkVersion,
            hasLauncher = app.hasLauncher,
            signingDigest = signerDigest ?: "",
            previousSigningDigest = null,
            sourceDir = ai.sourceDir,
            splitCount = ai.splitNames?.size ?: 0,
            signingCertSha256s = setOfNotNull(signerDigest),
            isUpdatedSystemApp =
                (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0,
            isPersistent = (ai.flags and ApplicationInfo.FLAG_PERSISTENT) != 0,
            removablePermissions = removable - fixed,
            removablePermissionsKnown = true,
            fixedPermissions = fixed,
            canInstallPackages = opAllowed("android:request_install_packages"),
            canWriteSettings = opAllowed("android:write_settings"),
            hasUsageAccess = opAllowed("android:get_usage_stats"),
            canScheduleExactAlarm = opAllowed("android:schedule_exact_alarm"),
            hasManageExternalStorage = opAllowed("android:manage_external_storage"),
            vpnConsentGranted = opAllowed("android:activate_vpn"),
            heldRoles = runCatching {
                val roleManager = appContext.getSystemService(
                    android.app.role.RoleManager::class.java,
                ) ?: return@runCatching emptySet()
                // getRoleHolders is missing from this SDK stub;
                // read it reflectively (public API at runtime).
                val getHolders = roleManager.javaClass.getMethod(
                    "getRoleHolders", String::class.java,
                )
                AndroidAppSignalsProvider.ENUMERATED_ROLES.filter { role ->
                    runCatching {
                        val holders = getHolders.invoke(roleManager, role)
                            as? List<*>
                        app.packageName in holders.orEmpty()
                    }.getOrDefault(false)
                }.toSet()
            }.getOrDefault(emptySet()),
            appOpModes = buildMap {
                for (op in AndroidAppSignalsProvider.ENUMERATED_OP_STRINGS) {
                    runCatching {
                        @Suppress("DEPRECATION")
                        appOps?.unsafeCheckOpNoThrow(op, ai.uid, app.packageName)
                    }.getOrNull()?.let { put(op, it) }
                }
            },
            isEnabled = ai.enabled,
            isDefaultSms = runCatching {
                Telephony.Sms.getDefaultSmsPackage(appContext) == app.packageName
            }.getOrDefault(false),
            isDefaultDialer = runCatching {
                appContext.getSystemService(TelecomManager::class.java)
                    ?.defaultDialerPackage == app.packageName
            }.getOrDefault(false),
            isDefaultLauncher = defaultLauncher == app.packageName,
            isActiveIme = runCatching {
                appContext.getSystemService(InputMethodManager::class.java)
                    ?.enabledInputMethodList?.any { it.packageName == app.packageName }
                    ?: false
            }.getOrDefault(false),
        )
    }
}
